//! `/inform` HTTP server (native TNBU/JSON mode and upstream proxy) and local firmware download.

use crate::inform::packet::{
    decode_packet, encode_packet, peek_header, Packet, DEFAULT_AUTH_KEY_HEX, FLAG_SNAPPY,
    FLAG_ZLIB, HEADER_LEN,
};
use crate::inform::provision::{
    build_command_response, build_noop_response, build_set_param_response,
};
use crate::models::{
    normalize_mac, normalize_model, AppSettings, Device, InformCapture, Port,
};
use crate::store::{HostPortLink, Store, UplinkClear};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use chrono::Utc;
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Maximum HTTP body size for `/inform` packets (4 MiB).
const MAX_INFORM_BODY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone)]
struct SentSetParam {
    cfg_version: String,
    sent_at: Instant,
}

#[derive(Clone)]
struct ActiveUpgrade {
    old_version: String,
    old_uptime: i64,
    started_at: Instant,
}

#[derive(Clone)]
struct PortCounterSnap {
    rx_bytes: i64,
    tx_bytes: i64,
    last_rx_bps: i64,
    last_tx_bps: i64,
    at: Instant,
}

#[derive(Default)]
struct InformState {
    last_set_param: HashMap<String, SentSetParam>,
    upgrading: HashMap<String, ActiveUpgrade>,
    port_snaps: HashMap<String, PortCounterSnap>,
}

/// HTTP server for the `/inform` endpoint, local firmware download, and `/healthz`.
#[derive(Clone)]
pub struct InformServer {
    store: Store,
    firmware_dir: PathBuf,
    debug: bool,
    http_client: reqwest::Client,
    state: Arc<Mutex<InformState>>,
}

impl InformServer {
    /// Initializes the inform server with state caches for debounce, OTA upgrades, and throughput.
    pub fn new(store: Store, firmware_dir: PathBuf, debug: bool) -> Self {
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            store,
            firmware_dir,
            debug,
            http_client,
            state: Arc::new(Mutex::new(InformState::default())),
        }
    }

    /// Builds the Axum router with `/inform`, `/inform/`, `/dl/firmware/{filename}`, and `/healthz`.
    pub fn router(&self) -> Router {
        Router::new()
            .route("/inform", post(handle_inform))
            .route("/inform/", post(handle_inform))
            .route("/dl/firmware/{filename}", get(handle_download_firmware))
            .route("/healthz", get(handle_healthz))
            .layer(DefaultBodyLimit::max(MAX_INFORM_BODY_BYTES))
            .with_state(self.clone())
    }

    /// Computes RX/TX throughput in bps from cumulative deltas when firmware omits `rx_bytes-r`/`tx_bytes-r`.
    #[allow(clippy::too_many_arguments)]
    fn compute_port_rates(
        &self,
        mac: &str,
        port_idx: i32,
        rx_bytes: i64,
        tx_bytes: i64,
        rx_bytes_r: f64,
        tx_bytes_r: f64,
        skip_snap: bool,
    ) -> (i64, i64) {
        if rx_bytes_r > 0.0 || tx_bytes_r > 0.0 {
            return ((rx_bytes_r * 8.0) as i64, (tx_bytes_r * 8.0) as i64);
        }
        let key = format!("{mac}:{port_idx}");
        let now = Instant::now();

        let Ok(mut st) = self.state.lock() else {
            return (0, 0);
        };
        let prev = st.port_snaps.get(&key).cloned();
        if skip_snap {
            return prev.map(|p| (p.last_rx_bps, p.last_tx_bps)).unwrap_or((0, 0));
        }
        let Some(prev) = prev else {
            st.port_snaps.insert(
                key,
                PortCounterSnap {
                    rx_bytes,
                    tx_bytes,
                    last_rx_bps: 0,
                    last_tx_bps: 0,
                    at: now,
                },
            );
            return (0, 0);
        };
        let dt = now.duration_since(prev.at).as_secs_f64();
        if dt < 1.0 {
            return (prev.last_rx_bps, prev.last_tx_bps);
        }
        let mut rx_bps = 0i64;
        let mut tx_bps = 0i64;
        if dt <= 120.0 {
            if rx_bytes >= prev.rx_bytes {
                rx_bps = ((rx_bytes - prev.rx_bytes) as f64 * 8.0 / dt) as i64;
            }
            if tx_bytes >= prev.tx_bytes {
                tx_bps = ((tx_bytes - prev.tx_bytes) as f64 * 8.0 / dt) as i64;
            }
        }
        st.port_snaps.insert(
            key,
            PortCounterSnap {
                rx_bytes,
                tx_bytes,
                last_rx_bps: rx_bps,
                last_tx_bps: tx_bps,
                at: now,
            },
        );
        (rx_bps, tx_bps)
    }

    /// Records the start of an OTA upgrade to suspend other pushes.
    fn mark_upgrading(&self, mac: &str, old_ver: &str, old_uptime: i64) {
        if let Ok(mut st) = self.state.lock() {
            st.upgrading.insert(
                mac.to_string(),
                ActiveUpgrade {
                    old_version: old_ver.to_string(),
                    old_uptime,
                    started_at: Instant::now(),
                },
            );
        }
    }

    /// Checks upgrade completion via version change, uptime drop (reboot), or a 5-minute timeout.
    fn upgrade_completed(&self, mac: &str, cur_ver: &str, cur_uptime: i64) -> bool {
        let Ok(mut st) = self.state.lock() else {
            return true;
        };
        let Some(u) = st.upgrading.get(mac) else {
            return true;
        };
        let elapsed = u.started_at.elapsed();
        if elapsed < Duration::from_secs(15) {
            return false;
        }
        if (!cur_ver.is_empty() && !u.old_version.is_empty() && cur_ver != u.old_version)
            || (cur_uptime > 0 && cur_uptime < u.old_uptime)
            || elapsed > Duration::from_secs(5 * 60)
        {
            st.upgrading.remove(mac);
            return true;
        }
        false
    }

    /// Applies a 15s debounce to avoid duplicate resends of the same `cfgversion`.
    fn should_send_set_param(&self, mac: &str, cfg_ver: &str) -> bool {
        let Ok(mut st) = self.state.lock() else {
            return true;
        };
        if let Some(prev) = st.last_set_param.get(mac)
            && prev.cfg_version == cfg_ver
            && prev.sent_at.elapsed() < Duration::from_secs(15)
        {
            return false;
        }
        st.last_set_param.insert(
            mac.to_string(),
            SentSetParam {
                cfg_version: cfg_ver.to_string(),
                sent_at: Instant::now(),
            },
        );
        true
    }

    /// Attempts decryption with the device's AuthKey, falling back to `DEFAULT_AUTH_KEY_HEX`.
    fn try_decode(&self, raw: &[u8], mac: &str) -> Result<(Packet, String), anyhow::Error> {
        let mut keys = Vec::with_capacity(2);
        if !mac.is_empty()
            && let Ok(Some(dev)) = self.store.get_device(mac)
            && !dev.auth_key.is_empty()
        {
            keys.push(dev.auth_key);
        }
        keys.push(DEFAULT_AUTH_KEY_HEX.to_string());

        let mut last_err = anyhow::anyhow!("decode failed");
        for k in keys {
            match decode_packet(raw, &k) {
                Ok(pkt) => return Ok((pkt, k)),
                Err(err) => last_err = err,
            }
        }
        Err(last_err)
    }

    /// Forwards the packet to the upstream controller while capturing and decrypting traffic.
    async fn handle_proxy_inform(
        &self,
        headers: &HeaderMap,
        raw_body: Bytes,
        source_ip: &str,
        settings: &AppSettings,
    ) -> Response {
        let (mac_raw, flags, header_hex, peek_err) = match peek_header(&raw_body) {
            Ok((m, f, h)) => (m, f, h, None),
            Err(e) => (String::new(), 0u16, String::new(), Some(e.to_string())),
        };
        let mac = normalize_mac(&mac_raw);

        let mut used_key = String::new();
        let mut cap_in = InformCapture {
            id: 0,
            timestamp: Utc::now(),
            mac: mac.clone(),
            source_ip: source_ip.to_string(),
            direction: "device->upstream".into(),
            mode: "proxy".into(),
            flags,
            encryption: String::new(),
            compression: String::new(),
            decrypted_ok: false,
            raw_hex_header: header_hex,
            payload_json: String::new(),
            error_msg: String::new(),
        };

        match self.try_decode(&raw_body, &mac) {
            Ok((pkt, key)) => {
                used_key = key;
                cap_in.encryption = pkt.encryption_name().into();
                cap_in.compression = pkt.compression_name().into();
                cap_in.decrypted_ok = true;
                cap_in.payload_json = pretty_json(&pkt.payload);
                self.ingest_telemetry(&pkt.payload, source_ip, true);
            }
            Err(dec_err) => {
                cap_in.error_msg = peek_err.unwrap_or_else(|| dec_err.to_string());
            }
        }
        if settings.capture_enabled {
            let _ = self.store.add_capture(&cap_in);
        }

        let mut req = self.http_client.post(&settings.proxy_upstream_url);
        let ct = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .unwrap_or("application/x-binary");
        req = req.header(header::CONTENT_TYPE, ct);
        if let Some(ua) = headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
        {
            req = req.header(header::USER_AGENT, ua);
        }

        let mut resp = match req.body(raw_body).send().await {
            Ok(r) => r,
            Err(err) => {
                self.store.add_event(
                    "error",
                    "proxy",
                    &mac,
                    &format!(
                        "Proxy forwarding error to {}: {err}",
                        settings.proxy_upstream_url
                    ),
                );
                return (StatusCode::BAD_GATEWAY, "upstream inform error").into_response();
            }
        };

        let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
        let upstream_headers = resp.headers().clone();

        let mut resp_bytes = Vec::new();
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    let remaining = MAX_INFORM_BODY_BYTES.saturating_sub(resp_bytes.len());
                    if remaining == 0 {
                        break;
                    }
                    let take = chunk.len().min(remaining);
                    resp_bytes.extend_from_slice(&chunk[..take]);
                    if take < chunk.len() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => return (StatusCode::BAD_GATEWAY, "upstream read error").into_response(),
            }
        }

        if settings.capture_enabled && !resp_bytes.is_empty() {
            let (r_mac_raw, r_flags, r_hdr) = peek_header(&resp_bytes).unwrap_or_default();
            let r_mac = if r_mac_raw.is_empty() {
                mac.clone()
            } else {
                normalize_mac(&r_mac_raw)
            };
            let mut cap_out = InformCapture {
                id: 0,
                timestamp: Utc::now(),
                mac: r_mac,
                source_ip: settings.proxy_upstream_url.clone(),
                direction: "upstream->device".into(),
                mode: "proxy".into(),
                flags: r_flags,
                encryption: String::new(),
                compression: String::new(),
                decrypted_ok: false,
                raw_hex_header: r_hdr,
                payload_json: String::new(),
                error_msg: String::new(),
            };
            let key_to_try = if used_key.is_empty() {
                DEFAULT_AUTH_KEY_HEX
            } else {
                used_key.as_str()
            };
            match decode_packet(&resp_bytes, key_to_try) {
                Ok(r_pkt) => {
                    cap_out.encryption = r_pkt.encryption_name().into();
                    cap_out.compression = r_pkt.compression_name().into();
                    cap_out.decrypted_ok = true;
                    cap_out.payload_json = pretty_json(&r_pkt.payload);
                }
                Err(err) => {
                    cap_out.error_msg = err.to_string();
                }
            }
            let _ = self.store.add_capture(&cap_out);
        }

        let mut out_headers = HeaderMap::new();
        for (k, v) in &upstream_headers {
            if k == header::TRANSFER_ENCODING || k == header::CONTENT_LENGTH {
                continue;
            }
            out_headers.append(k.clone(), v.clone());
        }
        (status, out_headers, resp_bytes).into_response()
    }

    /// Decrypts the packet, updates telemetry, and responds with `setparam`, commands, or `noop`.
    fn handle_native_inform(
        &self,
        raw_body: &[u8],
        source_ip: &str,
        settings: &AppSettings,
    ) -> Response {
        let (mac_raw, flags, header_hex, peek_failed) = match peek_header(raw_body) {
            Ok((m, f, h)) => (m, f, h, false),
            Err(_) => (String::new(), 0u16, String::new(), true),
        };
        let mut mac = normalize_mac(&mac_raw);

        let mut is_plain_json = false;
        let (pkt, used_key) = if peek_failed && raw_body.first() == Some(&b'{') {
            is_plain_json = true;
            #[derive(Deserialize)]
            struct MacOnly {
                #[serde(default)]
                mac: String,
            }
            if let Ok(tmp) = serde_json::from_slice::<MacOnly>(raw_body) {
                mac = normalize_mac(&tmp.mac);
            }
            let p = Packet {
                version: 0,
                mac: mac.clone(),
                flags: 0,
                iv: [0u8; 16],
                data_version: 0,
                payload: raw_body.to_vec(),
                raw_header: [0u8; HEADER_LEN],
            };
            (p, String::new())
        } else {
            match self.try_decode(raw_body, &mac) {
                Ok(res) => res,
                Err(decode_err) => {
                    if settings.capture_enabled {
                        let _ = self.store.add_capture(&InformCapture {
                            id: 0,
                            timestamp: Utc::now(),
                            mac: mac.clone(),
                            source_ip: source_ip.to_string(),
                            direction: "device->controller".into(),
                            mode: "native".into(),
                            flags,
                            encryption: String::new(),
                            compression: String::new(),
                            decrypted_ok: false,
                            raw_hex_header: header_hex,
                            payload_json: String::new(),
                            error_msg: format!("decrypt failed: {decode_err}"),
                        });
                    }
                    tracing::warn!(
                        "[inform] Failed to decode packet from {source_ip} (mac={mac}): {decode_err}"
                    );
                    return (StatusCode::BAD_REQUEST, "decrypt failed").into_response();
                }
            }
        };

        if settings.capture_enabled {
            let raw_hdr_hex = if is_plain_json {
                String::new()
            } else {
                hex::encode(pkt.raw_header)
            };
            let _ = self.store.add_capture(&InformCapture {
                id: 0,
                timestamp: Utc::now(),
                mac: mac.clone(),
                source_ip: source_ip.to_string(),
                direction: "device->controller".into(),
                mode: "native".into(),
                flags: pkt.flags,
                encryption: pkt.encryption_name().into(),
                compression: pkt.compression_name().into(),
                decrypted_ok: true,
                raw_hex_header: raw_hdr_hex,
                payload_json: pretty_json(&pkt.payload),
                error_msg: String::new(),
            });
        }

        let Some((mut dev, reported_cfg_ver, is_default, inform_as_notif)) =
            self.ingest_telemetry(&pkt.payload, source_ip, false)
        else {
            return (StatusCode::BAD_REQUEST, "invalid inform json").into_response();
        };

        let resp_obj = if dev.state == "upgrading" {
            // Check OTA completion even on boot notifications (inform_as_notif=true)
            // and do not send setparam/commands until the switch has finished rebooting.
            if self.upgrade_completed(&dev.mac, &dev.version, dev.uptime) {
                dev.state = "connected".into();
                let _ = self.store.upsert_device(&dev);
                self.store.set_upgrade_completed(&dev.mac, &dev.version);
                self.store.add_event(
                    "success",
                    "firmware",
                    &dev.mac,
                    &format!(
                        "Firmware upgrade completed on {} (v{})",
                        dev.name, dev.version
                    ),
                );
            }
            build_noop_response()
        } else if inform_as_notif {
            // Switches send rapid inform_as_notif=true notifications while writing to flash:
            // always replying with noop avoids duplicate setparam pushes.
            build_noop_response()
        } else if dev.state == "adopting" {
            let vlans = self.store.list_vlans().unwrap_or_default();
            let candidate = build_set_param_response(&dev, &vlans, settings, is_default);
            let target_ver = candidate
                .get("cfgversion")
                .and_then(Value::as_str)
                .unwrap_or("");
            if self.should_send_set_param(&dev.mac, target_ver) {
                self.store.add_event(
                    "success",
                    "adoption",
                    &dev.mac,
                    &format!(
                        "Sending compact adoption configuration (authkey) to {}",
                        dev.name
                    ),
                );
                dev.state = "provisioning".into();
                let _ = self.store.upsert_device(&dev);
                candidate
            } else {
                build_noop_response()
            }
        } else if dev.state == "connected" || dev.state == "provisioning" {
            if !dev.expected_cfg_version.is_empty() && reported_cfg_ver != dev.expected_cfg_version {
                let vlans = self.store.list_vlans().unwrap_or_default();
                let candidate = build_set_param_response(&dev, &vlans, settings, is_default);
                let target_ver = candidate
                    .get("cfgversion")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if self.should_send_set_param(&dev.mac, target_ver) {
                    if dev.state != "provisioning" {
                        dev.state = "provisioning".into();
                        let _ = self.store.upsert_device(&dev);
                    }
                    candidate
                } else {
                    build_noop_response()
                }
            } else {
                if dev.state == "provisioning" {
                    dev.state = "connected".into();
                    let _ = self.store.upsert_device(&dev);
                    self.store.add_event(
                        "success",
                        "config",
                        &dev.mac,
                        &format!(
                            "Provisioning completed on {} (cfg {reported_cfg_ver})",
                            dev.name
                        ),
                    );
                }
                if let Ok(Some(cmd)) = self.store.pop_next_command(&dev.mac) {
                    let resp = build_command_response(&cmd);
                    if cmd.cmd == "upgrade" {
                        let target_ver = serde_json::from_str::<Value>(&cmd.args_json)
                            .ok()
                            .and_then(|v| {
                                v.get("version").and_then(Value::as_str).map(String::from)
                            })
                            .unwrap_or_default();
                        self.mark_upgrading(&dev.mac, &dev.version, dev.uptime);
                        self.store
                            .set_upgrade_delivering(&dev.mac, &dev.version, &target_ver, None);
                        let _ = self.store.set_device_state(&dev.mac, "upgrading");
                    }
                    self.store.add_event(
                        "info",
                        "command",
                        &dev.mac,
                        &format!("Command '{}' delivered to {}", cmd.cmd, dev.name),
                    );
                    resp
                } else {
                    build_noop_response()
                }
            }
        } else {
            build_noop_response()
        };

        let resp_json = serde_json::to_vec(&resp_obj).unwrap_or_else(|_| b"{}".to_vec());

        if is_plain_json {
            return (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                resp_json,
            )
                .into_response();
        }

        // Controller responses are encrypted but NOT compressed (0x0009 AES-GCM, 0x0001 AES-CBC),
        // as required by ESP32 switches (USWED35/USWED36/USWED37).
        let resp_flags = pkt.flags & !(FLAG_ZLIB | FLAG_SNAPPY);
        let key = if used_key.is_empty() {
            DEFAULT_AUTH_KEY_HEX
        } else {
            used_key.as_str()
        };
        let encoded = match encode_packet(&dev.mac, resp_flags, key, &resp_json) {
            Ok(b) => b,
            Err(err) => {
                tracing::error!("[inform] Encode response failed for {}: {err}", dev.mac);
                return (StatusCode::INTERNAL_SERVER_ERROR, "encode failed").into_response();
            }
        };

        if settings.capture_enabled {
            let (_, r_flags, r_hdr) = peek_header(&encoded).unwrap_or_default();
            let _ = self.store.add_capture(&InformCapture {
                id: 0,
                timestamp: Utc::now(),
                mac: dev.mac.clone(),
                source_ip: source_ip.to_string(),
                direction: "controller->device".into(),
                mode: "native".into(),
                flags: r_flags,
                encryption: pkt.encryption_name().into(),
                compression: "none".into(),
                decrypted_ok: true,
                raw_hex_header: r_hdr,
                payload_json: pretty_json(&resp_json),
                error_msg: String::new(),
            });
        }

        if self.debug {
            let resp_type = resp_obj
                .get("_type")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            tracing::info!(
                "[inform] {} ({source_ip}) default={is_default} rx_flags=0x{:04x} cfg={reported_cfg_ver:?} -> tx _type={resp_type} tx_flags=0x{resp_flags:04x} ({}B) state={}",
                dev.mac,
                pkt.flags,
                encoded.len(),
                dev.state
            );
        }

        (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/x-binary")],
            encoded,
        )
            .into_response()
    }

    /// Persists device/port telemetry, detects uplinks/trunks, and links FDB hosts in a single transaction.
    fn ingest_telemetry(
        &self,
        payload: &[u8],
        source_ip: &str,
        passive_proxy: bool,
    ) -> Option<(Device, String, bool, bool)> {
        let p: InformPayload = match serde_json::from_slice(payload) {
            Ok(v) => v,
            Err(err) => {
                tracing::warn!("[inform] json unmarshal warning: {err}");
                return None;
            }
        };
        let mac = normalize_mac(&p.mac);
        if mac.is_empty() {
            return None;
        }

        let spec = normalize_model(&p.model);
        let existing = self.store.get_device(&mac).ok().flatten();

        let (cpu_pct, mem_pct) = parse_system_stats(p.system_stats.as_ref());
        let poe_draw: f64 = p
            .port_table
            .iter()
            .map(|pt| parse_float_any(pt.poe_power.as_ref()))
            .sum();

        let mut dev = Device {
            mac: mac.clone(),
            model: spec.code.clone(),
            platform: spec.platform.clone(),
            display_model: spec.display_name.clone(),
            ip: if p.ip.is_empty() {
                source_ip.to_string()
            } else {
                p.ip.clone()
            },
            version: p.version.clone(),
            cfg_version: p.cfg_version.clone(),
            inform_url: p.inform_url.clone(),
            uptime: p.uptime,
            cpu_pct,
            mem_pct,
            temperature_c: p.general_temp,
            power_input: p.power_input.clone(),
            poe_budget_w: if p.total_max_power == 0.0 && spec.has_poe_out {
                spec.max_poe_budget_w
            } else {
                p.total_max_power
            },
            poe_draw_w: poe_draw,
            locating: p.locating,
            led_enabled: true,
            management_vlan: 1,
            mtu: 1500,
            stp_status: true,
            stp_version: "rstp".into(),
            stp_priority: 32768,
            combo_prefer: "auto".into(),
            ip_mode: "dhcp".into(),
            last_seen: Utc::now(),
            ..Default::default()
        };

        if let Some(existing) = existing {
            dev.name = existing.name;
            dev.auth_key = existing.auth_key.clone();
            dev.expected_cfg_version = existing.expected_cfg_version.clone();
            dev.led_enabled = existing.led_enabled;
            dev.management_vlan = existing.management_vlan;
            dev.jumbo_frames = existing.jumbo_frames;
            dev.mtu = existing.mtu;
            dev.stp_status = existing.stp_status;
            dev.stp_version = existing.stp_version;
            dev.stp_priority = existing.stp_priority;
            dev.combo_prefer = existing.combo_prefer;
            dev.ip_mode = existing.ip_mode;
            dev.static_ip = existing.static_ip;
            dev.static_netmask = existing.static_netmask;
            dev.static_gateway = existing.static_gateway;
            dev.static_dns1 = existing.static_dns1;
            dev.adopted_at = existing.adopted_at;
            dev.state = existing.state.clone();
            if passive_proxy {
                dev.state = "connected".into();
            } else if existing.state == "discovered" || existing.state == "offline" {
                if !existing.auth_key.is_empty() && !p.default {
                    dev.state = "connected".into();
                } else {
                    dev.state = "pending".into();
                }
            } else if existing.state == "adopting"
                && !p.default
                && p.cfg_version == existing.expected_cfg_version
            {
                dev.state = "connected".into();
            }
        } else {
            if !p.hostname.is_empty() {
                dev.name = p.hostname.clone();
            } else {
                let suffix = if mac.len() >= 5 {
                    &mac[mac.len() - 5..]
                } else {
                    &mac
                };
                dev.name = format!("{} ({suffix})", spec.short_name);
            }
            if passive_proxy {
                dev.state = "connected".into();
            } else {
                dev.state = "pending".into();
                self.store.add_event(
                    "info",
                    "discovery",
                    &mac,
                    &format!(
                        "New switch {} ready for adoption ({})",
                        spec.display_name, dev.ip
                    ),
                );
            }
        }

        if let Err(err) = self.store.upsert_device(&dev) {
            tracing::warn!("[inform] upsert device error: {err}");
            return None;
        }
        if p.update_duration >= 30 {
            self.store.update_upgrade_duration(&mac, p.update_duration);
        }

        // Analyze active ports, LLDP, and MAC FDB tables to detect uplink port and inter-switch trunks
        let (gw_mac, gw_switch_mac, local_mac) = self.store.get_gateway_and_local_macs();
        let all_devs = self.store.list_devices().unwrap_or_default();
        let managed_switches: HashMap<String, Device> = all_devs
            .into_iter()
            .map(|d| (normalize_mac(&d.mac), d))
            .collect();

        let mut lldp_by_port: HashMap<i32, Vec<String>> = HashMap::new();
        for l in &p.lldp_table {
            if l.local_port_idx > 0 {
                let cid = normalize_mac(&l.chassis_id);
                if !cid.is_empty() && cid != mac {
                    lldp_by_port.entry(l.local_port_idx).or_default().push(cid);
                }
            }
        }

        let mut active_up_ports = 0i32;
        let mut sole_active_port_idx = 0i32;
        let mut port_macs: HashMap<i32, Vec<String>> = HashMap::new();
        let mut port_mac_vlan: HashMap<(i32, String), i32> = HashMap::new();
        let mut port_peer_switches: HashMap<i32, HashSet<String>> = HashMap::new();
        let mut port_has_gw: HashSet<i32> = HashSet::new();
        let mut port_has_ctrl: HashSet<i32> = HashSet::new();
        let mut port_has_upstream_sw: HashSet<i32> = HashSet::new();
        let mut explicit_uplink_port = 0i32;

        for pt in &p.port_table {
            if pt.port_idx <= 0 {
                continue;
            }
            if pt.up {
                active_up_ports += 1;
                sole_active_port_idx = pt.port_idx;
            }
            if pt.is_uplink && pt.up && explicit_uplink_port == 0 {
                explicit_uplink_port = pt.port_idx;
            }

            let mut seen: HashSet<String> = HashSet::new();
            let mut add_mac = |raw: &str| {
                let m = normalize_mac(raw);
                if m.is_empty() || m == mac || !seen.insert(m.clone()) {
                    return;
                }
                port_macs.entry(pt.port_idx).or_default().push(m.clone());
                if !gw_mac.is_empty() && m == gw_mac {
                    port_has_gw.insert(pt.port_idx);
                }
                if !local_mac.is_empty() && m == local_mac {
                    port_has_ctrl.insert(pt.port_idx);
                }
                if let Some(peer) = managed_switches.get(&m) {
                    port_peer_switches
                        .entry(pt.port_idx)
                        .or_default()
                        .insert(m.clone());
                    // A peer switch is upstream if it is the gateway core switch or already has an active uplink.
                    if mac != gw_switch_mac
                        && (m == gw_switch_mac
                            || peer.ports.iter().any(|pp| pp.is_uplink && pp.link_up))
                    {
                        port_has_upstream_sw.insert(pt.port_idx);
                    }
                }
            };

            if let Some(lc) = &pt.last_connection {
                add_mac(&lc.mac);
            }
            for entry in &pt.mac_table {
                let norm = normalize_mac(&entry.mac);
                if entry.vlan > 0 && !norm.is_empty() && norm != mac {
                    // Record the FDB VLAN reported by the switch (prefer non-1 VLAN if present)
                    port_mac_vlan
                        .entry((pt.port_idx, norm))
                        .and_modify(|v| {
                            if *v <= 1 && entry.vlan > 1 {
                                *v = entry.vlan;
                            }
                        })
                        .or_insert(entry.vlan);
                }
                add_mac(&entry.mac);
            }
            if let Some(cids) = lldp_by_port.get(&pt.port_idx) {
                for cid in cids {
                    add_mac(cid);
                }
            }
        }

        // Determine the switch's effective uplink port in decreasing priority order
        let mut inferred_uplink_port = explicit_uplink_port;
        if inferred_uplink_port == 0 && active_up_ports == 1 {
            inferred_uplink_port = sole_active_port_idx;
        }
        if inferred_uplink_port == 0 {
            for pt in &p.port_table {
                if pt.up && port_has_gw.contains(&pt.port_idx) {
                    inferred_uplink_port = pt.port_idx;
                    break;
                }
            }
        }
        if inferred_uplink_port == 0 {
            for pt in &p.port_table {
                if pt.up && port_has_upstream_sw.contains(&pt.port_idx) {
                    inferred_uplink_port = pt.port_idx;
                    break;
                }
            }
        }
        if inferred_uplink_port == 0 {
            for pt in &p.port_table {
                let mac_count = port_macs.get(&pt.port_idx).map(Vec::len).unwrap_or(0);
                let has_peers = port_peer_switches
                    .get(&pt.port_idx)
                    .map(|s| !s.is_empty())
                    .unwrap_or(false);
                if pt.up && port_has_ctrl.contains(&pt.port_idx) && (mac_count > 1 || has_peers) {
                    inferred_uplink_port = pt.port_idx;
                    break;
                }
            }
        }

        // Prepare port batch, uplink clears, and FDB host links for a single SQLite transaction
        let mut ports_batch = Vec::with_capacity(p.port_table.len());
        let mut uplink_clears = Vec::new();
        let mut host_links = Vec::new();

        for pt in &p.port_table {
            if pt.port_idx <= 0 {
                continue;
            }
            let effective_uplink = pt.is_uplink || (pt.up && pt.port_idx == inferred_uplink_port);
            let peers = port_peer_switches.get(&pt.port_idx);
            let is_inter_switch_trunk = peers.map(|s| !s.is_empty()).unwrap_or(false);

            let last_mac = pt
                .last_connection
                .as_ref()
                .filter(|lc| !lc.mac.is_empty())
                .map(|lc| normalize_mac(&lc.mac))
                .unwrap_or_default();

            if pt.up {
                if effective_uplink {
                    if !is_inter_switch_trunk
                        && port_has_gw.contains(&pt.port_idx)
                        && !gw_mac.is_empty()
                    {
                        // Direct uplink to gateway: link only the gateway and clear stale links
                        uplink_clears.push(UplinkClear {
                            port_idx: pt.port_idx,
                            keep_gateway_mac: gw_mac.clone(),
                        });
                        host_links.push(HostPortLink {
                            host_mac: gw_mac.clone(),
                            port_idx: pt.port_idx,
                            only_if_unset: false,
                            vlan_id: 1,
                        });
                    } else {
                        // Uplink to another managed switch (or sole active port without direct gateway)
                        uplink_clears.push(UplinkClear {
                            port_idx: pt.port_idx,
                            keep_gateway_mac: String::new(),
                        });
                    }
                } else if is_inter_switch_trunk {
                    // Downlink trunk to a managed UniFi switch (e.g. Flex 8 P1 -> Flex 5):
                    // link the child switch without stealing hosts already assigned elsewhere.
                    if let Some(macs) = port_macs.get(&pt.port_idx) {
                        for m in macs {
                            if m == &gw_mac {
                                continue;
                            }
                            let is_peer = peers.map(|s| s.contains(m)).unwrap_or(false);
                            let vlan_id = port_mac_vlan
                                .get(&(pt.port_idx, m.clone()))
                                .copied()
                                .unwrap_or(0);
                            host_links.push(HostPortLink {
                                host_mac: m.clone(),
                                port_idx: pt.port_idx,
                                only_if_unset: !is_peer,
                                vlan_id,
                            });
                        }
                    }
                } else if let Some(macs) = port_macs.get(&pt.port_idx) {
                    // Standard access/edge port: link all seen hosts excluding gateway and managed switches
                    for m in macs {
                        if m == &gw_mac || managed_switches.contains_key(m) {
                            continue;
                        }
                        let vlan_id = port_mac_vlan
                            .get(&(pt.port_idx, m.clone()))
                            .copied()
                            .unwrap_or(0);
                        host_links.push(HostPortLink {
                            host_mac: m.clone(),
                            port_idx: pt.port_idx,
                            only_if_unset: false,
                            vlan_id,
                        });
                    }
                }
            }

            let media_label = normalize_media(&pt.media);
            // If the port is down (including an inactive combo SFP+ port 10), zero out live rates.
            let (rx_rate_bps, tx_rate_bps) = if pt.up {
                self.compute_port_rates(
                    &mac,
                    pt.port_idx,
                    pt.rx_bytes,
                    pt.tx_bytes,
                    pt.rx_bytes_r,
                    pt.tx_bytes_r,
                    p.inform_as_notif,
                )
            } else {
                (0, 0)
            };

            let poe_power = parse_float_any(pt.poe_power.as_ref());
            let poe_voltage = parse_float_any(pt.poe_voltage.as_ref());

            ports_batch.push(Port {
                device_mac: mac.clone(),
                port_idx: pt.port_idx,
                media: media_label.clone(),
                link_up: pt.up,
                link_speed_mbps: pt.speed,
                full_duplex: pt.full_duplex,
                is_uplink: effective_uplink,
                stp_state: pt.stp_state.clone(),
                rx_bytes: pt.rx_bytes,
                tx_bytes: pt.tx_bytes,
                rx_packets: pt.rx_packets,
                tx_packets: pt.tx_packets,
                rx_rate_bps,
                tx_rate_bps,
                rx_errors: pt.rx_errors,
                tx_errors: pt.tx_errors,
                rx_dropped: pt.rx_dropped,
                tx_dropped: pt.tx_dropped,
                poe_active: pt.poe_good || poe_power > 0.1,
                poe_power_w: poe_power,
                poe_voltage_v: poe_voltage,
                sfp_found: pt.sfp_found || (media_label == "SFP+" && pt.up),
                sfp_vendor: pt.sfp_vendor.clone(),
                peer_label: pt.peer_label.clone(),
                last_connected_mac: last_mac,
                ..Default::default()
            });
        }

        if let Err(err) = self.store.apply_inform_port_batch(
            &mac,
            &ports_batch,
            &uplink_clears,
            &host_links,
        ) {
            tracing::warn!("[inform] apply port batch warning for {mac}: {err}");
        }

        let updated = self.store.get_device(&mac).ok().flatten().unwrap_or(dev);
        Some((updated, p.cfg_version, p.default, p.inform_as_notif))
    }
}

/// Optionally extracts the remote peer address (compatible even without `ConnectInfo`).
struct PeerAddr(Option<SocketAddr>);

impl<S: Send + Sync> FromRequestParts<S> for PeerAddr {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        let addr = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0);
        Ok(Self(addr))
    }
}

async fn handle_healthz() -> (StatusCode, &'static str) {
    (StatusCode::OK, "ok")
}

/// Safely serves local `.bin` firmware files from `firmware_dir`.
async fn handle_download_firmware(
    State(server): State<InformServer>,
    PeerAddr(peer): PeerAddr,
    Path(filename): Path<String>,
) -> Response {
    if server.firmware_dir.as_os_str().is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(name) = FsPath::new(&filename).file_name().and_then(|n| n.to_str()) else {
        return (StatusCode::BAD_REQUEST, "invalid filename").into_response();
    };
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name != filename
    {
        return (StatusCode::BAD_REQUEST, "invalid filename").into_response();
    }

    let full_path = server.firmware_dir.join(name);
    let Ok(meta) = tokio::fs::metadata(&full_path).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !meta.is_file() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Ok(data) = tokio::fs::read(&full_path).await else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let remote = peer.map(|a| a.to_string()).unwrap_or_default();
    if let Some(addr) = peer {
        server
            .store
            .mark_upgrade_local_download_by_ip(&addr.ip().to_string());
    }
    tracing::info!("[inform] Serving local firmware {name} to {remote}");
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/octet-stream")],
        data,
    )
        .into_response()
}

/// Handles `POST /inform` requests and routes them to the upstream proxy or native controller.
async fn handle_inform(
    State(server): State<InformServer>,
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Response {
    let source_ip = peer.map(|a| a.ip().to_string()).unwrap_or_default();
    let settings = server.store.get_settings().unwrap_or_default();

    if settings.proxy_enabled && !settings.proxy_upstream_url.is_empty() {
        return server
            .handle_proxy_inform(&headers, raw_body, &source_ip, &settings)
            .await;
    }

    server.handle_native_inform(&raw_body, &source_ip, &settings)
}

// --- Inform payload JSON structures ---

#[derive(Debug, Deserialize)]
struct InformPayload {
    #[serde(default, deserialize_with = "de_default_on_null")]
    mac: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    model: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    hostname: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    ip: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    version: String,
    #[serde(
        default,
        rename = "cfgversion",
        deserialize_with = "de_default_on_null"
    )]
    cfg_version: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    inform_url: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    default: bool,
    #[serde(default, deserialize_with = "de_default_on_null")]
    inform_as_notif: bool,
    #[serde(default, deserialize_with = "de_i64_lenient")]
    uptime: i64,
    #[serde(default, deserialize_with = "de_i64_lenient")]
    update_duration: i64,
    #[serde(
        default,
        rename = "general_temperature",
        deserialize_with = "de_f64_lenient"
    )]
    general_temp: f64,
    #[serde(default, deserialize_with = "de_f64_lenient")]
    total_max_power: f64,
    #[serde(default, deserialize_with = "de_default_on_null")]
    power_input: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    locating: bool,
    #[serde(default, rename = "system-stats")]
    system_stats: Option<Value>,
    #[serde(default, deserialize_with = "de_default_on_null")]
    port_table: Vec<InformPortStatus>,
    #[serde(default, deserialize_with = "de_default_on_null")]
    lldp_table: Vec<InformLldpEntry>,
}

#[derive(Debug, Deserialize)]
struct InformLldpEntry {
    #[serde(default, deserialize_with = "de_default_on_null")]
    chassis_id: String,
    #[serde(default, deserialize_with = "de_i32_lenient")]
    local_port_idx: i32,
}

#[derive(Debug, Deserialize)]
struct InformPortStatus {
    #[serde(default, deserialize_with = "de_i32_lenient")]
    port_idx: i32,
    #[serde(default, deserialize_with = "de_default_on_null")]
    up: bool,
    #[serde(default, deserialize_with = "de_i32_lenient")]
    speed: i32,
    #[serde(default, deserialize_with = "de_default_on_null")]
    full_duplex: bool,
    #[serde(default, deserialize_with = "de_default_on_null")]
    is_uplink: bool,
    #[serde(default, deserialize_with = "de_default_on_null")]
    stp_state: String,
    #[serde(default, deserialize_with = "de_i64_lenient")]
    rx_bytes: i64,
    #[serde(default, deserialize_with = "de_i64_lenient")]
    tx_bytes: i64,
    #[serde(default, deserialize_with = "de_i64_lenient")]
    rx_packets: i64,
    #[serde(default, deserialize_with = "de_i64_lenient")]
    tx_packets: i64,
    #[serde(default, rename = "rx_bytes-r", deserialize_with = "de_f64_lenient")]
    rx_bytes_r: f64,
    #[serde(default, rename = "tx_bytes-r", deserialize_with = "de_f64_lenient")]
    tx_bytes_r: f64,
    #[serde(default, deserialize_with = "de_i64_lenient")]
    rx_errors: i64,
    #[serde(default, deserialize_with = "de_i64_lenient")]
    tx_errors: i64,
    #[serde(default, deserialize_with = "de_i64_lenient")]
    rx_dropped: i64,
    #[serde(default, deserialize_with = "de_i64_lenient")]
    tx_dropped: i64,
    #[serde(default, deserialize_with = "de_default_on_null")]
    poe_good: bool,
    #[serde(default)]
    poe_power: Option<Value>,
    #[serde(default)]
    poe_voltage: Option<Value>,
    #[serde(default, deserialize_with = "de_default_on_null")]
    sfp_found: bool,
    #[serde(default, deserialize_with = "de_default_on_null")]
    sfp_vendor: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    peer_label: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    media: String,
    #[serde(default)]
    last_connection: Option<InformLastConnection>,
    #[serde(default, deserialize_with = "de_default_on_null")]
    mac_table: Vec<InformMacEntry>,
}

#[derive(Debug, Deserialize)]
struct InformLastConnection {
    #[serde(default, deserialize_with = "de_default_on_null")]
    mac: String,
}

#[derive(Debug, Deserialize)]
struct InformMacEntry {
    #[serde(default, deserialize_with = "de_default_on_null")]
    mac: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    vlan: i32,
}

fn de_default_on_null<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn de_i32_lenient<'de, D>(deserializer: D) -> Result<i32, D::Error>
where
    D: Deserializer<'de>,
{
    let v = Option::<Value>::deserialize(deserializer)?;
    Ok(match v {
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f as i64))
            .unwrap_or(0) as i32,
        Some(Value::String(s)) => s.trim().parse::<i32>().unwrap_or(0),
        _ => 0,
    })
}

fn de_i64_lenient<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    let v = Option::<Value>::deserialize(deserializer)?;
    Ok(match v {
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_u64().map(|u| u as i64))
            .or_else(|| n.as_f64().map(|f| f as i64))
            .unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(0),
        _ => 0,
    })
}

fn de_f64_lenient<'de, D>(deserializer: D) -> Result<f64, D::Error>
where
    D: Deserializer<'de>,
{
    let v = Option::<Value>::deserialize(deserializer)?;
    Ok(parse_float_any(v.as_ref()))
}

// --- Parsing and normalization helpers ---

/// Extracts CPU and memory percentages from `system-stats` in object (`{"cpu":"13.0","mem":"83.0"}`) or array (`["13.0","83.0"]`) format.
fn parse_system_stats(raw: Option<&Value>) -> (f64, f64) {
    let Some(val) = raw else {
        return (0.0, 0.0);
    };
    match val {
        Value::Object(obj) => (parse_float_any(obj.get("cpu")), parse_float_any(obj.get("mem"))),
        Value::Array(arr) if arr.len() >= 2 => {
            (parse_float_any(arr.first()), parse_float_any(arr.get(1)))
        }
        _ => (0.0, 0.0),
    }
}

/// Converts UniFi media codes into human-readable labels.
fn normalize_media(m: &str) -> String {
    match m.trim().to_uppercase().as_str() {
        "2P5GE" => "2.5GbE".into(),
        "10GE" => "10GbE".into(),
        "SFP+" => "SFP+".into(),
        "GE" => "1GbE".into(),
        _ => m.to_string(),
    }
}

fn pretty_json(b: &[u8]) -> String {
    serde_json::from_slice::<Value>(b)
        .and_then(|v| serde_json::to_string_pretty(&v))
        .unwrap_or_else(|_| String::from_utf8_lossy(b).into_owned())
}

fn parse_float_any(v: Option<&Value>) -> f64 {
    match v {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(Value::String(s)) => s.trim().parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inform::packet::{FLAG_ENCRYPTED, FLAG_GCM};
    use crate::models::LANHost;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use serde_json::json;
    use tower::ServiceExt;

    #[test]
    fn test_downstream_switch_uplink_does_not_steal_lan_hosts() {
        let st = Store::open(":memory:").expect("open store");

        let flex8_mac = "8c:ed:e1:12:94:bd";
        let flex5_mac = "74:f9:2c:98:90:18";
        let gw_mac = "00:e2:69:5b:c0:be";
        let sisco_mac = "18:69:45:51:f9:28";
        let ap2_mac = "64:dd:68:37:33:7d";
        let xgs_mac = "f4:4d:5c:8a:c4:6c";
        let pc_studio_mac = "aa:bb:cc:dd:ee:02";

        // Seed gateway, controller, and LAN hosts (simulating stale incorrect links on Flex 5 P1)
        let seed_hosts = [
            LANHost {
                mac: gw_mac.into(),
                ip: "192.168.0.1".into(),
                hostname: "router.lan".into(),
                device_type: "gateway".into(),
                is_gateway: true,
                online: true,
                ..Default::default()
            },
            LANHost {
                mac: sisco_mac.into(),
                ip: "192.168.0.15".into(),
                hostname: "sisco".into(),
                device_type: "server".into(),
                is_local_host: true,
                online: true,
                switch_mac: flex5_mac.into(),
                switch_port: 1,
                ..Default::default()
            },
            LANHost {
                mac: ap2_mac.into(),
                ip: "192.168.0.6".into(),
                hostname: "nwa50ax-p-2.lan".into(),
                device_type: "ap".into(),
                online: true,
                switch_mac: flex5_mac.into(),
                switch_port: 1,
                ..Default::default()
            },
            LANHost {
                mac: xgs_mac.into(),
                ip: "192.168.0.4".into(),
                hostname: "XGS1210-12-ANN.lan".into(),
                device_type: "switch".into(),
                online: true,
                switch_mac: flex5_mac.into(),
                switch_port: 1,
                ..Default::default()
            },
            LANHost {
                mac: pc_studio_mac.into(),
                ip: "192.168.0.55".into(),
                hostname: "pc-studio.lan".into(),
                device_type: "workstation".into(),
                online: true,
                ..Default::default()
            },
        ];
        for h in &seed_hosts {
            st.upsert_lan_host(h).expect("seed host");
            if !h.switch_mac.is_empty() {
                st.link_host_to_switch_port(&h.mac, &h.switch_mac, h.switch_port, false)
                    .expect("link host");
            }
        }

        let srv = InformServer::new(st.clone(), PathBuf::new(), false);

        // 1. Flex 8 sends Inform (P9=GW uplink, P1=Flex 5, P2=AP2, P5=sisco, P8=XGS1210)
        let flex8_payload = serde_json::to_vec(&json!({
            "mac": flex8_mac,
            "model": "USWED36",
            "hostname": "USW-Flex-2.5G-8",
            "ip": "192.168.0.65",
            "version": "2.1.8.971",
            "lldp_table": [
                {"chassis_id": flex5_mac, "port_id": "Port 1", "local_port_idx": 1, "is_wired": true}
            ],
            "port_table": [
                {"port_idx": 1, "up": true, "speed": 2500, "is_uplink": false, "mac_table": [{"mac": flex5_mac}]},
                {"port_idx": 2, "up": true, "speed": 2500, "is_uplink": false, "mac_table": [{"mac": ap2_mac}]},
                {"port_idx": 5, "up": true, "speed": 2500, "is_uplink": false, "mac_table": [{"mac": sisco_mac}]},
                {"port_idx": 8, "up": true, "speed": 2500, "is_uplink": false, "mac_table": [{"mac": xgs_mac}]},
                {"port_idx": 9, "up": true, "speed": 2500, "is_uplink": true, "mac_table": [{"mac": gw_mac}]},
            ],
        }))
        .unwrap();
        srv.ingest_telemetry(&flex8_payload, "192.168.0.65", false);

        // 2. Scenario 1: Flex 5 sends Inform with ONLY P1 up and is_uplink=false seeing all upstream MACs
        let flex5_sole_port_payload = serde_json::to_vec(&json!({
            "mac": flex5_mac,
            "model": "USM25G5",
            "hostname": "USW-Flex-2.5G-5",
            "ip": "192.168.0.93",
            "inform_ip": "192.168.0.15",
            "version": "2.1.8.971",
            "lldp_table": [
                {"chassis_id": flex8_mac, "port_id": "Port 1", "local_port_idx": 1, "is_wired": true}
            ],
            "port_table": [
                {
                    "port_idx": 1,
                    "up": true,
                    "speed": 2500,
                    "is_uplink": false,
                    "mac_table": [
                        {"mac": flex8_mac},
                        {"mac": sisco_mac},
                        {"mac": ap2_mac},
                        {"mac": xgs_mac},
                    ],
                },
                {"port_idx": 2, "up": false, "speed": 0, "is_uplink": false},
            ],
        }))
        .unwrap();
        srv.ingest_telemetry(&flex5_sole_port_payload, "192.168.0.93", false);
        srv.ingest_telemetry(&flex8_payload, "192.168.0.65", false);

        // Verify that Flex 5 P1 is inferred as Uplink
        let f5p1 = st.get_port(flex5_mac, 1).unwrap().unwrap();
        assert!(f5p1.is_uplink, "Flex 5 P1 should have is_uplink=true");

        let check_host_port = |mac: &str, want_sw: &str, want_port: i32| {
            let h = st.get_lan_host(mac).unwrap().unwrap();
            assert_eq!(
                (h.switch_mac.as_str(), h.switch_port),
                (want_sw, want_port),
                "host {mac} linked to ({}, P{}), expected ({want_sw}, P{want_port})",
                h.switch_mac,
                h.switch_port
            );
        };

        check_host_port(gw_mac, flex8_mac, 9);
        check_host_port(flex5_mac, flex8_mac, 1);
        check_host_port(ap2_mac, flex8_mac, 2);
        check_host_port(sisco_mac, flex8_mac, 5);
        check_host_port(xgs_mac, flex8_mac, 8);

        // 3. Scenario 2: pc-studio connected to Flex 5 P2 (2 active ports, P1 still is_uplink=false)
        //    and Flex 8 P1 sees both Flex 5 and pc-studio in its FDB.
        let flex5_two_ports_payload = serde_json::to_vec(&json!({
            "mac": flex5_mac,
            "model": "USM25G5",
            "hostname": "USW-Flex-2.5G-5",
            "ip": "192.168.0.93",
            "inform_ip": "192.168.0.15",
            "version": "2.1.8.971",
            "lldp_table": [
                {"chassis_id": flex8_mac, "port_id": "Port 1", "local_port_idx": 1, "is_wired": true}
            ],
            "port_table": [
                {
                    "port_idx": 1,
                    "up": true,
                    "speed": 2500,
                    "is_uplink": false,
                    "mac_table": [
                        {"mac": flex8_mac},
                        {"mac": sisco_mac},
                        {"mac": ap2_mac},
                        {"mac": xgs_mac},
                    ],
                },
                {
                    "port_idx": 2,
                    "up": true,
                    "speed": 2500,
                    "is_uplink": false,
                    "mac_table": [{"mac": pc_studio_mac}],
                },
            ],
        }))
        .unwrap();
        let flex8_with_downstream_client = serde_json::to_vec(&json!({
            "mac": flex8_mac,
            "model": "USWED36",
            "hostname": "USW-Flex-2.5G-8",
            "ip": "192.168.0.65",
            "version": "2.1.8.971",
            "lldp_table": [
                {"chassis_id": flex5_mac, "port_id": "Port 1", "local_port_idx": 1, "is_wired": true}
            ],
            "port_table": [
                {"port_idx": 1, "up": true, "speed": 2500, "is_uplink": false, "mac_table": [{"mac": flex5_mac}, {"mac": pc_studio_mac}]},
                {"port_idx": 2, "up": true, "speed": 2500, "is_uplink": false, "mac_table": [{"mac": ap2_mac}]},
                {"port_idx": 5, "up": true, "speed": 2500, "is_uplink": false, "mac_table": [{"mac": sisco_mac}]},
                {"port_idx": 8, "up": true, "speed": 2500, "is_uplink": false, "mac_table": [{"mac": xgs_mac}]},
                {"port_idx": 9, "up": true, "speed": 2500, "is_uplink": true, "mac_table": [{"mac": gw_mac}]},
            ],
        }))
        .unwrap();

        // Run both inform orders to verify there is no flapping
        srv.ingest_telemetry(&flex5_two_ports_payload, "192.168.0.93", false);
        srv.ingest_telemetry(&flex8_with_downstream_client, "192.168.0.65", false);

        check_host_port(pc_studio_mac, flex5_mac, 2);
        check_host_port(flex5_mac, flex8_mac, 1);
        check_host_port(sisco_mac, flex8_mac, 5);
        check_host_port(xgs_mac, flex8_mac, 8);

        srv.ingest_telemetry(&flex8_with_downstream_client, "192.168.0.65", false);
        srv.ingest_telemetry(&flex5_two_ports_payload, "192.168.0.93", false);

        check_host_port(pc_studio_mac, flex5_mac, 2);
        check_host_port(flex5_mac, flex8_mac, 1);
        check_host_port(sisco_mac, flex8_mac, 5);
        check_host_port(xgs_mac, flex8_mac, 8);
    }

    #[test]
    fn test_parse_system_stats_object_and_array() {
        let obj = json!({"cpu": "13.0", "mem": "83.0"});
        assert_eq!(parse_system_stats(Some(&obj)), (13.0, 83.0));

        let arr = json!(["13.5", "82.5"]);
        assert_eq!(parse_system_stats(Some(&arr)), (13.5, 82.5));

        assert_eq!(parse_system_stats(None), (0.0, 0.0));
    }

    #[test]
    fn test_combo_sfp_down_zeroes_rates() {
        let st = Store::open(":memory:").unwrap();
        let srv = InformServer::new(st.clone(), PathBuf::new(), false);
        let mac = "8c:ed:e1:12:94:bd";

        // Simulate an SFP+ port 10 with non-zero rates that subsequently goes down
        let up_payload = serde_json::to_vec(&json!({
            "mac": mac,
            "model": "USWED36",
            "port_table": [
                {"port_idx": 10, "up": true, "media": "SFP+", "rx_bytes-r": 1250.0, "tx_bytes-r": 2500.0}
            ]
        }))
        .unwrap();
        srv.ingest_telemetry(&up_payload, "192.168.0.65", false);
        let p10 = st.get_port(mac, 10).unwrap().unwrap();
        assert_eq!(p10.rx_rate_bps, 10_000);
        assert_eq!(p10.tx_rate_bps, 20_000);

        let down_payload = serde_json::to_vec(&json!({
            "mac": mac,
            "model": "USWED36",
            "port_table": [
                {"port_idx": 10, "up": false, "media": "SFP+", "rx_bytes-r": 9999.0, "tx_bytes-r": 9999.0}
            ]
        }))
        .unwrap();
        srv.ingest_telemetry(&down_payload, "192.168.0.65", false);
        let p10_down = st.get_port(mac, 10).unwrap().unwrap();
        assert_eq!(p10_down.rx_rate_bps, 0);
        assert_eq!(p10_down.tx_rate_bps, 0);
    }

    #[tokio::test]
    async fn test_router_tnbu_uncompressed_response_and_healthz() {
        let st = Store::open(":memory:").unwrap();
        let fw_dir = tempfile::tempdir().unwrap();
        std::fs::write(fw_dir.path().join("USWED36.bin"), b"firmware-bytes").unwrap();

        let srv = InformServer::new(st, fw_dir.path().to_path_buf(), false);
        let app = srv.router();

        // /healthz
        let res = app
            .clone()
            .oneshot(Request::builder().uri("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = res.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"ok");

        // Valid /dl/firmware/{filename}
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/dl/firmware/USWED36.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = res.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"firmware-bytes");

        // Encrypted + compressed POST /inform -> encrypted but UNCOMPRESSED response
        let mac = "74:ac:b9:25:05:11";
        let inform_json = serde_json::to_vec(&json!({
            "mac": mac,
            "model": "USWED35",
            "version": "2.1.8",
            "default": true,
            "system-stats": {"cpu": "13.0", "mem": "83.0"}
        }))
        .unwrap();
        let req_flags = FLAG_ENCRYPTED | FLAG_GCM | FLAG_ZLIB;
        let encoded_req =
            encode_packet(mac, req_flags, DEFAULT_AUTH_KEY_HEX, &inform_json).unwrap();

        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/inform")
                    .header("content-type", "application/x-binary")
                    .body(Body::from(encoded_req))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let resp_bytes = res.into_body().collect().await.unwrap().to_bytes();
        let (_, resp_flags, _) = peek_header(&resp_bytes).unwrap();
        assert_eq!(resp_flags & (FLAG_ZLIB | FLAG_SNAPPY), 0);
        assert_eq!(resp_flags, FLAG_ENCRYPTED | FLAG_GCM);

        let resp_pkt = decode_packet(&resp_bytes, DEFAULT_AUTH_KEY_HEX).unwrap();
        let resp_val: Value = serde_json::from_slice(&resp_pkt.payload).unwrap();
        assert_eq!(resp_val["_type"], "noop");
    }

    #[test]
    fn test_set_param_debounce_and_upgrade_state_machine() {
        let st = Store::open(":memory:").unwrap();
        let srv = InformServer::new(st, PathBuf::new(), false);
        let mac = "74:ac:b9:25:05:11";

        // 15s debounce: same cfgversion blocked, new cfgversion allowed
        assert!(srv.should_send_set_param(mac, "cfg-1"));
        assert!(!srv.should_send_set_param(mac, "cfg-1"));
        assert!(srv.should_send_set_param(mac, "cfg-2"));

        // Upgrade state machine: stays in progress during the first 15s even if version changes
        srv.mark_upgrading(mac, "2.1.6", 5000);
        assert!(!srv.upgrade_completed(mac, "2.1.8", 100));

        // Simulate elapsed > 15s: version change or uptime drop completes the upgrade
        {
            let mut guard = srv.state.lock().unwrap();
            guard.upgrading.get_mut(mac).unwrap().started_at =
                Instant::now() - Duration::from_secs(20);
        }
        assert!(!srv.upgrade_completed(mac, "2.1.6", 5020));
        assert!(srv.upgrade_completed(mac, "2.1.8", 5025));
        assert!(srv.upgrade_completed(mac, "2.1.8", 5025));
    }

    #[test]
    fn test_fdb_vlan_propagation_and_vlan1_preservation() {
        let st = Store::open(":memory:").unwrap();
        let flex8 = "8c:ed:e1:12:94:bd";
        let flex5 = "74:f9:2c:98:90:18";
        let gw = "00:e2:69:5b:c0:be";
        let tado = "ec:e5:12:00:00:04";
        let sisco = "18:69:45:51:f9:28";
        let pc_flex5 = "aa:bb:cc:00:00:05";

        st.upsert_lan_host(&LANHost {
            mac: gw.into(),
            ip: "192.168.0.1".into(),
            is_gateway: true,
            online: true,
            vlan_id: 1,
            ..Default::default()
        })
        .unwrap();
        st.upsert_lan_host(&LANHost {
            mac: sisco.into(),
            ip: "192.168.0.15".into(),
            is_local_host: true,
            online: true,
            vlan_id: 1,
            ..Default::default()
        })
        .unwrap();

        let srv = InformServer::new(st.clone(), PathBuf::new(), false);

        // Flex 5 reports a direct client on P2 in VLAN 4
        let flex5_payload = serde_json::to_vec(&serde_json::json!({
            "mac": flex5,
            "model": "USM25G5",
            "hostname": "USW-Flex-2.5G-5",
            "ip": "192.168.0.93",
            "version": "2.1.8.971",
            "lldp_table": [{"chassis_id": flex8, "port_id": "Port 1", "local_port_idx": 1, "is_wired": true}],
            "port_table": [
                {"port_idx": 1, "up": true, "speed": 2500, "is_uplink": false, "mac_table": [{"mac": flex8, "vlan": 1}, {"mac": gw, "vlan": 1}]},
                {"port_idx": 2, "up": true, "speed": 1000, "is_uplink": false, "mac_table": [{"mac": pc_flex5, "vlan": 4}]}
            ]
        }))
        .unwrap();

        // Flex 8 reports Tado on P3 in VLAN 4, sisco on P5 (vlan=0 omitted -> stays 1),
        // and on trunk P1 sees both Flex 5 and pc_flex5 (must not overwrite Flex 5 P2!)
        let flex8_payload = serde_json::to_vec(&serde_json::json!({
            "mac": flex8,
            "model": "USWED36",
            "hostname": "USW-Flex-2.5G-8",
            "ip": "192.168.0.65",
            "version": "2.1.8.971",
            "lldp_table": [{"chassis_id": flex5, "port_id": "Port 1", "local_port_idx": 1, "is_wired": true}],
            "port_table": [
                {"port_idx": 1, "up": true, "speed": 2500, "is_uplink": false, "mac_table": [{"mac": flex5, "vlan": 1}, {"mac": pc_flex5, "vlan": 1}]},
                {"port_idx": 3, "up": true, "speed": 100, "is_uplink": false, "mac_table": [{"mac": tado, "vlan": 4}]},
                {"port_idx": 5, "up": true, "speed": 2500, "is_uplink": false, "mac_table": [{"mac": sisco}]},
                {"port_idx": 9, "up": true, "speed": 2500, "is_uplink": true, "mac_table": [{"mac": gw, "vlan": 1}]}
            ]
        }))
        .unwrap();

        srv.ingest_telemetry(&flex8_payload, "192.168.0.65", false);
        srv.ingest_telemetry(&flex5_payload, "192.168.0.93", false);
        srv.ingest_telemetry(&flex8_payload, "192.168.0.65", false);

        // Tado has vlan_id=4, online=true, attached to Flex 8 P3
        let h_tado = st.get_lan_host(tado).unwrap().expect("tado host");
        assert_eq!(h_tado.vlan_id, 4);
        assert_eq!(h_tado.switch_mac, flex8);
        assert_eq!(h_tado.switch_port, 3);
        assert!(h_tado.online);

        // sisco preserves vlan_id=1 on Flex 8 P5
        let h_sisco = st.get_lan_host(sisco).unwrap().expect("sisco host");
        assert_eq!(h_sisco.vlan_id, 1);
        assert_eq!(h_sisco.switch_mac, flex8);
        assert_eq!(h_sisco.switch_port, 5);

        // pc_flex5 remains on Flex 5 P2 in VLAN 4 (not overwritten by trunk Flex 8 P1)
        let h_pc = st.get_lan_host(pc_flex5).unwrap().expect("pc_flex5 host");
        assert_eq!(h_pc.switch_mac, flex5);
        assert_eq!(h_pc.switch_port, 2);
        assert_eq!(h_pc.vlan_id, 4);
    }
}
