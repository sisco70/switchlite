//! Transient import of switches, VLANs, and clients from a local UniFi OS Server instance.

use std::collections::HashMap;
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use chrono::Utc;
use reqwest::header::{COOKIE, SET_COOKIE};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};

use crate::models::{normalize_mac, normalize_model, Device, LANHost, NetworkVLAN, Port};
use crate::netscan::oui::{classify_device, lookup_vendor};
use crate::store::Store;

const MAX_UOS_JSON_BYTES: usize = 8 * 1024 * 1024;

/// Summary of items imported from UniFi OS Server.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImportResult {
    pub devices_imported: usize,
    pub vlans_imported: usize,
    pub clients_imported: usize,
    pub device_names: Vec<String>,
}

/// Deserializes a JSON field using `Default` when it is `null` or missing (Go parity).
fn de_default_on_null<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Deserialize)]
struct NetConfResp {
    #[serde(default, deserialize_with = "de_default_on_null")]
    data: Vec<NetConfItem>,
}

#[derive(Deserialize)]
struct NetConfItem {
    #[serde(default, deserialize_with = "de_default_on_null")]
    name: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    vlan_enabled: bool,
    #[serde(default, deserialize_with = "de_default_on_null")]
    vlan: i32,
    #[serde(default, deserialize_with = "de_default_on_null")]
    ip_subnet: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    purpose: String,
}

#[derive(Deserialize)]
struct StatDeviceResp {
    #[serde(default, deserialize_with = "de_default_on_null")]
    data: Vec<StatDeviceItem>,
}

#[derive(Deserialize)]
struct StatDeviceItem {
    #[serde(default, deserialize_with = "de_default_on_null")]
    mac: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    name: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    hostname: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    model: String,
    #[serde(rename = "type", default, deserialize_with = "de_default_on_null")]
    dev_type: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    ip: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    version: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    cfgversion: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    inform_url: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    x_authkey: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    uptime: i64,
    #[serde(default, deserialize_with = "de_default_on_null")]
    jumboframe_enabled: bool,
    #[serde(default, deserialize_with = "de_default_on_null")]
    stp_version: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    stp_priority: i32,
    #[serde(default, deserialize_with = "de_default_on_null")]
    port_table: Vec<StatPortItem>,
}

#[derive(Deserialize)]
struct StatPortItem {
    #[serde(default, deserialize_with = "de_default_on_null")]
    port_idx: i32,
    #[serde(default, deserialize_with = "de_default_on_null")]
    media: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    up: bool,
    #[serde(default, deserialize_with = "de_default_on_null")]
    speed: i32,
    #[serde(default, deserialize_with = "de_default_on_null")]
    full_duplex: bool,
    #[serde(default, deserialize_with = "de_default_on_null")]
    is_uplink: bool,
    #[serde(default, deserialize_with = "de_default_on_null")]
    stp_state: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    rx_bytes: i64,
    #[serde(default, deserialize_with = "de_default_on_null")]
    tx_bytes: i64,
    #[serde(default, deserialize_with = "de_default_on_null")]
    rx_packets: i64,
    #[serde(default, deserialize_with = "de_default_on_null")]
    tx_packets: i64,
    #[serde(rename = "rx_bytes-r", default, deserialize_with = "de_default_on_null")]
    rx_bytes_r: f64,
    #[serde(rename = "tx_bytes-r", default, deserialize_with = "de_default_on_null")]
    tx_bytes_r: f64,
    #[serde(default, deserialize_with = "de_default_on_null")]
    rx_errors: i64,
    #[serde(default, deserialize_with = "de_default_on_null")]
    tx_errors: i64,
    #[serde(default)]
    last_connection: Option<LastConnectionItem>,
}

#[derive(Deserialize)]
struct LastConnectionItem {
    #[serde(default, deserialize_with = "de_default_on_null")]
    mac: String,
}

#[derive(Deserialize)]
struct StatStaResp {
    #[serde(default, deserialize_with = "de_default_on_null")]
    data: Vec<StatStaItem>,
}

#[derive(Deserialize)]
struct StatStaItem {
    #[serde(default, deserialize_with = "de_default_on_null")]
    mac: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    ip: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    hostname: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    name: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    oui: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    sw_mac: String,
    #[serde(default, deserialize_with = "de_default_on_null")]
    sw_port: i32,
}

/// Authenticates transiently (password is never saved) against a local UniFi OS Server,
/// extracting adopted switches with `x_authkey`, VLANs, ports, and wired clients for zero-reset migration.
pub async fn import_from_uos(
    store: &Store,
    base_url: &str,
    username: &str,
    password: &str,
) -> Result<ImportResult> {
    let base_url = base_url.trim().trim_end_matches('/');
    let username = if username.is_empty() { "admin" } else { username };

    // Local self-signed certificate from UniFi OS
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(12))
        .build()?;

    // 1. Authenticate with UniFi OS Server and manually collect session cookies
    let login_body = serde_json::json!({
        "username": username,
        "password": password,
        "rememberMe": false,
    });
    let resp = client
        .post(format!("{base_url}/api/auth/login"))
        .json(&login_body)
        .send()
        .await
        .map_err(|err| anyhow!("connection to {base_url} failed: {err}"))?;

    if resp.status() != reqwest::StatusCode::OK {
        let code = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        let snippet: String = body.trim().chars().take(512).collect();
        bail!("UniFi OS login failed (HTTP {code}): {snippet}");
    }

    let mut cookies = HashMap::new();
    collect_cookies(resp.headers(), &mut cookies);
    let _ = resp.bytes().await;

    let mut res = ImportResult::default();

    // 2. Import VLANs (rest/networkconf)
    if let Ok(net_resp) = fetch_json::<NetConfResp>(
        &client,
        &mut cookies,
        &format!("{base_url}/proxy/network/api/s/default/rest/networkconf"),
    )
    .await
    {
        let palette = [
            "#006FFF", "#00C48C", "#F59E0B", "#8B5CF6", "#06B6D4", "#EC4899",
        ];
        for (i, n) in net_resp.data.into_iter().enumerate() {
            let vid = if n.vlan_enabled && n.vlan > 0 {
                n.vlan
            } else {
                1
            };
            let _ = store.upsert_vlan(&NetworkVLAN {
                id: 0,
                vlan_id: vid,
                name: n.name,
                subnet: n.ip_subnet,
                color: palette[i % palette.len()].to_string(),
                is_default: vid == 1,
                description: format!("Imported from UniFi OS ({})", n.purpose),
            });
            res.vlans_imported += 1;
        }
    }

    // 3. Import switches (stat/device), including x_authkey and cfgversion
    let dev_resp: StatDeviceResp = fetch_json(
        &client,
        &mut cookies,
        &format!("{base_url}/proxy/network/api/s/default/stat/device"),
    )
    .await
    .map_err(|err| anyhow!("failed to read devices: {err}"))?;

    for d in dev_resp.data {
        if d.dev_type != "usw" {
            continue;
        }
        let spec = normalize_model(&d.model);
        let name = if !d.name.is_empty() {
            d.name
        } else if !d.hostname.is_empty() {
            d.hostname
        } else {
            spec.display_name.clone()
        };

        let now = Utc::now();
        let auth_key = d.x_authkey.trim().to_lowercase();
        let dev = Device {
            mac: normalize_mac(&d.mac),
            name: name.clone(),
            model: spec.code.clone(),
            platform: spec.platform.clone(),
            display_model: spec.display_name.clone(),
            ip: d.ip,
            version: d.version,
            state: "connected".into(),
            auth_key: auth_key.clone(),
            cfg_version: d.cfgversion.clone(),
            expected_cfg_version: d.cfgversion, // Match current cfgversion for seamless cutover
            inform_url: d.inform_url,
            uptime: d.uptime,
            jumbo_frames: d.jumboframe_enabled,
            stp_status: true,
            stp_version: d.stp_version,
            stp_priority: d.stp_priority,
            led_enabled: true,
            adopted_at: Some(now),
            last_seen: now,
            ..Default::default()
        };

        if store.upsert_device(&dev).is_err() {
            continue;
        }

        for pt in d.port_table {
            let last_mac = pt
                .last_connection
                .as_ref()
                .map(|lc| normalize_mac(&lc.mac))
                .unwrap_or_default();

            let _ = store.update_port_telemetry(
                &dev.mac,
                &Port {
                    port_idx: pt.port_idx,
                    media: pt.media,
                    link_up: pt.up,
                    link_speed_mbps: pt.speed,
                    full_duplex: pt.full_duplex,
                    is_uplink: pt.is_uplink,
                    stp_state: pt.stp_state,
                    rx_bytes: pt.rx_bytes,
                    tx_bytes: pt.tx_bytes,
                    rx_packets: pt.rx_packets,
                    tx_packets: pt.tx_packets,
                    rx_rate_bps: (pt.rx_bytes_r * 8.0) as i64,
                    tx_rate_bps: (pt.tx_bytes_r * 8.0) as i64,
                    rx_errors: pt.rx_errors,
                    tx_errors: pt.tx_errors,
                    last_connected_mac: last_mac.clone(),
                    ..Default::default()
                },
            );

            if !last_mac.is_empty() {
                let _ = store.link_host_to_switch_port(
                    &last_mac,
                    &dev.mac,
                    pt.port_idx,
                    pt.is_uplink,
                );
            }
        }

        res.devices_imported += 1;
        res.device_names.push(format!(
            "{} ({}, authkey={})",
            name,
            spec.platform,
            !auth_key.is_empty()
        ));
    }

    // 4. Import wired clients (stat/sta) to enrich topology correlations
    if let Ok(sta_resp) = fetch_json::<StatStaResp>(
        &client,
        &mut cookies,
        &format!("{base_url}/proxy/network/api/s/default/stat/sta"),
    )
    .await
    {
        for c in sta_resp.data {
            let mac = normalize_mac(&c.mac);
            if mac.is_empty() {
                continue;
            }
            let vendor = if c.oui.is_empty() {
                lookup_vendor(&mac)
            } else {
                c.oui
            };
            let host_name = if c.name.is_empty() {
                c.hostname
            } else {
                c.name
            };
            let device_type = classify_device(&vendor, &host_name, "", false).to_string();

            let _ = store.upsert_lan_host(&LANHost {
                mac,
                ip: c.ip,
                hostname: host_name,
                vendor,
                device_type,
                online: true,
                switch_mac: normalize_mac(&c.sw_mac),
                switch_port: c.sw_port,
                vlan_id: 1,
                sources: "unifi-fdb".into(),
                ..Default::default()
            });
            res.clients_imported += 1;
        }
    }

    store.add_event(
        "success",
        "migration",
        "",
        &format!(
            "Import from UniFi OS ({base_url}) completed: {} switches, {} VLANs, {} clients",
            res.devices_imported, res.vlans_imported, res.clients_imported
        ),
    );
    Ok(res)
}

/// Performs an authenticated GET with a manual `Cookie` header and decodes the JSON response (max 8 MB).
async fn fetch_json<T: DeserializeOwned>(
    client: &reqwest::Client,
    cookies: &mut HashMap<String, String>,
    url: &str,
) -> Result<T> {
    let mut req = client.get(url);
    if !cookies.is_empty() {
        req = req.header(COOKIE, build_cookie_header(cookies));
    }

    let mut resp = req.send().await?;
    collect_cookies(resp.headers(), cookies);

    if resp.status() != reqwest::StatusCode::OK {
        bail!("GET {} -> HTTP {}", url, resp.status().as_u16());
    }

    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if body.len() + chunk.len() > MAX_UOS_JSON_BYTES {
            bail!("JSON response from {url} exceeded 8 MB limit");
        }
        body.extend_from_slice(&chunk);
    }

    Ok(serde_json::from_slice(&body)?)
}

/// Extracts `name=value` pairs from received `Set-Cookie` headers.
fn collect_cookies(headers: &reqwest::header::HeaderMap, jar: &mut HashMap<String, String>) {
    for val in headers.get_all(SET_COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        let Some(first_part) = raw.split(';').next() else {
            continue;
        };
        if let Some((name, value)) = first_part.trim().split_once('=') {
            let k = name.trim();
            if !k.is_empty() {
                jar.insert(k.to_string(), value.trim().to_string());
            }
        }
    }
}

/// Builds the HTTP `Cookie` header value.
fn build_cookie_header(jar: &HashMap<String, String>) -> String {
    jar.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, HeaderValue};

    #[test]
    fn collect_and_build_cookie_header() {
        let mut headers = HeaderMap::new();
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("TOKEN=abc123; Path=/; HttpOnly; Secure"),
        );
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("csrf_token=xyz; Path=/"),
        );

        let mut jar = HashMap::new();
        collect_cookies(&headers, &mut jar);
        assert_eq!(jar.get("TOKEN").map(String::as_str), Some("abc123"));
        assert_eq!(jar.get("csrf_token").map(String::as_str), Some("xyz"));

        let hdr = build_cookie_header(&jar);
        assert!(hdr.contains("TOKEN=abc123"));
        assert!(hdr.contains("csrf_token=xyz"));
    }

    #[test]
    fn null_tolerant_deserialization() {
        let raw = r#"{"data":[{"mac":"aa:bb:cc:dd:ee:ff","name":null,"model":"USWED36","type":"usw","stp_priority":null,"port_table":[{"port_idx":1,"rx_bytes-r":null}]}]}"#;
        let parsed: StatDeviceResp = serde_json::from_str(raw).expect("parse with null");
        assert_eq!(parsed.data.len(), 1);
        assert_eq!(parsed.data[0].name, "");
        assert_eq!(parsed.data[0].stp_priority, 0);
        assert_eq!(parsed.data[0].port_table[0].rx_bytes_r, 0.0);
    }
}
