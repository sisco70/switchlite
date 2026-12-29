//! Generator for `noop`, `setparam` (`mgmt_cfg`/`system_cfg`), and command payloads for UniFi Flex 2.5G switches.

use crate::models::{compare_versions, AppSettings, Device, DeviceCommand, NetworkVLAN};
use chrono::Utc;
use serde_json::{json, Map, Value};
use std::cmp::Ordering;
use std::collections::HashSet;
use std::fmt::Write as _;
use url::{Host, Url};

/// Returns the standard heartbeat acknowledgement (`noop`) payload.
pub fn build_noop_response() -> Value {
    json!({
        "_type": "noop",
        "interval": 10,
        "server_time_in_utc": Utc::now().timestamp().to_string(),
    })
}

/// Generates compact `mgmt_cfg` and `system_cfg` blocks verified for Ubiquiti
/// Flex 2.5G firmware (`USWED35` / `USWED36` / `USWED37`). When `initial_adopt=true`, emits a
/// minimal adoption payload (~350B) for fast, reliable pairing on ESP32 switches.
pub fn build_set_param_response(
    dev: &Device,
    vlans: &[NetworkVLAN],
    settings: &AppSettings,
    initial_adopt: bool,
) -> Value {
    let cfg_ver = if dev.expected_cfg_version.is_empty() {
        "0000000000000001"
    } else {
        dev.expected_cfg_version.as_str()
    };

    let mut inform_url = settings.controller_inform_url.trim();
    if inform_url.is_empty() {
        inform_url = dev.inform_url.as_str();
    }
    if inform_url.is_empty() {
        inform_url = "http://unifi:8080/inform";
    }

    let ctrl_host = parse_host_or_default(inform_url);

    let adopt_ver = if initial_adopt {
        // Use a bootstrap cfgversion during default=true pairing so the subsequent
        // non-default heartbeat automatically receives the full system_cfg (ports/VLANs/STP).
        let mut v = format!("init-{cfg_ver}");
        if v.len() > 16 {
            v.truncate(16);
        }
        v
    } else {
        cfg_ver.to_string()
    };

    let mut mgmt = String::new();
    let _ = writeln!(mgmt, "authkey={}", dev.auth_key);
    let _ = writeln!(mgmt, "cfgversion={adopt_ver}");
    let _ = writeln!(mgmt, "inform_url={inform_url}");
    let _ = writeln!(mgmt, "mgmt_url=https://{ctrl_host}:8443/manage/site/default");
    let _ = writeln!(mgmt, "stun_url=stun://{ctrl_host}:3478/");
    let _ = writeln!(mgmt, "led_enabled={}", dev.led_enabled);
    let _ = writeln!(mgmt, "use_aes_gcm=true");
    let _ = writeln!(mgmt, "selfrun_guest_mode=pass");
    let _ = writeln!(mgmt, "report_crash=false");

    let mut sys = String::new();
    let spec = dev.spec();
    let _ = writeln!(sys, "resolv.host.1.name={}", sanitize_cfg_value(&dev.name));

    if initial_adopt {
        // Compact yet reboot-safe initial configuration: explicitly enable all ports
        // with autoneg, because USWED36 firmware disables ports lacking status=enabled on reboot.
        let _ = writeln!(sys, "dhcpc.1.status=enabled");
        let _ = writeln!(sys, "switch.managementvlan=1");
        for idx in 1..=spec.port_count {
            let _ = writeln!(sys, "switch.port.{idx}.status=enabled");
            let _ = writeln!(sys, "switch.port.{idx}.autoneg=enabled");
        }
        return json!({
            "_type": "setparam",
            "cfgversion": adopt_ver,
            "mgmt_cfg": mgmt,
            "system_cfg": sys,
            "blocked_sta": "",
            "server_time_in_utc": Utc::now().timestamp().to_string(),
        });
    }

    // Management IP mode (emits static keys only when static; DHCP is the default)
    if dev.ip_mode == "static" && !dev.static_ip.is_empty() {
        let _ = writeln!(sys, "dhcpc.1.status=disabled");
        let _ = writeln!(sys, "netconf.1.ip={}", sanitize_cfg_value(&dev.static_ip));
        let nm = if dev.static_netmask.is_empty() {
            "255.255.255.0"
        } else {
            dev.static_netmask.as_str()
        };
        let _ = writeln!(sys, "netconf.1.netmask={}", sanitize_cfg_value(nm));
        if !dev.static_gateway.is_empty() {
            let _ = writeln!(
                sys,
                "route.1.gateway={}",
                sanitize_cfg_value(&dev.static_gateway)
            );
        }
        if !dev.static_dns1.is_empty() {
            let _ = writeln!(
                sys,
                "resolv.nameserver.1.ip={}",
                sanitize_cfg_value(&dev.static_dns1)
            );
        }
    } else {
        let _ = writeln!(sys, "dhcpc.1.status=enabled");
    }

    // Global switch configuration (only essential keys supported by USWED36)
    let mgmt_vlan = if dev.management_vlan <= 0 {
        1
    } else {
        dev.management_vlan
    };
    let _ = writeln!(sys, "switch.managementvlan={mgmt_vlan}");

    if spec.supports_jumbo && dev.jumbo_frames {
        let mtu = if dev.mtu < 1500 { 9216 } else { dev.mtu };
        let _ = writeln!(sys, "switch.jumboframes=enabled");
        let _ = writeln!(sys, "switch.mtu={mtu}");
    }

    if spec.supports_stp {
        let stp_ver = if dev.stp_version.is_empty() {
            "rstp"
        } else {
            dev.stp_version.as_str()
        };
        let stp_prio = if dev.stp_priority <= 0 {
            32768
        } else {
            dev.stp_priority
        };
        let _ = writeln!(sys, "switch.stp.status={}", enabled_str(dev.stp_status));
        let _ = writeln!(sys, "switch.stp.version={stp_ver}");
        let _ = writeln!(sys, "switch.stp.priority={stp_prio}");
    }

    if spec.has_combo_sfp && !dev.combo_prefer.is_empty() && dev.combo_prefer != "auto" {
        match dev.combo_prefer.as_str() {
            "rj45" | "9" => {
                let _ = writeln!(sys, "switch.combo.9.prefer=9");
            }
            "sfp" | "10" => {
                let _ = writeln!(sys, "switch.combo.9.prefer=10");
            }
            _ => {}
        }
    }

    // Collect configured VLANs beyond the default VLAN 1
    let mut sorted_vlans = vlans.to_vec();
    sorted_vlans.sort_by_key(|v| v.vlan_id);
    let mut all_vlan_ids: Vec<i32> = sorted_vlans.iter().map(|v| v.vlan_id).collect();
    if all_vlan_ids.is_empty() {
        all_vlan_ids.push(1);
    }
    let has_custom_vlans = all_vlan_ids.len() > 1;

    // Global VLAN declarations expected by USWED36 before per-port rules
    let _ = writeln!(sys, "switch.vlan.untagged={mgmt_vlan}");
    let global_tagged = filter_out_vlan(&all_vlan_ids, mgmt_vlan);
    if !global_tagged.is_empty() {
        let _ = writeln!(sys, "switch.vlan.tagged={}", join_ints(&global_tagged));
    }

    // Detect whether the switch runs firmware v7.0+ (e.g. Flex 2.5G v7.4.12) to enable STP/Loop Protect keys
    let is_fw_7_plus = !dev.version.is_empty()
        && compare_versions(&dev.version, "7.0.0") != Ordering::Less;

    // Explicit per-port configuration (USWED36 requires explicit status/autoneg/opmode
    // so ports are not left disabled after rebooting from NVS/DCS flash).
    for p in &dev.ports {
        let is_mirror = spec.supports_mirror
            && p.op_mode == "mirror"
            && p.mirror_src_port > 0
            && p.mirror_src_port != p.port_idx;
        let _ = writeln!(
            sys,
            "switch.port.{}.status={}",
            p.port_idx,
            enabled_str(p.enabled)
        );

        if spec.supports_mirror {
            if p.op_mode == "mirror" && p.mirror_src_port > 0 && p.mirror_src_port != p.port_idx {
                let _ = writeln!(sys, "switch.port.{}.opmode=mirror", p.port_idx);
                let _ = writeln!(
                    sys,
                    "switch.port.{}.mirror_port={}",
                    p.port_idx, p.mirror_src_port
                );
            } else {
                let _ = writeln!(sys, "switch.port.{}.opmode=switch", p.port_idx);
            }
        }

        if !p.speed_mode.is_empty() && p.speed_mode != "auto" {
            let _ = writeln!(sys, "switch.port.{}.autoneg=disabled", p.port_idx);
            let _ = writeln!(sys, "switch.port.{}.speed={}", p.port_idx, p.speed_mode);
            let _ = writeln!(sys, "switch.port.{}.duplex=full", p.port_idx);
        } else {
            let _ = writeln!(sys, "switch.port.{}.autoneg=enabled", p.port_idx);
        }

        let native = if p.native_vlan_id <= 0 {
            1
        } else {
            p.native_vlan_id
        };
        let _ = writeln!(sys, "switch.port.{}.pvid={native}", p.port_idx);
        if native != 1 || has_custom_vlans || p.tagged_vlan_mode != "all" {
            let _ = writeln!(sys, "switch.port.{}.vlan.untagged={native}", p.port_idx);

            match p.tagged_vlan_mode.as_str() {
                "block_all" => {
                    let excluded = filter_out_vlan(&all_vlan_ids, native);
                    if !excluded.is_empty() {
                        let _ = writeln!(
                            sys,
                            "switch.port.{}.vlan.exclude={}",
                            p.port_idx,
                            join_ints(&excluded)
                        );
                    }
                }
                "custom" => {
                    let tagged = sanitize_vlan_list(&p.tagged_vlans, native);
                    if !tagged.is_empty() {
                        let _ = writeln!(sys, "switch.port.{}.vlan.tagged={tagged}", p.port_idx);
                    }
                    if !p.excluded_vlans.is_empty() {
                        let excl = sanitize_vlan_list(&p.excluded_vlans, native);
                        if !excl.is_empty() {
                            let _ = writeln!(sys, "switch.port.{}.vlan.exclude={excl}", p.port_idx);
                        }
                    }
                }
                _ => {
                    // "all" (trunk across all VLANs)
                    let tagged = filter_out_vlan(&all_vlan_ids, native);
                    if !tagged.is_empty() {
                        let _ = writeln!(
                            sys,
                            "switch.port.{}.vlan.tagged={}",
                            p.port_idx,
                            join_ints(&tagged)
                        );
                    }
                }
            }
        }

        if spec.supports_flow_ctrl && p.flow_ctrl {
            let _ = writeln!(sys, "switch.port.{}.flowctrl=enabled", p.port_idx);
        }
        if p.port_isolation {
            let _ = writeln!(sys, "switch.port.{}.isolation=enabled", p.port_idx);
        }
        if spec.supports_rate_limit && p.egress_limit_kbps > 0 {
            let _ = writeln!(
                sys,
                "switch.port.{}.egress_rate_limit_kbps={}",
                p.port_idx, p.egress_limit_kbps
            );
        }
        if spec.supports_storm_ctrl && p.storm_ctrl {
            let _ = writeln!(sys, "switch.port.{}.stormctrl.status=enabled", p.port_idx);
            if p.storm_bcast > 0 {
                let _ = writeln!(
                    sys,
                    "switch.port.{}.stormctrl.bcast={}",
                    p.port_idx, p.storm_bcast
                );
            }
            if p.storm_mcast > 0 {
                let _ = writeln!(
                    sys,
                    "switch.port.{}.stormctrl.mcast={}",
                    p.port_idx, p.storm_mcast
                );
            }
            if p.storm_ucast > 0 {
                let _ = writeln!(
                    sys,
                    "switch.port.{}.stormctrl.ucast={}",
                    p.port_idx, p.storm_ucast
                );
            }
        }
        if spec.supports_stp {
            let _ = writeln!(
                sys,
                "switch.port.{}.stp.port_mode={}",
                p.port_idx,
                enabled_str(p.stp_port_mode)
            );
        }
        // STP Edge, BPDU Guard, and Loop Protection (keepalive) flags introduced in Flex 2.5G v7.4+ firmware.
        // Emitted on v7.0+ switches or when customized by the user (full backward compatibility on v2.1.8).
        let edge_mode = match p.stp_edge_mode.as_str() {
            "enabled" => "enabled",
            "disabled" => "disabled",
            _ => "auto",
        };
        if is_fw_7_plus || edge_mode != "auto" || p.stp_bpdu_guard || p.loop_protect {
            if spec.supports_stp {
                let _ = writeln!(sys, "switch.port.{}.stp.edge={edge_mode}", p.port_idx);
                let _ = writeln!(
                    sys,
                    "switch.port.{}.stp.bpdu_guard={}",
                    p.port_idx,
                    enabled_str(p.stp_bpdu_guard)
                );
            }
            // Ubiquiti firmware forces loop protect disabled on mirror ports
            let keepalive = p.loop_protect && !is_mirror;
            let _ = writeln!(
                sys,
                "switch.port.{}.keepalive={}",
                p.port_idx,
                enabled_str(keepalive)
            );
        }
        if spec.has_poe_out && p.port_idx <= 8 && p.poe_mode == "off" {
            let _ = writeln!(sys, "switch.port.{}.poe=off", p.port_idx);
        }
    }

    json!({
        "_type": "setparam",
        "cfgversion": cfg_ver,
        "mgmt_cfg": mgmt,
        "system_cfg": sys,
        "blocked_sta": "",
        "server_time_in_utc": Utc::now().timestamp().to_string(),
    })
}

/// Generates the inform payload for commands supported by USWED36 firmware.
pub fn build_command_response(cmd: &DeviceCommand) -> Value {
    let ts = Utc::now().timestamp().to_string();
    let args: Map<String, Value> = serde_json::from_str(&cmd.args_json).unwrap_or_default();

    match cmd.cmd.as_str() {
        "reboot" => {
            let reboot_type = args
                .get("reboot_type")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("soft");
            json!({
                "_type": "reboot",
                "reboot_type": reboot_type,
                "server_time_in_utc": ts,
            })
        }
        "setdefault" => json!({
            "_type": "setdefault",
            "server_time_in_utc": ts,
        }),
        "upgrade" => {
            let mut resp = Map::new();
            resp.insert("_type".into(), json!("upgrade"));
            resp.insert("server_time_in_utc".into(), json!(ts));
            if let Some(v) = args.get("url").and_then(Value::as_str) {
                resp.insert("url".into(), json!(v));
            }
            if let Some(v) = args
                .get("version")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                resp.insert("version".into(), json!(v));
            }
            if let Some(v) = args
                .get("md5sum")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                resp.insert("md5sum".into(), json!(v));
            }
            Value::Object(resp)
        }
        "set-locate" => json!({
            "_type": "cmd",
            "cmd": "set-locate",
            "server_time_in_utc": ts,
        }),
        "unset-locate" => json!({
            "_type": "cmd",
            "cmd": "unset-locate",
            "server_time_in_utc": ts,
        }),
        "power-cycle" => {
            let port_idx = json_int(&args, "port")
                .or_else(|| json_int(&args, "port_idx"))
                .unwrap_or(0);
            json!({
                "_type": "cmd",
                "cmd": "power-cycle",
                "port": port_idx,
                "server_time_in_utc": ts,
            })
        }
        "clear-counters" => {
            let port_idx = json_int(&args, "port").unwrap_or(0);
            json!({
                "_type": "cmd",
                "cmd": "clear-counters",
                "port": port_idx,
                "server_time_in_utc": ts,
            })
        }
        "clear-all-counters" => json!({
            "_type": "cmd",
            "cmd": "clear-all-counters",
            "server_time_in_utc": ts,
        }),
        other => json!({
            "_type": "cmd",
            "cmd": other,
            "server_time_in_utc": ts,
        }),
    }
}

fn parse_host_or_default(inform_url: &str) -> String {
    if let Ok(u) = Url::parse(inform_url) {
        match u.host() {
            Some(Host::Domain(d)) if !d.is_empty() => return d.to_string(),
            Some(Host::Ipv4(ip)) => return ip.to_string(),
            Some(Host::Ipv6(ip)) => return ip.to_string(),
            _ => {}
        }
    }
    "unifi".to_string()
}

fn json_int(args: &Map<String, Value>, key: &str) -> Option<i64> {
    args.get(key)
        .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))
}

fn enabled_str(b: bool) -> &'static str {
    if b {
        "enabled"
    } else {
        "disabled"
    }
}

fn filter_out_vlan(ids: &[i32], skip: i32) -> Vec<i32> {
    ids.iter().copied().filter(|&id| id != skip).collect()
}

fn join_ints(ids: &[i32]) -> String {
    ids.iter()
        .map(i32::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// Validates and deduplicates a CSV list of VLAN IDs (1-4094), excluding `skip`.
fn sanitize_vlan_list(raw: &str, skip: i32) -> String {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for tok in raw.split(',') {
        let Ok(n) = tok.trim().parse::<i32>() else {
            continue;
        };
        if !(1..=4094).contains(&n) || n == skip || !seen.insert(n) {
            continue;
        }
        out.push(n.to_string());
    }
    out.join(",")
}

/// Strips line breaks from values intended for `system_cfg`.
fn sanitize_cfg_value(s: &str) -> String {
    s.replace(['\n', '\r'], " ").trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Port;

    fn sample_device() -> Device {
        let mut dev = Device {
            mac: "74:ac:b9:25:05:11".into(),
            name: "Switch Studio".into(),
            model: "USW-Flex-2.5G-5".into(),
            platform: "USWED35".into(),
            auth_key: "00112233445566778899aabbccddeeff".into(),
            expected_cfg_version: "1234567890abcdef".into(),
            led_enabled: true,
            management_vlan: 1,
            stp_status: true,
            stp_version: "rstp".into(),
            stp_priority: 32768,
            ..Default::default()
        };
        for idx in 1..=5 {
            dev.ports.push(Port {
                device_mac: dev.mac.clone(),
                port_idx: idx,
                enabled: idx != 4,
                native_vlan_id: 1,
                tagged_vlan_mode: "all".into(),
                speed_mode: "auto".into(),
                stp_port_mode: true,
                ..Default::default()
            });
        }
        dev
    }

    #[test]
    fn test_build_set_param_initial_adopt_and_full_provision() {
        let dev = sample_device();
        let settings = AppSettings {
            controller_inform_url: "http://192.168.1.10:8080/inform".into(),
            ..Default::default()
        };
        let vlans = vec![
            NetworkVLAN {
                id: 1,
                vlan_id: 1,
                name: "Default".into(),
                subnet: String::new(),
                color: String::new(),
                is_default: true,
                description: String::new(),
            },
            NetworkVLAN {
                id: 2,
                vlan_id: 20,
                name: "IoT".into(),
                subnet: String::new(),
                color: String::new(),
                is_default: false,
                description: String::new(),
            },
        ];

        // 1. Compact initial adoption
        let init_resp = build_set_param_response(&dev, &vlans, &settings, true);
        assert_eq!(init_resp["_type"], "setparam");
        assert_eq!(init_resp["cfgversion"], "init-1234567890a");
        let init_mgmt = init_resp["mgmt_cfg"].as_str().unwrap();
        assert!(init_mgmt.contains("authkey=00112233445566778899aabbccddeeff\n"));
        assert!(init_mgmt.contains("cfgversion=init-1234567890a\n"));
        assert!(init_mgmt.contains("inform_url=http://192.168.1.10:8080/inform\n"));
        assert!(init_mgmt.contains("mgmt_url=https://192.168.1.10:8443/manage/site/default\n"));
        assert!(init_mgmt.contains("stun_url=stun://192.168.1.10:3478/\n"));
        assert!(init_mgmt.contains("led_enabled=true\n"));
        assert!(init_mgmt.contains("use_aes_gcm=true\n"));

        let init_sys = init_resp["system_cfg"].as_str().unwrap();
        assert!(init_sys.contains("resolv.host.1.name=Switch Studio\n"));
        assert!(init_sys.contains("dhcpc.1.status=enabled\n"));
        assert!(init_sys.contains("switch.managementvlan=1\n"));
        assert!(init_sys.contains("switch.port.1.status=enabled\n"));
        assert!(init_sys.contains("switch.port.5.autoneg=enabled\n"));
        assert!(!init_sys.contains("switch.port.6.status=enabled\n"));

        // 2. Full provisioning
        let full_resp = build_set_param_response(&dev, &vlans, &settings, false);
        assert_eq!(full_resp["_type"], "setparam");
        assert_eq!(full_resp["cfgversion"], "1234567890abcdef");
        let full_sys = full_resp["system_cfg"].as_str().unwrap();
        assert!(full_sys.contains("switch.vlan.untagged=1\n"));
        assert!(full_sys.contains("switch.vlan.tagged=20\n"));
        assert!(full_sys.contains("switch.port.1.status=enabled\n"));
        assert!(full_sys.contains("switch.port.1.opmode=switch\n"));
        assert!(full_sys.contains("switch.port.1.autoneg=enabled\n"));
        assert!(full_sys.contains("switch.port.1.pvid=1\n"));
        assert!(full_sys.contains("switch.port.1.vlan.tagged=20\n"));
        assert!(full_sys.contains("switch.port.1.stp.port_mode=enabled\n"));
        assert!(full_sys.contains("switch.port.4.status=disabled\n"));
    }

    #[test]
    fn test_build_command_response_locate() {
        let now = Utc::now();
        let set_cmd = DeviceCommand {
            id: 1,
            device_mac: "74:ac:b9:25:05:11".into(),
            cmd: "set-locate".into(),
            args_json: "{}".into(),
            created_at: now,
        };
        let set_resp = build_command_response(&set_cmd);
        assert_eq!(set_resp["_type"], "cmd");
        assert_eq!(set_resp["cmd"], "set-locate");
        assert!(set_resp["server_time_in_utc"].as_str().is_some());

        let unset_cmd = DeviceCommand {
            id: 2,
            device_mac: "74:ac:b9:25:05:11".into(),
            cmd: "unset-locate".into(),
            args_json: String::new(),
            created_at: now,
        };
        let unset_resp = build_command_response(&unset_cmd);
        assert_eq!(unset_resp["_type"], "cmd");
        assert_eq!(unset_resp["cmd"], "unset-locate");
        assert!(unset_resp["server_time_in_utc"].as_str().is_some());
    }

    #[test]
    fn test_firmware_7_4_flags_and_2_1_8_backward_compat() {
        let settings = AppSettings::default();
        let vlans = vec![];

        // 1. Switch on v2.1.8.971 with defaults: must NOT emit 7.4+ keys (backward compatibility)
        let mut dev_old = sample_device();
        dev_old.version = "2.1.8.971".into();
        let resp_old = build_set_param_response(&dev_old, &vlans, &settings, false);
        let sys_old = resp_old["system_cfg"].as_str().unwrap();
        assert!(!sys_old.contains(".stp.edge="));
        assert!(!sys_old.contains(".stp.bpdu_guard="));
        assert!(!sys_old.contains(".keepalive="));

        // 2. Switch on v7.4.12.1073: emits stp.edge, stp.bpdu_guard, and keepalive for each port
        let mut dev_new = sample_device();
        dev_new.version = "7.4.12.1073".into();
        dev_new.ports[0].stp_edge_mode = "enabled".into();
        dev_new.ports[0].stp_bpdu_guard = true;
        dev_new.ports[0].loop_protect = true;
        dev_new.ports[1].stp_edge_mode = "disabled".into();
        // Port 3 in mirror mode with loop_protect=true -> keepalive must be forced disabled
        dev_new.ports[2].op_mode = "mirror".into();
        dev_new.ports[2].mirror_src_port = 1;
        dev_new.ports[2].loop_protect = true;

        let resp_new = build_set_param_response(&dev_new, &vlans, &settings, false);
        let sys_new = resp_new["system_cfg"].as_str().unwrap();
        assert!(sys_new.contains("switch.port.1.stp.edge=enabled\n"));
        assert!(sys_new.contains("switch.port.1.stp.bpdu_guard=enabled\n"));
        assert!(sys_new.contains("switch.port.1.keepalive=enabled\n"));
        assert!(sys_new.contains("switch.port.2.stp.edge=disabled\n"));
        assert!(sys_new.contains("switch.port.2.stp.bpdu_guard=disabled\n"));
        assert!(sys_new.contains("switch.port.2.keepalive=disabled\n"));
        assert!(sys_new.contains("switch.port.3.keepalive=disabled\n"));
        assert!(sys_new.contains("switch.port.5.stp.edge=auto\n"));

        // 3. Switch on v2.1.8 with flag explicitly customized on port 1: emits only for port 1
        dev_old.ports[0].loop_protect = true;
        let resp_custom = build_set_param_response(&dev_old, &vlans, &settings, false);
        let sys_custom = resp_custom["system_cfg"].as_str().unwrap();
        assert!(sys_custom.contains("switch.port.1.keepalive=enabled\n"));
        assert!(!sys_custom.contains("switch.port.2.keepalive="));
    }
}
