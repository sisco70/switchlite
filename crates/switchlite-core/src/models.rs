//! Domain models for UniFi Flex 2.5G switches, ports, VLANs, LAN hosts, firmware, and events.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

/// Hardware specification for a Ubiquiti UniFi Flex 2.5G model.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwitchModelSpec {
    pub code: String,
    pub platform: String, // Official Ubiquiti platform ID (USWED35, USWED36, USWED37)
    pub display_name: String,
    pub short_name: String,
    pub port_count: i32,
    pub max_speed_mbps: i32,
    pub has_uplink_10g: bool,
    pub has_combo_sfp: bool, // Port 9 = 10G RJ45, Port 10 = 10G SFP+ combo
    pub uplink_port_idx: i32,
    pub sfp_port_idx: i32,
    pub has_poe_out: bool,
    pub max_poe_budget_w: f64,
    pub poe_in_port_idx: i32,
    pub max_vlan_count: i32,
    pub supports_stp: bool,
    pub supports_jumbo: bool,
    pub supports_mirror: bool,
    pub supports_storm_ctrl: bool,
    pub supports_rate_limit: bool,
    pub supports_flow_ctrl: bool,
    pub architecture: String,
    pub form_factor: String,
}

/// Returns the canonical hardware specification for USW-Flex-2.5G-5 (`USWED35`).
pub fn spec_flex_5() -> SwitchModelSpec {
    SwitchModelSpec {
        code: "USW-Flex-2.5G-5".into(),
        platform: "USWED35".into(),
        display_name: "USW Flex 2.5G 5".into(),
        short_name: "Flex 2.5G 5".into(),
        port_count: 5,
        max_speed_mbps: 2500,
        has_uplink_10g: false,
        has_combo_sfp: false,
        uplink_port_idx: 1,
        sfp_port_idx: 0,
        has_poe_out: false,
        max_poe_budget_w: 0.0,
        poe_in_port_idx: 1,
        max_vlan_count: 256,
        supports_stp: true,
        supports_jumbo: true,
        supports_mirror: true,
        supports_storm_ctrl: true,
        supports_rate_limit: true,
        supports_flow_ctrl: true,
        architecture: "RTOS (ESP32/RTL)".into(),
        form_factor: "compact-5".into(),
    }
}

/// Returns the canonical hardware specification for USW-Flex-2.5G-8 (`USWED36`).
pub fn spec_flex_8() -> SwitchModelSpec {
    SwitchModelSpec {
        code: "USW-Flex-2.5G-8".into(),
        platform: "USWED36".into(),
        display_name: "USW Flex 2.5G 8".into(),
        short_name: "Flex 2.5G 8".into(),
        port_count: 10,
        max_speed_mbps: 10000,
        has_uplink_10g: true,
        has_combo_sfp: true,
        uplink_port_idx: 9,
        sfp_port_idx: 10,
        has_poe_out: false,
        max_poe_budget_w: 0.0,
        poe_in_port_idx: 9,
        max_vlan_count: 256,
        supports_stp: true,
        supports_jumbo: true,
        supports_mirror: true,
        supports_storm_ctrl: true,
        supports_rate_limit: true,
        supports_flow_ctrl: true,
        architecture: "RTOS (ESP32/RTL8373)".into(),
        form_factor: "desktop-8+2combo".into(),
    }
}

/// Returns the canonical hardware specification for USW-Flex-2.5G-8-PoE (`USWED37`).
pub fn spec_flex_8_poe() -> SwitchModelSpec {
    SwitchModelSpec {
        code: "USW-Flex-2.5G-8-PoE".into(),
        platform: "USWED37".into(),
        display_name: "USW Flex 2.5G 8 PoE".into(),
        short_name: "Flex 2.5G 8 PoE".into(),
        port_count: 10,
        max_speed_mbps: 10000,
        has_uplink_10g: true,
        has_combo_sfp: true,
        uplink_port_idx: 9,
        sfp_port_idx: 10,
        has_poe_out: true,
        max_poe_budget_w: 196.0,
        poe_in_port_idx: 9,
        max_vlan_count: 256,
        supports_stp: true,
        supports_jumbo: true,
        supports_mirror: true,
        supports_storm_ctrl: true,
        supports_rate_limit: true,
        supports_flow_ctrl: true,
        architecture: "RTOS (ESP32/RTL8373)".into(),
        form_factor: "desktop-8+2combo-poe".into(),
    }
}

/// Maps Ubiquiti board/platform/model codes (e.g., `USWED35`, `USM25G5`, `USWED36`, `USWED37`)
/// to the canonical Flex 2.5G hardware specification.
pub fn normalize_model(raw: &str) -> SwitchModelSpec {
    let upper = raw.trim().to_uppercase();
    if upper == "USWED37"
        || upper.contains("8-POE")
        || upper.contains("8POE")
        || upper == "USWF25G8P"
        || upper == "USM25G8P"
    {
        spec_flex_8_poe()
    } else if upper == "USWED36"
        || upper == "USM25G8"
        || upper.contains("2.5G-8")
        || upper.contains("25G8")
        || upper == "USWF25G8"
    {
        spec_flex_8()
    } else if upper == "USWED35"
        || upper == "USM25G5"
        || upper == "USMINI2"
        || upper.contains("2.5G-5")
        || upper.contains("25G5")
        || upper.contains("MINI-2.5")
        || upper.contains("MINI25")
        || upper == "USWF25G5"
    {
        spec_flex_5()
    } else {
        let mut spec = spec_flex_8();
        if !raw.trim().is_empty() {
            spec.code = raw.trim().to_string();
            spec.platform = upper;
            spec.display_name = raw.trim().to_string();
            spec.short_name = raw.trim().to_string();
        }
        spec
    }
}

/// Normalizes a MAC address to lowercase colon-separated format.
pub fn normalize_mac(mac: &str) -> String {
    let clean = mac.trim().to_lowercase().replace('-', ":");
    if clean.len() == 12 && !clean.contains(':') {
        format!(
            "{}:{}:{}:{}:{}:{}",
            &clean[0..2],
            &clean[2..4],
            &clean[4..6],
            &clean[6..8],
            &clean[8..10],
            &clean[10..12]
        )
    } else {
        clean
    }
}

/// Numerically compares two Ubiquiti firmware versions (e.g., `"v2.1.8+971"` vs `"2.1.6.1012"`).
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let pa = parse_version_parts(a);
    let pb = parse_version_parts(b);
    let n = pa.len().max(pb.len());
    for i in 0..n {
        let va = pa.get(i).copied().unwrap_or(0);
        let vb = pb.get(i).copied().unwrap_or(0);
        match va.cmp(&vb) {
            Ordering::Equal => continue,
            ord => return ord,
        }
    }
    Ordering::Equal
}

fn parse_version_parts(v: &str) -> Vec<i32> {
    let s = v.trim().trim_start_matches(['v', 'V']);
    s.split(['.', '+', '-'])
        .filter_map(|part| {
            if let Ok(n) = part.parse::<i32>() {
                Some(n)
            } else {
                let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
                digits.parse::<i32>().ok()
            }
        })
        .collect()
}

/// UniFi switch discovered or adopted by the controller.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    pub mac: String,
    pub name: String,
    pub model: String,
    pub platform: String,
    pub display_model: String,
    pub ip: String,
    pub version: String,
    pub state: String, // discovered, pending, adopting, provisioning, upgrading, connected, offline
    pub auth_key: String,
    pub cfg_version: String,
    pub expected_cfg_version: String,
    pub inform_url: String,
    pub uptime: i64,
    pub cpu_pct: f64,
    pub mem_pct: f64,
    pub temperature_c: f64,
    pub power_input: String,
    pub poe_budget_w: f64,
    pub poe_draw_w: f64,
    pub led_enabled: bool,
    pub locating: bool,

    // Global switch configuration
    pub management_vlan: i32,
    pub jumbo_frames: bool,
    pub mtu: i32,
    pub stp_status: bool,
    pub stp_version: String,
    pub stp_priority: i32,
    pub combo_prefer: String,
    pub ip_mode: String,
    pub static_ip: String,
    pub static_netmask: String,
    pub static_gateway: String,
    pub static_dns1: String,

    // Firmware update metadata
    pub latest_version: String,
    pub firmware_url: String,
    pub firmware_md5: String,
    pub last_seen: DateTime<Utc>,
    pub adopted_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,

    pub ports: Vec<Port>,
}

impl Default for Device {
    fn default() -> Self {
        let now = Utc::now();
        Self {
            mac: String::new(),
            name: String::new(),
            model: String::new(),
            platform: String::new(),
            display_model: String::new(),
            ip: String::new(),
            version: String::new(),
            state: "discovered".into(),
            auth_key: String::new(),
            cfg_version: String::new(),
            expected_cfg_version: String::new(),
            inform_url: String::new(),
            uptime: 0,
            cpu_pct: 0.0,
            mem_pct: 0.0,
            temperature_c: 0.0,
            power_input: String::new(),
            poe_budget_w: 0.0,
            poe_draw_w: 0.0,
            led_enabled: true,
            locating: false,
            management_vlan: 1,
            jumbo_frames: false,
            mtu: 1500,
            stp_status: true,
            stp_version: "rstp".into(),
            stp_priority: 32768,
            combo_prefer: "auto".into(),
            ip_mode: "dhcp".into(),
            static_ip: String::new(),
            static_netmask: "255.255.255.0".into(),
            static_gateway: String::new(),
            static_dns1: String::new(),
            latest_version: String::new(),
            firmware_url: String::new(),
            firmware_md5: String::new(),
            last_seen: now,
            adopted_at: None,
            created_at: now,
            ports: Vec::new(),
        }
    }
}

impl Device {
    /// Returns the hardware specification associated with the switch.
    pub fn spec(&self) -> SwitchModelSpec {
        if !self.platform.is_empty() {
            normalize_model(&self.platform)
        } else {
            normalize_model(&self.model)
        }
    }

    /// Returns `true` if the switch has been reachable within the last 90 seconds.
    pub fn is_online(&self) -> bool {
        matches!(
            self.state.as_str(),
            "connected" | "provisioning" | "adopting" | "upgrading"
        ) && (Utc::now() - self.last_seen) < Duration::seconds(90)
    }

    /// Counts physical ports with an active link.
    pub fn active_ports_count(&self) -> usize {
        self.ports.iter().filter(|p| p.link_up).count()
    }

    /// Sums live RX throughput (bps) across all active ports.
    pub fn total_rx_rate_bps(&self) -> i64 {
        self.ports
            .iter()
            .filter(|p| p.link_up)
            .map(|p| p.rx_rate_bps)
            .sum()
    }

    /// Sums live TX throughput (bps) across all active ports.
    pub fn total_tx_rate_bps(&self) -> i64 {
        self.ports
            .iter()
            .filter(|p| p.link_up)
            .map(|p| p.tx_rate_bps)
            .sum()
    }

    /// Returns `true` only if `latest_version` is strictly greater than `version`.
    pub fn has_update(&self) -> bool {
        if self.latest_version.is_empty() || self.version.is_empty() {
            return false;
        }
        compare_versions(&self.latest_version, &self.version) == Ordering::Greater
    }
}

/// Configuration and live telemetry for a single switch port.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Port {
    pub device_mac: String,
    pub port_idx: i32,
    pub name: String,
    pub media: String,
    pub enabled: bool,
    pub op_mode: String,
    pub mirror_src_port: i32,
    pub native_vlan_id: i32,
    pub tagged_vlan_mode: String,
    pub tagged_vlans: String,
    pub excluded_vlans: String,
    pub speed_mode: String,
    pub poe_mode: String,
    pub port_isolation: bool,
    pub flow_ctrl: bool,
    pub stp_port_mode: bool,
    pub stp_edge_mode: String, // "auto", "enabled" (PortFast), "disabled" — firmware 7.4+
    pub stp_bpdu_guard: bool,  // Per-port BPDU Guard protection — firmware 7.4+
    pub loop_protect: bool,    // Loop Protection (keepalive) — firmware 7.4+
    pub egress_limit_kbps: i32,
    pub storm_ctrl: bool,
    pub storm_bcast: i32,
    pub storm_mcast: i32,
    pub storm_ucast: i32,
    pub lldp_med: bool,

    // Live telemetry updated on every inform
    pub link_up: bool,
    pub link_speed_mbps: i32,
    pub full_duplex: bool,
    pub is_uplink: bool,
    pub stp_state: String,
    pub rx_bytes: i64,
    pub tx_bytes: i64,
    pub rx_packets: i64,
    pub tx_packets: i64,
    pub rx_rate_bps: i64,
    pub tx_rate_bps: i64,
    pub rx_errors: i64,
    pub tx_errors: i64,
    pub rx_dropped: i64,
    pub tx_dropped: i64,
    pub poe_active: bool,
    pub poe_power_w: f64,
    pub poe_voltage_v: f64,
    pub sfp_found: bool,
    pub sfp_vendor: String,
    pub peer_label: String,
    pub last_connected_mac: String,
}

impl Default for Port {
    fn default() -> Self {
        Self {
            device_mac: String::new(),
            port_idx: 0,
            name: String::new(),
            media: "2.5GbE".into(),
            enabled: true,
            op_mode: "switch".into(),
            mirror_src_port: 0,
            native_vlan_id: 1,
            tagged_vlan_mode: "all".into(),
            tagged_vlans: String::new(),
            excluded_vlans: String::new(),
            speed_mode: "auto".into(),
            poe_mode: "none".into(),
            port_isolation: false,
            flow_ctrl: false,
            stp_port_mode: true,
            stp_edge_mode: "auto".into(),
            stp_bpdu_guard: false,
            loop_protect: false,
            egress_limit_kbps: 0,
            storm_ctrl: false,
            storm_bcast: 0,
            storm_mcast: 0,
            storm_ucast: 0,
            lldp_med: true,
            link_up: false,
            link_speed_mbps: 0,
            full_duplex: true,
            is_uplink: false,
            stp_state: String::new(),
            rx_bytes: 0,
            tx_bytes: 0,
            rx_packets: 0,
            tx_packets: 0,
            rx_rate_bps: 0,
            tx_rate_bps: 0,
            rx_errors: 0,
            tx_errors: 0,
            rx_dropped: 0,
            tx_dropped: 0,
            poe_active: false,
            poe_power_w: 0.0,
            poe_voltage_v: 0.0,
            sfp_found: false,
            sfp_vendor: String::new(),
            peer_label: String::new(),
            last_connected_mac: String::new(),
        }
    }
}

impl Port {
    /// Compact status or speed badge for the port (`10G`, `2.5G`, `1G`, `100M`, `10M`, `DIS`, `MIR`, `--`).
    pub fn speed_badge(&self) -> &'static str {
        if !self.enabled {
            return "DIS";
        }
        if self.op_mode == "mirror" {
            return "MIR";
        }
        if !self.link_up {
            return "--";
        }
        if self.link_speed_mbps >= 10000 {
            "10G"
        } else if self.link_speed_mbps >= 2500 {
            "2.5G"
        } else if self.link_speed_mbps >= 1000 {
            "1G"
        } else if self.link_speed_mbps >= 100 {
            "100M"
        } else {
            "10M"
        }
    }
}

/// IEEE 802.1Q VLAN managed by the controller.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkVLAN {
    pub id: i64,
    pub vlan_id: i32,
    pub name: String,
    pub subnet: String,
    pub color: String,
    pub is_default: bool,
    pub description: String,
}

/// Official Ubiquiti firmware release or user-uploaded local `.bin` image.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirmwareRelease {
    pub id: String,
    pub platform: String,
    pub model_name: String,
    pub version: String,
    pub channel: String,
    pub url: String,
    pub md5: String,
    pub sha256: String,
    pub file_size: i64,
    pub filename: String,
    pub is_local: bool,
    pub published_at: DateTime<Utc>,
}

/// Real-time status and estimated progress of an OTA firmware upgrade.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpgradeProgress {
    pub mac: String,
    pub target_version: String,
    pub old_version: String,
    pub stage: String,       // queued, downloading, rebooting, completed
    pub stage_label: String, // Human-readable description of the current stage
    pub percent: u8,         // Progress 0..=100
    pub elapsed_secs: i64,
    pub estimated_secs: i64,
    pub active: bool,
    pub local_downloaded: bool,
}

/// Device discovered on the LAN (independent of UniFi protocols).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LANHost {
    pub mac: String,
    pub ip: String,
    pub hostname: String,
    pub custom_name: String,
    pub vendor: String,
    pub device_type: String,
    pub open_ports: String,
    pub latency_ms: f64,
    pub online: bool,
    pub is_gateway: bool,
    pub is_local_host: bool,
    pub switch_mac: String,
    pub switch_port: i32,
    pub parent_mac: String,
    pub vlan_id: i32,
    pub sources: String,
    pub notes: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

impl Default for LANHost {
    fn default() -> Self {
        let now = Utc::now();
        Self {
            mac: String::new(),
            ip: String::new(),
            hostname: String::new(),
            custom_name: String::new(),
            vendor: String::new(),
            device_type: "unknown".into(),
            open_ports: String::new(),
            latency_ms: 0.0,
            online: false,
            is_gateway: false,
            is_local_host: false,
            switch_mac: String::new(),
            switch_port: 0,
            parent_mac: String::new(),
            vlan_id: 1,
            sources: String::new(),
            notes: String::new(),
            first_seen: now,
            last_seen: now,
        }
    }
}

impl LANHost {
    /// Most readable name available for the host.
    pub fn display_name(&self) -> String {
        if !self.custom_name.is_empty() {
            return self.custom_name.clone();
        }
        if !self.hostname.is_empty() {
            return self.hostname.clone();
        }
        if !self.vendor.is_empty() && self.vendor != "Unknown" {
            return format!("{} ({})", self.vendor, self.ip);
        }
        if !self.ip.is_empty() {
            return self.ip.clone();
        }
        self.mac.clone()
    }
}

/// Captured `/inform` packet for TNBU protocol inspection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InformCapture {
    pub id: i64,
    pub timestamp: DateTime<Utc>,
    pub mac: String,
    pub source_ip: String,
    pub direction: String,
    pub mode: String,
    pub flags: u16,
    pub encryption: String,
    pub compression: String,
    pub decrypted_ok: bool,
    pub raw_hex_header: String,
    pub payload_json: String,
    pub error_msg: String,
}

/// Command queued for a switch, delivered on the next `/inform`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceCommand {
    pub id: i64,
    pub device_mac: String,
    pub cmd: String,
    pub args_json: String,
    pub created_at: DateTime<Utc>,
}

/// System event log entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventLog {
    pub id: i64,
    pub timestamp: DateTime<Utc>,
    pub level: String,
    pub category: String,
    pub device_mac: String,
    pub message: String,
}

/// Local administrator user.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: i64,
    pub username: String,
    #[serde(skip_serializing)]
    pub password_hash: String,
    pub role: String,
    pub created_at: DateTime<Utc>,
}

/// Authenticated HTTP session.
#[derive(Debug, Clone)]
pub struct Session {
    pub token: String,
    pub user_id: i64,
    pub username: String,
    pub expires_at: DateTime<Utc>,
}

/// Global controller settings persisted in SQLite.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub site_name: String,
    pub controller_inform_url: String,
    pub proxy_enabled: bool,
    pub proxy_upstream_url: String,
    pub capture_enabled: bool,
    pub default_led_enabled: bool,
    pub scan_cidr: String,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            site_name: "Home".into(),
            controller_inform_url: "http://unifi:8080/inform".into(),
            proxy_enabled: false,
            proxy_upstream_url: "http://127.0.0.1:8080/inform".into(),
            capture_enabled: false,
            default_led_enabled: true,
            scan_cidr: String::new(),
        }
    }
}

/// Format identifier written into SwitchLite configuration backup files.
pub const CONFIG_BACKUP_FORMAT: &str = "switchlite-config-backup";

/// Current schema version for SwitchLite configuration backup files.
pub const CONFIG_BACKUP_SCHEMA_VERSION: u32 = 1;

/// Portable JSON backup of all SwitchLite controller, VLAN, switch, and port configurations
/// (excluding ephemeral topology/LAN host discovery data and runtime telemetry).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigBackup {
    pub format: String,
    pub schema_version: u32,
    #[serde(default)]
    pub app_version: String,
    pub exported_at: DateTime<Utc>,
    #[serde(default)]
    pub settings: AppSettings,
    #[serde(default)]
    pub vlans: Vec<VlanBackup>,
    #[serde(default)]
    pub switches: Vec<SwitchBackup>,
}

/// Serializable VLAN entry inside a configuration backup.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct VlanBackup {
    pub vlan_id: i32,
    pub name: String,
    pub subnet: String,
    pub color: String,
    pub is_default: bool,
    pub description: String,
}

impl Default for VlanBackup {
    fn default() -> Self {
        Self {
            vlan_id: 1,
            name: String::new(),
            subnet: String::new(),
            color: "#006FFF".into(),
            is_default: false,
            description: String::new(),
        }
    }
}

/// Serializable switch configuration (including AuthKey and per-port settings) inside a backup.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SwitchBackup {
    pub mac: String,
    pub name: String,
    pub model: String,
    pub platform: String,
    pub display_model: String,
    pub ip: String,
    pub auth_key: String,
    pub inform_url: String,
    pub led_enabled: bool,
    pub management_vlan: i32,
    pub jumbo_frames: bool,
    pub mtu: i32,
    pub stp_status: bool,
    pub stp_version: String,
    pub stp_priority: i32,
    pub combo_prefer: String,
    pub ip_mode: String,
    pub static_ip: String,
    pub static_netmask: String,
    pub static_gateway: String,
    pub static_dns1: String,
    pub ports: Vec<PortBackup>,
}

impl Default for SwitchBackup {
    fn default() -> Self {
        Self {
            mac: String::new(),
            name: String::new(),
            model: String::new(),
            platform: String::new(),
            display_model: String::new(),
            ip: String::new(),
            auth_key: String::new(),
            inform_url: String::new(),
            led_enabled: true,
            management_vlan: 1,
            jumbo_frames: false,
            mtu: 1500,
            stp_status: true,
            stp_version: "rstp".into(),
            stp_priority: 32768,
            combo_prefer: "auto".into(),
            ip_mode: "dhcp".into(),
            static_ip: String::new(),
            static_netmask: "255.255.255.0".into(),
            static_gateway: String::new(),
            static_dns1: String::new(),
            ports: Vec::new(),
        }
    }
}

/// Serializable switch port configuration inside a backup (excludes live telemetry counters).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PortBackup {
    pub port_idx: i32,
    pub name: String,
    pub media: String,
    pub enabled: bool,
    pub op_mode: String,
    pub mirror_src_port: i32,
    pub native_vlan_id: i32,
    pub tagged_vlan_mode: String,
    pub tagged_vlans: String,
    pub excluded_vlans: String,
    pub speed_mode: String,
    pub poe_mode: String,
    pub port_isolation: bool,
    pub flow_ctrl: bool,
    pub stp_port_mode: bool,
    pub stp_edge_mode: String,
    pub stp_bpdu_guard: bool,
    pub loop_protect: bool,
    pub egress_limit_kbps: i32,
    pub storm_ctrl: bool,
    pub storm_bcast: i32,
    pub storm_mcast: i32,
    pub storm_ucast: i32,
    pub lldp_med: bool,
}

impl Default for PortBackup {
    fn default() -> Self {
        Self {
            port_idx: 0,
            name: String::new(),
            media: "2.5GbE".into(),
            enabled: true,
            op_mode: "switch".into(),
            mirror_src_port: 0,
            native_vlan_id: 1,
            tagged_vlan_mode: "all".into(),
            tagged_vlans: String::new(),
            excluded_vlans: String::new(),
            speed_mode: "auto".into(),
            poe_mode: "none".into(),
            port_isolation: false,
            flow_ctrl: false,
            stp_port_mode: true,
            stp_edge_mode: "auto".into(),
            stp_bpdu_guard: false,
            loop_protect: false,
            egress_limit_kbps: 0,
            storm_ctrl: false,
            storm_bcast: 0,
            storm_mcast: 0,
            storm_ucast: 0,
            lldp_med: true,
        }
    }
}

/// Summary returned after restoring a SwitchLite configuration backup.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BackupRestoreSummary {
    pub vlans_restored: usize,
    pub switches_restored: usize,
    pub ports_restored: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compare_versions_and_has_update() {
        let cases = [
            ("2.1.8.971", "2.1.6.1012", false),
            ("2.1.8.971", "2.1.8.971", false),
            ("2.1.8.971", "v2.1.8+971", false),
            ("2.1.8.971", "2.1.8.972", true),
            ("2.1.8.971", "2.1.9.100", true),
            ("2.1.8.971", "2.2.0.1", true),
            ("2.1.8.971", "2.1.10.1", true),
            ("", "2.1.8.971", false),
            ("2.1.8.971", "", false),
        ];
        for (cur, lat, want) in cases {
            let d = Device {
                version: cur.into(),
                latest_version: lat.into(),
                ..Default::default()
            };
            assert_eq!(d.has_update(), want, "cur={cur}, lat={lat}");
        }
    }

    #[test]
    fn test_normalize_model_flex_platforms() {
        assert_eq!(normalize_model("USM25G5").platform, "USWED35");
        assert_eq!(normalize_model("USMINI2").platform, "USWED35");
        assert_eq!(normalize_model("USM25G8").platform, "USWED36");
        assert_eq!(normalize_model("USM25G8P").platform, "USWED37");
    }

    #[test]
    fn test_normalize_mac() {
        assert_eq!(normalize_mac("8C-ED-E1-12-94-BD"), "8c:ed:e1:12:94:bd");
        assert_eq!(normalize_mac("8cede11294bd"), "8c:ed:e1:12:94:bd");
    }
}
