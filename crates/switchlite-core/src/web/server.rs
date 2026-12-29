//! Axum Web UI engine: embedded MiniJinja templates, filters, view-models, auth, and HTTP router.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, COOKIE, HOST, SET_COOKIE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::Router;
use chrono::{DateTime, Local, Utc};
use minijinja::{Environment, Value};
use rust_embed::RustEmbed;
use serde::Serialize;

use crate::auth::{AuthManager, SESSION_COOKIE};
use crate::config::Config;
use crate::discovery::DiscoveryListener;
use crate::firmware::FirmwareManager;
use crate::inform::provision::build_set_param_response;
use crate::models::{
    normalize_mac, AppSettings, Device, EventLog, FirmwareRelease, InformCapture, LANHost,
    NetworkVLAN, Port, Session, SwitchModelSpec, UpgradeProgress,
};
use crate::netscan::scanner::{NetScanner, TopologyGraph, TopologyOptions};
use crate::store::{parse_timestamp, Store};
use crate::version;
use crate::web::handlers;

/// HTTP body size limit for local firmware uploads (70 MiB).
const MAX_UPLOAD_BODY_BYTES: usize = 70 * 1024 * 1024;

/// MiniJinja HTML templates embedded in the binary.
#[derive(RustEmbed)]
#[folder = "../../web/templates"]
pub(crate) struct TemplateAssets;

/// Static CSS/JS/image assets embedded in the binary.
#[derive(RustEmbed)]
#[folder = "../../web/static"]
pub(crate) struct StaticAssets;

/// Axum Web UI server with shared state, authentication, and MiniJinja template engine.
#[derive(Clone)]
pub struct WebServer {
    pub(crate) cfg: Config,
    pub(crate) store: Store,
    pub(crate) auth: AuthManager,
    pub(crate) discovery: Option<DiscoveryListener>,
    pub(crate) firmware: Option<FirmwareManager>,
    pub(crate) scanner: Option<NetScanner>,
    pub(crate) env: Arc<Environment<'static>>,
    /// Enables transparent authentication on loopback (Tauri) if at least one admin exists.
    pub desktop_auto_login: bool,
    pub(crate) desktop_user_cache: Arc<Mutex<Option<(i64, String)>>>,
}

/// Serializable view-model of a switch port with a precomputed speed badge.
#[derive(Debug, Clone, Serialize)]
pub struct PortView {
    #[serde(flatten)]
    pub port: Port,
    pub speed_badge: &'static str,
}

impl From<Port> for PortView {
    fn from(port: Port) -> Self {
        let speed_badge = port.speed_badge();
        Self { port, speed_badge }
    }
}

/// Serializable view-model of a switch without duplicate keys on `ports`.
#[derive(Debug, Clone, Serialize)]
pub struct DeviceView {
    pub mac: String,
    pub name: String,
    pub model: String,
    pub platform: String,
    pub display_model: String,
    pub ip: String,
    pub version: String,
    pub state: String,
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
    pub latest_version: String,
    pub firmware_url: String,
    pub firmware_md5: String,
    pub last_seen: DateTime<Utc>,
    pub adopted_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub ports: Vec<PortView>,
    pub spec: SwitchModelSpec,
    pub is_online: bool,
    pub active_ports_count: usize,
    pub total_rx_rate_bps: i64,
    pub total_tx_rate_bps: i64,
    pub has_update: bool,
    pub upgrade: Option<UpgradeProgress>,
}

impl From<Device> for DeviceView {
    fn from(d: Device) -> Self {
        let spec = d.spec();
        let is_online = d.is_online();
        let active_ports_count = d.active_ports_count();
        let total_rx_rate_bps = d.total_rx_rate_bps();
        let total_tx_rate_bps = d.total_tx_rate_bps();
        let has_update = d.has_update();
        let ports = d.ports.into_iter().map(PortView::from).collect();
        Self {
            mac: d.mac,
            name: d.name,
            model: d.model,
            platform: d.platform,
            display_model: d.display_model,
            ip: d.ip,
            version: d.version,
            state: d.state,
            auth_key: d.auth_key,
            cfg_version: d.cfg_version,
            expected_cfg_version: d.expected_cfg_version,
            inform_url: d.inform_url,
            uptime: d.uptime,
            cpu_pct: d.cpu_pct,
            mem_pct: d.mem_pct,
            temperature_c: d.temperature_c,
            power_input: d.power_input,
            poe_budget_w: d.poe_budget_w,
            poe_draw_w: d.poe_draw_w,
            led_enabled: d.led_enabled,
            locating: d.locating,
            management_vlan: d.management_vlan,
            jumbo_frames: d.jumbo_frames,
            mtu: d.mtu,
            stp_status: d.stp_status,
            stp_version: d.stp_version,
            stp_priority: d.stp_priority,
            combo_prefer: d.combo_prefer,
            ip_mode: d.ip_mode,
            static_ip: d.static_ip,
            static_netmask: d.static_netmask,
            static_gateway: d.static_gateway,
            static_dns1: d.static_dns1,
            latest_version: d.latest_version,
            firmware_url: d.firmware_url,
            firmware_md5: d.firmware_md5,
            last_seen: d.last_seen,
            adopted_at: d.adopted_at,
            created_at: d.created_at,
            ports,
            spec,
            is_online,
            active_ports_count,
            total_rx_rate_bps,
            total_tx_rate_bps,
            has_update,
            upgrade: None,
        }
    }
}

/// Serializable view-model of a LAN host with a precomputed display name.
#[derive(Debug, Clone, Serialize)]
pub struct HostView {
    #[serde(flatten)]
    pub host: LANHost,
    pub display_name: String,
}

impl From<LANHost> for HostView {
    fn from(host: LANHost) -> Self {
        let display_name = host.display_name();
        Self { host, display_name }
    }
}

/// HTMX toast notification (`info`, `warn`, `error`).
#[derive(Debug, Clone, Serialize)]
pub struct Toast {
    pub kind: String,
    pub message: String,
}

impl Toast {
    pub fn info(message: impl Into<String>) -> Self {
        Self {
            kind: "info".into(),
            message: message.into(),
        }
    }

    pub fn warn(message: impl Into<String>) -> Self {
        Self {
            kind: "warn".into(),
            message: message.into(),
        }
    }

    pub fn error(message: impl Into<String>) -> Self {
        Self {
            kind: "error".into(),
            message: message.into(),
        }
    }
}

/// Context for the drawer and telemetry strip of a single switch port.
#[derive(Debug, Clone, Serialize)]
pub struct PortDrawerData {
    pub port: Option<PortView>,
    pub spec: SwitchModelSpec,
    pub vlans: Vec<NetworkVLAN>,
}

/// Context for the inspection and edit drawer of a LAN host.
#[derive(Debug, Clone, Default, Serialize)]
pub struct HostDrawerData {
    pub host: Option<HostView>,
    pub switches: Vec<DeviceView>,
    pub parent_candidates: Vec<HostView>,
    pub vlans: Vec<NetworkVLAN>,
}

/// Aggregate statistics for the main dashboard.
#[derive(Debug, Clone, Default, Serialize)]
pub struct DashboardStats {
    pub total_devices: usize,
    pub online_devices: usize,
    pub pending_devices: usize,
    pub total_ports: usize,
    pub active_ports: usize,
    pub multi_gig_ports: usize,
    pub total_rx_bps: i64,
    pub total_tx_bps: i64,
    pub total_throughput_bps: i64,
    pub total_poe_draw_w: f64,
    pub total_poe_budget_w: f64,
    pub active_poe_ports: usize,
}

/// Full context passed to MiniJinja page and partial templates.
#[derive(Debug, Clone, Default, Serialize)]
pub struct PageData {
    pub title: String,
    pub subtitle: String,
    pub nav: String,
    pub username: String,
    pub settings: AppSettings,
    pub inform_addr: String,
    pub web_addr: String,
    pub db_path: String,
    pub app_version: String,
    pub build_time: String,
    pub rust_version: String,
    pub error: String,
    pub form_user: String,
    pub inform_url: String,
    pub stats: DashboardStats,
    pub devices: Vec<DeviceView>,
    pub events: Vec<EventLog>,
    pub vlans: Vec<NetworkVLAN>,
    pub vlan_map: HashMap<String, NetworkVLAN>,
    pub captures: Vec<InformCapture>,
    pub device: Option<DeviceView>,
    pub spec: Option<SwitchModelSpec>,
    pub selected_port: i32,
    pub port_drawer_data: Option<PortDrawerData>,
    pub provision_preview: String,
    pub topology: TopologyGraph,
    pub lan_hosts: Vec<HostView>,
    pub host_drawer_data: HostDrawerData,
    pub last_scan_at: Option<String>,
    pub last_scan_cidr: String,
    pub official_releases: Vec<FirmwareRelease>,
    pub local_releases: Vec<FirmwareRelease>,
    pub last_fw_sync: Option<String>,
    pub has_active_upgrade: bool,
}

impl WebServer {
    /// Initializes the Web UI server by compiling all embedded MiniJinja templates.
    pub fn new(
        cfg: Config,
        store: Store,
        auth: AuthManager,
        discovery: Option<DiscoveryListener>,
        firmware: Option<FirmwareManager>,
        scanner: Option<NetScanner>,
    ) -> Result<Self> {
        let env = build_template_env()?;
        Ok(Self {
            cfg,
            store,
            auth,
            discovery,
            firmware,
            scanner,
            env: Arc::new(env),
            desktop_auto_login: false,
            desktop_user_cache: Arc::new(Mutex::new(None)),
        })
    }

    /// Configures desktop auto-login on loopback (disabled by default).
    pub fn with_desktop_auto_login(mut self, enabled: bool) -> Self {
        self.desktop_auto_login = enabled;
        self
    }

    /// Builds the complete Axum router with static assets, authentication, and application routes.
    pub fn router(&self) -> Router {
        let upload_route = Router::new()
            .route("/firmware/upload", post(handlers::handle_firmware_upload))
            .route("/settings/backup/import", post(handlers::handle_backup_import))
            .layer(DefaultBodyLimit::max(MAX_UPLOAD_BODY_BYTES));

        let protected = Router::new()
            .route("/", get(handlers::handle_dashboard))
            .route("/partials/dashboard", get(handlers::handle_dashboard_partial))
            .route("/devices", get(handlers::handle_devices))
            .route("/partials/devices", get(handlers::handle_devices_partial))
            .route("/devices/{mac}", get(handlers::handle_device_detail))
            .route(
                "/partials/devices/{mac}/faceplate",
                get(handlers::handle_device_faceplate_partial),
            )
            .route("/devices/{mac}/adopt", post(handlers::handle_device_adopt))
            .route("/devices/{mac}/locate", post(handlers::handle_device_locate))
            .route("/devices/{mac}/reboot", post(handlers::handle_device_reboot))
            .route(
                "/devices/{mac}/clear-counters",
                post(handlers::handle_device_clear_counters),
            )
            .route(
                "/devices/{mac}/reset-factory",
                post(handlers::handle_device_factory_reset),
            )
            .route("/devices/{mac}/meta", post(handlers::handle_device_meta))
            .route(
                "/devices/{mac}/authkey",
                post(handlers::handle_device_auth_key),
            )
            .route("/devices/{mac}/delete", post(handlers::handle_device_delete))
            .route(
                "/devices/{mac}/ports/{idx}",
                get(handlers::handle_port_get).post(handlers::handle_port_update),
            )
            .route(
                "/devices/{mac}/ports/{idx}/poe-cycle",
                post(handlers::handle_port_poe_cycle),
            )
            .route(
                "/devices/{mac}/ports/{idx}/clear-counters",
                post(handlers::handle_port_clear_counters),
            )
            .route(
                "/networks",
                get(handlers::handle_networks).post(handlers::handle_network_save),
            )
            .route(
                "/networks/{id}/delete",
                post(handlers::handle_network_delete),
            )
            .route("/topology", get(handlers::handle_topology))
            .route("/partials/topology", get(handlers::handle_topology_partial))
            .route("/topology/scan", post(handlers::handle_topology_scan))
            .route(
                "/topology/host/{mac}",
                get(handlers::handle_host_get).post(handlers::handle_host_save),
            )
            .route(
                "/topology/host/{mac}/delete",
                post(handlers::handle_host_delete),
            )
            .route("/firmware", get(handlers::handle_firmware))
            .route("/partials/firmware", get(handlers::handle_firmware_partial))
            .route("/firmware/check", post(handlers::handle_firmware_check))
            .merge(upload_route)
            .route(
                "/firmware/upgrade/{mac}",
                post(handlers::handle_firmware_upgrade),
            )
            .route(
                "/firmware/upgrade-local",
                post(handlers::handle_firmware_upgrade_local),
            )
            .route(
                "/firmware/local/{filename}/delete",
                post(handlers::handle_firmware_delete_local),
            )
            .route("/inspector", get(handlers::handle_inspector))
            .route(
                "/partials/inspector",
                get(handlers::handle_inspector_feed_partial),
            )
            .route(
                "/partials/inspector-feed",
                get(handlers::handle_inspector_feed_partial),
            )
            .route("/inspector/mode", post(handlers::handle_inspector_mode))
            .route("/inspector/clear", post(handlers::handle_inspector_clear))
            .route(
                "/api/discovery/probe",
                post(handlers::handle_discovery_probe),
            )
            .route(
                "/settings",
                get(handlers::handle_settings).post(handlers::handle_settings_save),
            )
            .route("/settings/save", post(handlers::handle_settings_save))
            .route(
                "/settings/password",
                post(handlers::handle_settings_password),
            )
            .route(
                "/settings/backup/export",
                get(handlers::handle_backup_export),
            )
            .route(
                "/settings/backup/save-as",
                post(handlers::handle_backup_save_as),
            )
            .route(
                "/settings/import-uos",
                post(handlers::handle_import_unifi_os),
            )
            .route(
                "/settings/migrate-uos",
                post(handlers::handle_import_unifi_os),
            )
            .route_layer(middleware::from_fn_with_state(self.clone(), require_auth));

        Router::new()
            .route("/static/{*path}", get(handle_static))
            .route(
                "/setup",
                get(handlers::handle_setup_get).post(handlers::handle_setup_post),
            )
            .route(
                "/login",
                get(handlers::handle_login_get).post(handlers::handle_login_post),
            )
            .route("/logout", post(handlers::handle_logout))
            .merge(protected)
            .with_state(self.clone())
    }

    /// Populates base layout fields, authenticated user, and build information.
    pub(crate) fn base_data(
        &self,
        username: &str,
        title: &str,
        subtitle: &str,
        nav: &str,
    ) -> PageData {
        let settings = self.store.get_settings().unwrap_or_default();
        PageData {
            title: title.to_string(),
            subtitle: subtitle.to_string(),
            nav: nav.to_string(),
            username: username.to_string(),
            settings,
            inform_addr: self.cfg.inform_addr.clone(),
            web_addr: self.cfg.web_addr.clone(),
            db_path: self.cfg.db_path.clone(),
            app_version: format!("v{}", version::VERSION),
            build_time: version::BUILD_TIME.to_string(),
            rust_version: option_env!("SWITCHLITE_RUST_VERSION")
                .unwrap_or("edition 2024")
                .to_string(),
            ..Default::default()
        }
    }

    /// Renders a MiniJinja page template into a UTF-8 HTML response.
    pub(crate) fn render_page(&self, template_name: &str, data: &PageData) -> Response {
        match self.render_template(template_name, data) {
            Ok(html) => Html(html).into_response(),
            Err(err) => {
                tracing::error!("[web] error rendering page {template_name}: {err:#}");
                (StatusCode::INTERNAL_SERVER_ERROR, "render error").into_response()
            }
        }
    }

    /// Renders an HTMX partial with optional extra OOB partials and toast notification.
    pub(crate) fn render_partial_with_toast<T: Serialize>(
        &self,
        partial_name: &str,
        data: &T,
        toast: Option<&Toast>,
        extra_partials: &[String],
    ) -> Response {
        let mut buf = String::new();
        if !partial_name.is_empty() {
            match self.render_template(partial_name, data) {
                Ok(html) => buf.push_str(&html),
                Err(err) => {
                    tracing::error!("[web] error rendering partial {partial_name}: {err:#}");
                    return (StatusCode::INTERNAL_SERVER_ERROR, "render error").into_response();
                }
            }
        }
        for extra in extra_partials {
            buf.push_str(extra);
        }
        if let Some(t) = toast {
            if let Ok(toast_html) = self.render_template("partials/toast.html", t) {
                buf.push_str(&toast_html);
            }
        }
        Html(buf).into_response()
    }

    /// Renders a partial template as an HTML string (used for OOB `<hx-partial>` fragments).
    pub(crate) fn render_to_string<T: Serialize>(&self, template_name: &str, data: &T) -> String {
        match self.render_template(template_name, data) {
            Ok(html) => html,
            Err(err) => {
                tracing::error!("[web] render_to_string error for {template_name}: {err:#}");
                String::new()
            }
        }
    }

    fn render_template<T: Serialize>(&self, name: &str, ctx: &T) -> Result<String> {
        let tmpl = self
            .env
            .get_template(name)
            .with_context(|| format!("template not found: {name}"))?;
        let rendered = tmpl
            .render(ctx)
            .with_context(|| format!("rendering failed: {name}"))?;
        Ok(rendered)
    }

    /// Aggregates device, port, PoE, and throughput statistics for the dashboard.
    pub(crate) fn compute_dashboard_data(&self, username: &str) -> PageData {
        let mut data = self.base_data(username, "Dashboard", "Switch Flex 2.5G Overview", "dashboard");
        let devices = self.store.list_devices().unwrap_or_default();
        let events = self.store.list_events(25).unwrap_or_default();

        let mut st = DashboardStats {
            total_devices: devices.len(),
            ..Default::default()
        };
        for d in &devices {
            if matches!(d.state.as_str(), "connected" | "provisioning" | "upgrading") {
                st.online_devices += 1;
            }
            if matches!(d.state.as_str(), "pending" | "discovered") {
                st.pending_devices += 1;
            }
            st.total_poe_draw_w += d.poe_draw_w;
            st.total_poe_budget_w += d.poe_budget_w;
            st.total_ports += d.ports.len();
            for p in &d.ports {
                if p.link_up {
                    st.active_ports += 1;
                    if p.link_speed_mbps >= 2500 {
                        st.multi_gig_ports += 1;
                    }
                }
                if p.poe_active {
                    st.active_poe_ports += 1;
                }
                st.total_rx_bps += p.rx_rate_bps;
                st.total_tx_bps += p.tx_rate_bps;
            }
        }
        st.total_throughput_bps = st.total_rx_bps + st.total_tx_bps;

        data.devices = devices.into_iter().map(DeviceView::from).collect();
        data.events = events;
        data.stats = st;
        data
    }

    /// Loads the VLAN list and builds the map indexed by `vlan_id.to_string()`.
    pub(crate) fn build_vlan_map(&self) -> (Vec<NetworkVLAN>, HashMap<String, NetworkVLAN>) {
        let vlans = self.store.list_vlans().unwrap_or_default();
        let mut map = HashMap::with_capacity(vlans.len());
        for v in &vlans {
            map.insert(v.vlan_id.to_string(), v.clone());
        }
        (vlans, map)
    }

    /// Collects switch details, selected port, and `setparam` provisioning JSON preview.
    pub(crate) fn build_device_detail_data(
        &self,
        username: &str,
        mac: &str,
        mut selected_port: i32,
    ) -> Option<PageData> {
        let dev = self.store.get_device(mac).ok().flatten()?;
        let (vlans, vlan_map) = self.build_vlan_map();
        let spec = dev.spec();

        let port_count = dev.ports.len() as i32;
        if selected_port < 1 || selected_port > port_count {
            selected_port = 1;
        }
        let sel_port = dev
            .ports
            .iter()
            .find(|p| p.port_idx == selected_port)
            .cloned()
            .map(PortView::from);

        let settings = self.store.get_settings().unwrap_or_default();
        let preview_obj = build_set_param_response(&dev, &vlans, &settings, false);
        let provision_preview =
            serde_json::to_string_pretty(&preview_obj).unwrap_or_else(|_| "{}".into());

        let mut data = self.base_data(username, &dev.name, &dev.display_model, "devices");
        data.device = Some(DeviceView::from(dev));
        data.spec = Some(spec.clone());
        data.vlans = vlans.clone();
        data.vlan_map = vlan_map;
        data.selected_port = selected_port;
        data.port_drawer_data = Some(PortDrawerData {
            port: sel_port,
            spec,
            vlans,
        });
        data.provision_preview = provision_preview;
        Some(data)
    }

    /// Builds the SVG topology graph and drawer data for the selected host.
    pub(crate) fn build_topology_data(
        &self,
        username: &str,
        query: &HashMap<String, String>,
        form: &HashMap<String, String>,
        selected_host_mac: &str,
    ) -> PageData {
        let mut data = self.base_data(
            username,
            "Network Topology",
            "Vendor-agnostic hierarchical map",
            "topology",
        );
        let show_offline = flag_is_one(query, form, "show_offline");
        let hide_clients = flag_is_one(query, form, "hide_clients");
        let vlan_filter = form
            .get("topo_vlan")
            .or_else(|| query.get("topo_vlan"))
            .or_else(|| query.get("vlan_id"))
            .and_then(|v| v.trim().parse::<i32>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(0);

        if let Some(ref scanner) = self.scanner {
            data.topology = scanner.build_topology_graph(TopologyOptions {
                only_online: !show_offline,
                hide_clients,
                vlan_filter,
            });
            let (last_at, last_cidr) = scanner.last_scan_info();
            data.last_scan_at = last_at.map(|dt| dt.to_rfc3339());
            data.last_scan_cidr = last_cidr;
        }

        let raw_hosts = self.store.list_lan_hosts().unwrap_or_default();
        let raw_switches = self.store.list_devices().unwrap_or_default();
        let (vlans, vlan_map) = self.build_vlan_map();

        let sel_host = if selected_host_mac.is_empty() {
            None
        } else {
            self.store
                .get_lan_host(selected_host_mac)
                .ok()
                .flatten()
                .map(HostView::from)
        };

        let parent_candidates = filter_parent_candidates(&raw_hosts, &raw_switches, selected_host_mac);
        data.lan_hosts = raw_hosts
            .into_iter()
            .filter(|h| vlan_filter == 0 || h.vlan_id == vlan_filter || h.is_gateway)
            .map(HostView::from)
            .collect();
        data.vlans = vlans.clone();
        data.vlan_map = vlan_map;
        data.host_drawer_data = HostDrawerData {
            host: sel_host,
            switches: raw_switches.into_iter().map(DeviceView::from).collect(),
            parent_candidates,
            vlans,
        };
        data
    }

    /// Loads devices (with OTA progress status), local firmware images, and official catalog.
    pub(crate) fn build_firmware_data(&self, username: &str) -> PageData {
        let mut data = self.base_data(
            username,
            "Firmware",
            "Flex 2.5G Update Management",
            "firmware",
        );
        let mut raw_devices = self.store.list_devices().unwrap_or_default();
        // Stable sort by name/MAC so a switch does not jump to the bottom during an OTA update
        raw_devices.sort_by(|a, b| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
                .then_with(|| a.mac.cmp(&b.mac))
        });
        let mut has_active = false;
        data.devices = raw_devices
            .into_iter()
            .map(|raw| {
                let upgrade = self.store.get_upgrade_progress(&raw);
                if upgrade.as_ref().is_some_and(|u| u.active) {
                    has_active = true;
                }
                let mut view = DeviceView::from(raw);
                view.upgrade = upgrade;
                view
            })
            .collect();
        data.has_active_upgrade = has_active;
        data.local_releases = self.store.list_local_firmware().unwrap_or_default();
        if let Some(ref fw) = self.firmware {
            let (official, last_sync) = fw.cached_official_releases();
            data.official_releases = official;
            data.last_fw_sync = last_sync.map(|dt| dt.to_rfc3339());
        }
        data
    }

    /// Caches the last created/authenticated admin user locally (for desktop auto-login).
    pub(crate) fn remember_desktop_user(&self, user_id: i64, username: &str) {
        if let Ok(mut guard) = self.desktop_user_cache.lock() {
            *guard = Some((user_id, username.to_string()));
        }
    }

    /// Resolves the active session from the request's HTTP cookies.
    pub(crate) fn session_from_headers(&self, headers: &HeaderMap) -> Option<Session> {
        let token = extract_cookie(headers, SESSION_COOKIE)?;
        self.auth.get_session(&token).ok().flatten()
    }

    /// Builds the `Set-Cookie` header value for a new user session.
    pub(crate) fn build_session_cookie_header(&self, token: &str) -> HeaderValue {
        let max_age = self.auth.ttl().num_seconds().max(0);
        let raw = format!(
            "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}"
        );
        HeaderValue::from_str(&raw).expect("valid session cookie")
    }

    /// Builds the `Set-Cookie` header value to revoke the session cookie.
    pub(crate) fn build_clear_cookie_header(&self) -> HeaderValue {
        HeaderValue::from_static(
            "switchlite_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0",
        )
    }

    /// Checks whether the request originates from loopback (or if the server listens only on loopback).
    fn is_loopback_request(&self, req: &Request) -> bool {
        if let Some(ConnectInfo(addr)) = req.extensions().get::<ConnectInfo<SocketAddr>>() {
            return addr.ip().is_loopback();
        }
        if let Some(host) = req.headers().get(HOST).and_then(|v| v.to_str().ok()) {
            let h = host.to_ascii_lowercase();
            if h.starts_with("127.0.0.1") || h.starts_with("localhost") || h.starts_with("[::1]") {
                return true;
            }
        }
        let bind = self.cfg.web_addr.to_ascii_lowercase();
        bind.starts_with("127.0.0.1:") || bind.starts_with("localhost:") || bind.starts_with("[::1]:")
    }

    /// Creates or synthesizes a transparent local session for the Tauri desktop window.
    fn resolve_desktop_session(&self) -> (Session, Option<HeaderValue>) {
        // 1. Try the cached user first, or fall back to the default "admin" username
        let cached = self
            .desktop_user_cache
            .lock()
            .ok()
            .and_then(|g| g.clone());
        let user = cached
            .and_then(|(_, uname)| self.store.get_user_by_username(&uname).ok().flatten())
            .or_else(|| self.store.get_user_by_username("admin").ok().flatten());

        if let Some(u) = user {
            if let Ok(token) = self.auth.create_session(u.id) {
                let cookie = self.build_session_cookie_header(&token);
                let sess = Session {
                    token,
                    user_id: u.id,
                    username: u.username,
                    expires_at: Utc::now() + self.auth.ttl(),
                };
                return (sess, Some(cookie));
            }
        }

        // 2. Desktop loopback fallback if the admin username is customized
        let sess = Session {
            token: String::new(),
            user_id: 1,
            username: "desktop".into(),
            expires_at: Utc::now() + self.auth.ttl(),
        };
        (sess, None)
    }
}

/// Authentication middleware: redirects to `/setup` or `/login` (using `HX-Redirect` for HTMX).
async fn require_auth(State(server): State<WebServer>, mut req: Request, next: Next) -> Response {
    if let Ok(true) = server.auth.needs_setup() {
        return Redirect::to("/setup").into_response();
    }

    if let Some(sess) = server.session_from_headers(req.headers()) {
        req.extensions_mut().insert(sess);
        return next.run(req).await;
    }

    // Optional transparent auto-login for the Tauri desktop window on loopback
    if server.desktop_auto_login && server.is_loopback_request(&req) {
        let (sess, set_cookie) = server.resolve_desktop_session();
        req.extensions_mut().insert(sess);
        let mut resp = next.run(req).await;
        if let Some(cookie) = set_cookie {
            resp.headers_mut().append(SET_COOKIE, cookie);
        }
        return resp;
    }

    let is_htmx = req
        .headers()
        .get("HX-Request")
        .and_then(|v| v.to_str().ok())
        == Some("true");
    if is_htmx {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("hx-redirect"),
            HeaderValue::from_static("/login"),
        );
        return (StatusCode::UNAUTHORIZED, headers).into_response();
    }

    Redirect::to("/login").into_response()
}

/// Serves embedded static assets (`GET /static/{*path}`) with caching and the proper Content-Type.
async fn handle_static(axum::extract::Path(path): axum::extract::Path<String>) -> Response {
    let key = path.trim_start_matches('/');
    if key.is_empty() || key.contains("..") {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    let Some(file) = StaticAssets::get(key) else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };

    let mime = content_type_for_path(key);
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(mime));
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=86400"),
    );
    (StatusCode::OK, headers, file.data.into_owned()).into_response()
}

fn content_type_for_path(path: &str) -> &'static str {
    match path.rsplit('.').next().map(str::to_ascii_lowercase).as_deref() {
        Some("css") => "text/css; charset=utf-8",
        Some("js") | Some("mjs") => "application/javascript; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("json") => "application/json; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Selects external switches and APs that can be assigned as a manual parent in the topology.
pub(crate) fn filter_parent_candidates(
    hosts: &[LANHost],
    managed: &[Device],
    exclude_mac: &str,
) -> Vec<HostView> {
    let ex = normalize_mac(exclude_mac);
    let managed_set: HashSet<String> = managed.iter().map(|d| normalize_mac(&d.mac)).collect();
    hosts
        .iter()
        .filter(|h| {
            let mac = normalize_mac(&h.mac);
            mac != ex
                && !h.is_gateway
                && !managed_set.contains(&mac)
                && matches!(h.device_type.as_str(), "switch" | "ap")
        })
        .cloned()
        .map(HostView::from)
        .collect()
}

/// Extracts the value of a single cookie from the HTTP `Cookie` header.
pub(crate) fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=') {
                if k.trim() == name {
                    let trimmed = v.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_string());
                    }
                }
            }
        }
    }
    None
}

fn flag_is_one(query: &HashMap<String, String>, form: &HashMap<String, String>, key: &str) -> bool {
    query.get(key).map(String::as_str) == Some("1")
        || form.get(key).map(String::as_str) == Some("1")
}

// --- MiniJinja engine, filters, and global functions ---

fn build_template_env() -> Result<Environment<'static>> {
    let mut env = Environment::new();

    // Formatting filters shared across the 24 MiniJinja templates
    env.add_filter("format_rate", filter_format_rate);
    env.add_filter("format_bytes", filter_format_bytes);
    env.add_filter("format_uptime", filter_format_uptime);
    env.add_filter("time_ago", filter_time_ago);
    env.add_filter("local_time", filter_local_time);
    env.add_filter("f1", filter_f1);
    env.add_filter("f0", filter_f0);
    env.add_filter("tojson", filter_tojson);

    // Global functions
    env.add_function("mid", fn_mid);
    env.add_function("vlan_color", fn_vlan_color);
    env.add_function("poe_percent", fn_poe_percent);

    for path in TemplateAssets::iter() {
        let Some(file) = TemplateAssets::get(path.as_ref()) else {
            continue;
        };
        let name = path.replace('\\', "/");
        let content = std::str::from_utf8(file.data.as_ref())
            .with_context(|| format!("non-UTF-8 template: {name}"))?
            .to_string();
        env.add_template_owned(name.clone(), content)
            .with_context(|| format!("template compilation error for {name}"))?;
    }

    Ok(env)
}

fn value_to_i64(v: &Value) -> i64 {
    if let Some(n) = v.as_i64() {
        n
    } else if let Ok(f) = f64::try_from(v.clone()) {
        f as i64
    } else {
        0
    }
}

fn value_to_f64(v: &Value) -> f64 {
    if let Ok(f) = f64::try_from(v.clone()) {
        f
    } else if let Some(n) = v.as_i64() {
        n as f64
    } else {
        0.0
    }
}

fn filter_format_rate(v: Value) -> String {
    let bps = value_to_i64(&v);
    let f = bps as f64;
    if f >= 1e9 {
        format!("{:.2} Gbps", f / 1e9)
    } else if f >= 1e6 {
        format!("{:.1} Mbps", f / 1e6)
    } else if f >= 1e3 {
        format!("{:.0} Kbps", f / 1e3)
    } else {
        format!("{bps} bps")
    }
}

fn filter_format_bytes(v: Value) -> String {
    let b = value_to_i64(&v);
    let f = b as f64;
    if f >= 1e12 {
        format!("{:.2} TB", f / 1e12)
    } else if f >= 1e9 {
        format!("{:.1} GB", f / 1e9)
    } else if f >= 1e6 {
        format!("{:.1} MB", f / 1e6)
    } else if f >= 1e3 {
        format!("{:.1} KB", f / 1e3)
    } else {
        format!("{b} B")
    }
}

fn filter_format_uptime(v: Value) -> String {
    let sec = value_to_i64(&v);
    if sec < 60 {
        return format!("{sec}s");
    }
    let d = sec / 86400;
    let h = (sec % 86400) / 3600;
    let m = (sec % 3600) / 60;
    if d > 0 {
        format!("{d}d {h}h {m}m")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else {
        format!("{m}m")
    }
}

fn filter_time_ago(v: Value) -> String {
    let Some(raw) = v.as_str() else {
        return "--".into();
    };
    let Some(dt) = parse_timestamp(raw) else {
        return "--".into();
    };
    let secs = (Utc::now() - dt).num_seconds();
    if secs < 5 {
        "just now".into()
    } else if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else if secs < 86400 {
        format!("{}h ago", secs / 3600)
    } else {
        format!("{}d ago", secs / 86400)
    }
}

fn filter_local_time(v: Value) -> String {
    let Some(raw) = v.as_str() else {
        return "--".into();
    };
    let Some(dt) = parse_timestamp(raw) else {
        return "--".into();
    };
    dt.with_timezone(&Local).format("%H:%M:%S").to_string()
}

fn filter_f1(v: Value) -> String {
    format!("{:.1}", value_to_f64(&v))
}

fn filter_f0(v: Value) -> String {
    format!("{:.0}", value_to_f64(&v))
}

fn filter_tojson(v: Value) -> String {
    serde_json::to_string(&v).unwrap_or_else(|_| "[]".into())
}

fn fn_mid(a: i64, b: i64) -> i64 {
    (a + b) / 2
}

fn fn_vlan_color(vlan_map: Value, vlan_id: Value) -> String {
    let key = vlan_id.to_string();
    let entry = vlan_map
        .get_item(&Value::from(key))
        .ok()
        .filter(|v| !v.is_undefined() && !v.is_none())
        .or_else(|| {
            vlan_map
                .get_item(&vlan_id)
                .ok()
                .filter(|v| !v.is_undefined() && !v.is_none())
        });
    if let Some(v) = entry
        && let Ok(color_val) = v.get_attr("color")
        && let Some(c) = color_val.as_str()
        && !c.is_empty()
    {
        return c.to_string();
    }
    "#006FFF".to_string()
}

fn fn_poe_percent(draw: Value, budget: Value) -> i64 {
    let d = value_to_f64(&draw);
    let b = value_to_f64(&budget);
    if b <= 0.0 {
        return 0;
    }
    ((d / b) * 100.0).round().clamp(0.0, 100.0) as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inform::packet::{decode_packet, encode_packet, DEFAULT_AUTH_KEY_HEX, FLAG_ENCRYPTED, FLAG_ZLIB};
    use crate::inform::server::InformServer;
    use axum::body::Body;
    use axum::http::header::{CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE};
    use axum::http::{Method, Request as HttpRequest};
    use http_body_util::BodyExt;
    use tempfile::tempdir;
    use tower::ServiceExt;

    async fn body_text(resp: Response) -> String {
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[tokio::test]
    async fn test_end_to_end_web_and_inform_flow() {
        let store = Store::open(":memory:").expect("in-memory store");
        let fw_dir = tempdir().expect("firmware tempdir");
        let cfg = Config {
            web_addr: "127.0.0.1:8443".into(),
            inform_addr: "127.0.0.1:8088".into(),
            db_path: ":memory:".into(),
            ..Default::default()
        };
        let auth_mgr = AuthManager::new(store.clone());
        let disc = DiscoveryListener::new(store.clone());
        let fw_mgr = FirmwareManager::new(store.clone(), fw_dir.path());
        let scanner = NetScanner::new(store.clone());
        let inform_srv = InformServer::new(store.clone(), fw_dir.path().to_path_buf(), false);

        let web_srv = WebServer::new(
            cfg,
            store.clone(),
            auth_mgr,
            Some(disc),
            Some(fw_mgr),
            Some(scanner),
        )
        .expect("init WebServer");
        let app = web_srv.router();
        let inform_app = inform_srv.router();

        // 1. First visit redirects to /setup
        let resp = app
            .clone()
            .oneshot(HttpRequest::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            resp.headers().get(LOCATION).and_then(|v| v.to_str().ok()),
            Some("/setup")
        );

        // 2. Complete administrator setup
        let setup_body = "username=admin&password=supersecret&inform_url=http%3A%2F%2F127.0.0.1%3A8088%2Finform";
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method(Method::POST)
                    .uri("/setup")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(setup_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let set_cookie = resp
            .headers()
            .get(SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .expect("session cookie after setup");
        let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

        // 3. Real USWED36 /inform packet
        let mac = "8c:ed:e1:12:94:bd";
        let payload = br#"{"mac":"8c:ed:e1:12:94:bd","model":"USWED36","ip":"192.168.0.65","version":"2.1.8.971","default":true,"uptime":500,"system-stats":{"cpu":"13.0","mem":"83.0"},"port_table":[{"port_idx":1,"media":"2P5GE","up":true,"speed":1000,"full_duplex":true,"stp_state":"forwarding","rx_bytes-r":218.88,"tx_bytes-r":271.97,"last_connection":{"mac":"18:69:45:51:f9:28","connected":true}}]}"#;
        let raw_pkt = encode_packet(
            mac,
            FLAG_ENCRYPTED | FLAG_ZLIB,
            DEFAULT_AUTH_KEY_HEX,
            payload,
        )
        .expect("encode inform");
        let inf_resp = inform_app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method(Method::POST)
                    .uri("/inform")
                    .body(Body::from(raw_pkt.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(inf_resp.status(), StatusCode::OK);

        let dev = store.get_device(mac).unwrap().expect("device USWED36");
        assert_eq!(dev.platform, "USWED36");
        assert_eq!(dev.ports.len(), 10);

        // 4. Adoption via Web UI (?view=dashboard)
        let adopt_resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method(Method::POST)
                    .uri(format!("/devices/{mac}/adopt?view=dashboard"))
                    .header(COOKIE, &cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(adopt_resp.status(), StatusCode::OK);
        let adopt_html = body_text(adopt_resp).await;
        assert!(adopt_html.contains("<hx-partial"));

        // 5. Subsequent inform receives setparam
        let inf_resp2 = inform_app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method(Method::POST)
                    .uri("/inform")
                    .body(Body::from(raw_pkt))
                    .unwrap(),
            )
            .await
            .unwrap();
        let inf_bytes = inf_resp2.into_body().collect().await.unwrap().to_bytes();
        let resp_pkt = decode_packet(&inf_bytes, DEFAULT_AUTH_KEY_HEX).expect("decode resp");
        let resp_json: serde_json::Value = serde_json::from_slice(&resp_pkt.payload).unwrap();
        assert_eq!(resp_json["_type"], "setparam");

        // 6. Update port 1 with VLAN + Rate Limit + Storm Control
        let port_body = "name=Server+Trunk&enabled=1&op_mode=switch&native_vlan_id=1&tagged_vlan_mode=custom&tagged_vlans=10%2C20&speed_mode=2500&flow_ctrl=1&stp_port_mode=1&egress_limit_kbps=500000&storm_ctrl=1&storm_bcast=1000";
        let port_resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method(Method::POST)
                    .uri(format!("/devices/{mac}/ports/1"))
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(COOKIE, &cookie_pair)
                    .body(Body::from(port_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(port_resp.status(), StatusCode::OK);
        let port_html = body_text(port_resp).await;
        assert!(port_html.contains(r##"hx-target="#device-faceplate-wrap""##));
        assert!(port_html.contains("switch.port.1.vlan.tagged=10,20"));

        // 7. Verify HTTP 200 rendering of all application pages
        let pages = [
            "/".to_string(),
            "/devices".to_string(),
            format!("/devices/{mac}"),
            "/networks".to_string(),
            "/topology".to_string(),
            "/firmware".to_string(),
            "/inspector".to_string(),
            "/settings".to_string(),
        ];
        for path in pages {
            let r = app
                .clone()
                .oneshot(
                    HttpRequest::builder()
                        .uri(&path)
                        .header(COOKIE, &cookie_pair)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK, "page {path} failed");
        }

        // 8. Verify static asset with Cache-Control
        let static_resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/static/vendor/htmx.min.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(static_resp.status(), StatusCode::OK);
        assert_eq!(
            static_resp
                .headers()
                .get(CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("public, max-age=86400")
        );
    }

    #[tokio::test]
    async fn test_desktop_auto_login_loopback() {
        let store = Store::open(":memory:").expect("in-memory store");
        let auth_mgr = AuthManager::new(store.clone());
        let cfg = Config {
            web_addr: "127.0.0.1:8443".into(),
            inform_addr: "127.0.0.1:8088".into(),
            db_path: ":memory:".into(),
            ..Default::default()
        };
        let web_srv = WebServer::new(cfg, store, auth_mgr.clone(), None, None, None)
            .expect("init WebServer")
            .with_desktop_auto_login(true);
        let app = web_srv.router();

        // With 0 users it must still redirect to /setup
        let r0 = app
            .clone()
            .oneshot(HttpRequest::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r0.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            r0.headers().get(LOCATION).and_then(|v| v.to_str().ok()),
            Some("/setup")
        );

        // After admin creation, loopback logs in directly without a cookie
        auth_mgr.setup_admin("admin", "supersecret").unwrap();
        let r1 = app
            .oneshot(
                HttpRequest::builder()
                    .uri("/")
                    .header(HOST, "127.0.0.1:8443")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_topology_vlan_filter_http_and_host_save_isolation() {
        let store = Store::open(":memory:").expect("in-memory store");
        let auth_mgr = AuthManager::new(store.clone());
        auth_mgr.setup_admin("admin", "supersecret").unwrap();

        store
            .upsert_vlan(&NetworkVLAN {
                id: 0,
                vlan_id: 4,
                name: "Guest Network".into(),
                subnet: "192.168.4.0/24".into(),
                color: "#00C48C".into(),
                is_default: false,
                description: "IoT".into(),
            })
            .unwrap();
        store
            .upsert_lan_host(&LANHost {
                mac: "18:69:45:51:f9:28".into(),
                ip: "192.168.0.15".into(),
                hostname: "sisco-v1".into(),
                online: true,
                vlan_id: 1,
                ..Default::default()
            })
            .unwrap();
        store
            .upsert_lan_host(&LANHost {
                mac: "ec:e5:12:00:00:04".into(),
                ip: "192.168.4.12".into(),
                hostname: "tado-v4".into(),
                online: true,
                vlan_id: 4,
                ..Default::default()
            })
            .unwrap();

        let scanner = NetScanner::new(store.clone());
        let cfg = Config {
            web_addr: "127.0.0.1:8443".into(),
            inform_addr: "127.0.0.1:8088".into(),
            db_path: ":memory:".into(),
            ..Default::default()
        };
        let web_srv = WebServer::new(cfg, store.clone(), auth_mgr, None, None, Some(scanner))
            .expect("init WebServer")
            .with_desktop_auto_login(true);
        let app = web_srv.router();

        // VLAN 4 filter via GET /partials/topology?topo_vlan=4 shows tado-v4 and excludes sisco-v1
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/partials/topology?topo_vlan=4")
                    .header(HOST, "127.0.0.1:8443")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8(
            resp.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(body.contains("tado-v4"), "expected VLAN 4 host to be visible");
        assert!(
            !body.contains("sisco-v1"),
            "VLAN 1 host must be filtered out when topo_vlan=4"
        );

        // Saving host with vlan_id=4 while topo_vlan=0 must not conflict!
        let save_resp = app
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/topology/host/ec:e5:12:00:00:04")
                    .header(HOST, "127.0.0.1:8443")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "custom_name=Tado+Bridge&device_type=iot&vlan_id=4&switch_mac=&switch_port=0&parent_mac=&notes=&topo_vlan=0",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(save_resp.status(), StatusCode::OK);
        let saved = store.get_lan_host("ec:e5:12:00:00:04").unwrap().unwrap();
        assert_eq!(saved.vlan_id, 4);
        assert_eq!(saved.custom_name, "Tado Bridge");
    }

    #[tokio::test]
    async fn test_firmware_partial_polling_and_port_7_4_flags_http() {
        let store = Store::open(":memory:").expect("in-memory store");
        let auth_mgr = AuthManager::new(store.clone());
        auth_mgr.setup_admin("admin", "supersecret").unwrap();

        let mac = "8c:ed:e1:12:94:bd";
        store
            .upsert_device(&Device {
                mac: mac.into(),
                name: "USW-Flex-2.5G-8".into(),
                model: "USW-Flex-2.5G-8".into(),
                platform: "USWED36".into(),
                ip: "192.168.0.3".into(),
                version: "7.4.12.1073".into(),
                latest_version: "7.4.12.1073".into(),
                firmware_url: "https://fw-download.ubnt.com/test.bin".into(),
                state: "connected".into(),
                last_seen: Utc::now(),
                ..Default::default()
            })
            .unwrap();

        let cfg = Config {
            web_addr: "127.0.0.1:8443".into(),
            inform_addr: "127.0.0.1:8088".into(),
            db_path: ":memory:".into(),
            ..Default::default()
        };
        let web_srv = WebServer::new(cfg, store.clone(), auth_mgr, None, None, None)
            .expect("init WebServer")
            .with_desktop_auto_login(true);
        let app = web_srv.router();

        // 1. No active upgrade -> no 3s polling
        let r0 = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/partials/firmware")
                    .header(HOST, "127.0.0.1:8443")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r0.status(), StatusCode::OK);
        let b0 = String::from_utf8(
            r0.into_body().collect().await.unwrap().to_bytes().to_vec(),
        )
        .unwrap();
        assert!(!b0.contains("every 3s"));

        // 2. Upgrade in progress -> 3s polling active and progress bar visible
        store.set_device_state(mac, "upgrading").unwrap();
        store.set_upgrade_delivering(mac, "2.1.8.971", "7.4.12.1073", Some(110));
        let r1 = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/partials/firmware")
                    .header(HOST, "127.0.0.1:8443")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        let b1 = String::from_utf8(
            r1.into_body().collect().await.unwrap().to_bytes().to_vec(),
        )
        .unwrap();
        assert!(b1.contains("every 3s"), "expected 3s polling during OTA");
        assert!(b1.contains("Downloading firmware"), "expected OTA stage label");

        // 3. Upgrade completed -> 100% progress bar and 3s polling stopped
        store.set_device_state(mac, "connected").unwrap();
        store.set_upgrade_completed(mac, "7.4.12.1073");
        let r2 = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/partials/firmware")
                    .header(HOST, "127.0.0.1:8443")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        let b2 = String::from_utf8(
            r2.into_body().collect().await.unwrap().to_bytes().to_vec(),
        )
        .unwrap();
        assert!(!b2.contains("every 3s"), "3s polling must stop upon completion");
        assert!(b2.contains("100%"));

        // 4. POST port configuration with new 7.4+ flags (stp_edge_mode, stp_bpdu_guard, loop_protect)
        let r_port = app
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri(format!("/devices/{mac}/ports/1"))
                    .header(HOST, "127.0.0.1:8443")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "name=PC+Studio&enabled=1&op_mode=switch&native_vlan_id=1&tagged_vlan_mode=block_all&speed_mode=auto&stp_port_mode=1&stp_edge_mode=enabled&stp_bpdu_guard=1&loop_protect=1&lldp_med=1",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_port.status(), StatusCode::OK);
        let b_port = String::from_utf8(
            r_port
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(b_port.contains("switch.port.1.stp.edge=enabled"));
        assert!(b_port.contains("switch.port.1.stp.bpdu_guard=enabled"));
        assert!(b_port.contains("switch.port.1.keepalive=enabled"));
        let saved_port = store.get_port(mac, 1).unwrap().unwrap();
        assert_eq!(saved_port.stp_edge_mode, "enabled");
        assert!(saved_port.stp_bpdu_guard);
        assert!(saved_port.loop_protect);
    }

    #[tokio::test]
    async fn test_config_backup_export_and_import_http() {
        let store = Store::open(":memory:").unwrap();
        let auth = AuthManager::new(store.clone());
        auth.setup_admin("admin", "secret123").unwrap();

        let mut st = store.get_settings().unwrap();
        st.site_name = "Exported Site".into();
        store.save_settings(&st).unwrap();
        store
            .upsert_vlan(&crate::models::NetworkVLAN {
                id: 0,
                vlan_id: 30,
                name: "Guest".into(),
                subnet: "192.168.30.0/24".into(),
                color: "#F59E0B".into(),
                is_default: false,
                description: "Guest network".into(),
            })
            .unwrap();

        let web = WebServer::new(
            Config::default(),
            store.clone(),
            auth,
            None,
            None,
            None,
        )
        .unwrap()
        .with_desktop_auto_login(true);
        let app = web.router();

        // 1. Export JSON backup
        let resp_exp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/settings/backup/export")
                    .header(HOST, "127.0.0.1:8443")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_exp.status(), StatusCode::OK);
        let disp = resp_exp
            .headers()
            .get(axum::http::header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(disp.contains("switchlite-backup-"));
        let backup_bytes = resp_exp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        let backup_json = String::from_utf8(backup_bytes).unwrap();
        assert!(backup_json.contains("Exported Site"));
        assert!(backup_json.contains("Guest"));

        // 2. Mutate store, then restore via multipart POST /settings/backup/import
        let mut st_mod = store.get_settings().unwrap();
        st_mod.site_name = "Changed Site".into();
        store.save_settings(&st_mod).unwrap();

        let boundary = "----SwitchLiteTestBoundary";
        let multipart_body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"backup_file\"; filename=\"backup.json\"\r\nContent-Type: application/json\r\n\r\n{backup_json}\r\n--{boundary}--\r\n"
        );
        let resp_imp = app
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/settings/backup/import")
                    .header(HOST, "127.0.0.1:8443")
                    .header(
                        CONTENT_TYPE,
                        format!("multipart/form-data; boundary={boundary}"),
                    )
                    .body(Body::from(multipart_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_imp.status(), StatusCode::OK);
        let body_imp = String::from_utf8(
            resp_imp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(body_imp.contains("Restored 2 VLAN(s)"));
        assert_eq!(store.get_settings().unwrap().site_name, "Exported Site");
    }
}
