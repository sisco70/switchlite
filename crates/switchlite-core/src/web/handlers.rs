//! Axum HTTP handlers for authentication, dashboard, devices, ports, VLANs, topology, firmware, inspector, and settings.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Extension, Multipart, Path, State};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Redirect, Response};
use chrono::Utc;

use crate::adopt::send_set_inform;
use crate::auth::{hash_password, SESSION_COOKIE};
use crate::firmware::build_local_download_url;
use crate::migrate::import_from_uos;
use crate::models::{ConfigBackup, NetworkVLAN, Session};
use crate::web::server::{
    extract_cookie, filter_parent_candidates, DeviceView, HostDrawerData, HostView, PageData,
    PortDrawerData, PortView, Toast, WebServer,
};

// --- Internal parsing utilities ---

fn parse_query(uri: &Uri) -> HashMap<String, String> {
    uri.query()
        .map(|q| url::form_urlencoded::parse(q.as_bytes()).into_owned().collect())
        .unwrap_or_default()
}

fn parse_form(body: &[u8]) -> HashMap<String, String> {
    url::form_urlencoded::parse(body).into_owned().collect()
}

fn form_str<'a>(map: &'a HashMap<String, String>, key: &str) -> &'a str {
    map.get(key).map(String::as_str).unwrap_or("")
}

fn parse_i32_default(raw: &str, def: i32) -> i32 {
    raw.trim().parse::<i32>().unwrap_or(def)
}

/// Determines the HTMX view to re-render from the `view` query parameter or the `HX-Target` header.
fn view_mode(query: &HashMap<String, String>, headers: &HeaderMap) -> String {
    if let Some(v) = query.get("view").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        return v.to_string();
    }
    let target = headers
        .get("HX-Target")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim_start_matches('#');
    match target {
        "dashboard-live" => "dashboard".into(),
        "device-faceplate-wrap" => "faceplate".into(),
        "inspector-feed-wrap" => "inspector".into(),
        "devices-table-wrap" => "devices".into(),
        _ => String::new(),
    }
}

/// HTML-escapes special characters for OOB `<hx-partial>` fragments.
fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Generates an HTMX 4 `<hx-partial>` to synchronize the Locate LED button label and styling.
fn locate_btn_partial(dev: Option<&DeviceView>) -> String {
    let Some(dev) = dev else {
        return String::new();
    };
    let (label, cls) = if dev.locating {
        (
            "Stop Locate LED",
            "bg-uos-blue text-white border-uos-blue hover:bg-uos-blue-hover",
        )
    } else {
        (
            "Locate LED",
            "bg-white dark:bg-uos-dark-surface border-slate-200 dark:border-slate-700 hover:border-uos-blue text-slate-700 dark:text-slate-200",
        )
    };
    format!(
        r##"<hx-partial hx-target="#locate-btn" hx-swap="outerHTML"><button id="locate-btn" type="button" hx-post="/devices/{}/locate?view=faceplate" hx-target="#device-faceplate-wrap" hx-swap="innerMorph" class="px-3 py-2 rounded-lg text-xs font-medium border transition-colors cursor-pointer {cls}">{label}</button></hx-partial>"##,
        dev.mac
    )
}

// --- Authentication and initial setup ---

/// Displays the initial administrator setup form.
pub async fn handle_setup_get(State(s): State<WebServer>) -> Response {
    if !s.auth.needs_setup().unwrap_or(false) {
        return Redirect::to("/login").into_response();
    }
    let settings = s.store.get_settings().unwrap_or_default();
    let data = PageData {
        title: "Initial Setup".into(),
        inform_url: settings.controller_inform_url,
        ..Default::default()
    };
    s.render_page("pages/setup.html", &data)
}

/// Creates the initial administrator account, saves the Inform URL, and sets the session cookie.
pub async fn handle_setup_post(State(s): State<WebServer>, body: Bytes) -> Response {
    if !s.auth.needs_setup().unwrap_or(false) {
        return Redirect::to("/login").into_response();
    }
    let form = parse_form(&body);
    let username = form_str(&form, "username").trim().to_string();
    let password = form_str(&form, "password").to_string();
    let inform_url = form_str(&form, "inform_url").trim().to_string();

    if username.is_empty() || password.len() < 6 {
        let data = PageData {
            title: "Initial Setup".into(),
            form_user: username,
            inform_url,
            error: "Please enter a valid username and a password of at least 6 characters.".into(),
            ..Default::default()
        };
        return s.render_page("pages/setup.html", &data);
    }

    let user = match s.auth.setup_admin(&username, &password) {
        Ok(u) => u,
        Err(err) => {
            let data = PageData {
                title: "Initial Setup".into(),
                form_user: username,
                inform_url,
                error: format!("Error creating user: {err}"),
                ..Default::default()
            };
            return s.render_page("pages/setup.html", &data);
        }
    };
    s.remember_desktop_user(user.id, &user.username);

    if !inform_url.is_empty() {
        let mut st = s.store.get_settings().unwrap_or_default();
        st.controller_inform_url = inform_url.clone();
        let _ = s.store.save_settings(&st);
    }

    s.store.add_event(
        "success",
        "system",
        "",
        &format!("Administrator account '{}' configured", user.username),
    );

    let token = match s.auth.create_session(user.id) {
        Ok(t) => t,
        Err(err) => {
            let data = PageData {
                title: "Initial Setup".into(),
                form_user: username,
                inform_url,
                error: format!("Error creating session: {err}"),
                ..Default::default()
            };
            return s.render_page("pages/setup.html", &data);
        }
    };

    let mut resp = Redirect::to("/").into_response();
    resp.headers_mut()
        .append(SET_COOKIE, s.build_session_cookie_header(&token));
    resp
}

/// Displays the login page (or redirects to setup/dashboard).
pub async fn handle_login_get(State(s): State<WebServer>, headers: HeaderMap) -> Response {
    if s.auth.needs_setup().unwrap_or(false) {
        return Redirect::to("/setup").into_response();
    }
    if s.session_from_headers(&headers).is_some() {
        return Redirect::to("/").into_response();
    }
    let data = PageData {
        title: "Sign In".into(),
        ..Default::default()
    };
    s.render_page("pages/login.html", &data)
}

/// Verifies administrator credentials and sets the session cookie.
pub async fn handle_login_post(State(s): State<WebServer>, body: Bytes) -> Response {
    let form = parse_form(&body);
    let username = form_str(&form, "username").trim().to_string();
    let password = form_str(&form, "password").to_string();

    let user = match s.auth.authenticate(&username, &password) {
        Ok(Some(u)) => u,
        _ => {
            let data = PageData {
                title: "Sign In".into(),
                form_user: username,
                error: "Invalid credentials. Please try again.".into(),
                ..Default::default()
            };
            return s.render_page("pages/login.html", &data);
        }
    };
    s.remember_desktop_user(user.id, &user.username);

    let token = match s.auth.create_session(user.id) {
        Ok(t) => t,
        Err(err) => {
            let data = PageData {
                title: "Sign In".into(),
                form_user: username,
                error: format!("Internal session error: {err}"),
                ..Default::default()
            };
            return s.render_page("pages/login.html", &data);
        }
    };

    let mut resp = Redirect::to("/").into_response();
    resp.headers_mut()
        .append(SET_COOKIE, s.build_session_cookie_header(&token));
    resp
}

/// Revokes the current session and redirects to the login page.
pub async fn handle_logout(State(s): State<WebServer>, headers: HeaderMap) -> Response {
    if let Some(token) = extract_cookie(&headers, SESSION_COOKIE) {
        let _ = s.auth.logout(&token);
    }
    let mut resp = Redirect::to("/login").into_response();
    resp.headers_mut()
        .append(SET_COOKIE, s.build_clear_cookie_header());
    resp
}

// --- Dashboard ---

/// Renders the main dashboard page.
pub async fn handle_dashboard(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
) -> Response {
    let data = s.compute_dashboard_data(&sess.username);
    s.render_page("pages/dashboard.html", &data)
}

/// Updates dashboard counters and switch cards via HTMX.
pub async fn handle_dashboard_partial(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
) -> Response {
    let data = s.compute_dashboard_data(&sess.username);
    s.render_partial_with_toast("partials/dashboard_live.html", &data, None, &[])
}

// --- Devices ---

/// Displays the full table of managed and discovered switches.
pub async fn handle_devices(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
) -> Response {
    let mut data = s.base_data(&sess.username, "UniFi Devices", "Switch Flex 2.5G", "devices");
    data.devices = s
        .store
        .list_devices()
        .unwrap_or_default()
        .into_iter()
        .map(DeviceView::from)
        .collect();
    s.render_page("pages/devices.html", &data)
}

/// Updates the devices table via HTMX.
pub async fn handle_devices_partial(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
) -> Response {
    let mut data = s.base_data(&sess.username, "UniFi Devices", "", "devices");
    data.devices = s
        .store
        .list_devices()
        .unwrap_or_default()
        .into_iter()
        .map(DeviceView::from)
        .collect();
    s.render_partial_with_toast("partials/device_table.html", &data, None, &[])
}

/// Displays switch details with faceplate and port management.
pub async fn handle_device_detail(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
    Path(mac): Path<String>,
    uri: Uri,
) -> Response {
    let query = parse_query(&uri);
    let sel_port = parse_i32_default(form_str(&query, "port"), 1);
    let Some(data) = s.build_device_detail_data(&sess.username, &mac, sel_port) else {
        return Redirect::to("/devices").into_response();
    };
    s.render_page("pages/device_detail.html", &data)
}

/// Updates faceplate, port table, telemetry, and Locate button together via HTMX.
pub async fn handle_device_faceplate_partial(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
    Path(mac): Path<String>,
    uri: Uri,
) -> Response {
    let query = parse_query(&uri);
    let sel_port = parse_i32_default(form_str(&query, "port"), 1);
    let Some(data) = s.build_device_detail_data(&sess.username, &mac, sel_port) else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    let port_table_html = s.render_to_string("partials/device_port_table.html", &data);
    let telemetry_html = data
        .port_drawer_data
        .as_ref()
        .map(|pd| s.render_to_string("partials/port_telemetry.html", pd))
        .unwrap_or_default();
    let extra_port_table = format!(
        r##"<hx-partial hx-target="#device-port-table-wrap" hx-swap="innerMorph">{port_table_html}</hx-partial>"##
    );
    let extra_telemetry = format!(
        r##"<hx-partial hx-target="#port-telemetry-strip" hx-swap="innerMorph">{telemetry_html}</hx-partial>"##
    );
    let extras = vec![
        extra_port_table,
        extra_telemetry,
        locate_btn_partial(data.device.as_ref()),
    ];
    s.render_partial_with_toast("partials/device_faceplate.html", &data, None, &extras)
}

/// Starts adoption in the store and attempts automatic SSH `set-inform` in the background.
pub async fn handle_device_adopt(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
    Path(mac): Path<String>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let dev = match s.store.adopt_device(&mac) {
        Ok(d) => d,
        Err(err) => {
            let toast = Toast::error(format!("Adoption error: {err}"));
            return s.render_partial_with_toast("", &(), Some(&toast), &[]);
        }
    };
    s.store.add_event(
        "info",
        "adoption",
        &dev.mac,
        &format!("Adoption started for {} ({})", dev.name, dev.model),
    );

    // Send SSH set-inform (ubnt/ubnt) in background for factory-default switches discovered via L2
    if !dev.ip.is_empty() {
        let settings = s.store.get_settings().unwrap_or_default();
        let inform_url = settings.controller_inform_url;
        let ip = dev.ip.clone();
        let dev_mac = dev.mac.clone();
        let dev_name = dev.name.clone();
        let store_bg = s.store.clone();
        tokio::spawn(async move {
            let res = tokio::time::timeout(
                Duration::from_secs(10),
                send_set_inform(&ip, &inform_url, "ubnt", "ubnt"),
            )
            .await;
            match res {
                Ok(Ok(out)) => {
                    store_bg.add_event(
                        "info",
                        "adoption",
                        &dev_mac,
                        &format!(
                            "SSH set-inform sent to {} ({}): {}",
                            dev_name,
                            ip,
                            out.trim()
                        ),
                    );
                }
                Ok(Err(err)) => {
                    store_bg.add_event(
                        "warn",
                        "adoption",
                        &dev_mac,
                        &format!(
                            "Automatic SSH set-inform to {ip} failed (waiting for direct /inform): {err}"
                        ),
                    );
                }
                Err(_) => {
                    store_bg.add_event(
                        "warn",
                        "adoption",
                        &dev_mac,
                        &format!(
                            "Automatic SSH set-inform to {ip} timed out (waiting for direct /inform)"
                        ),
                    );
                }
            }
        });
    }

    let toast = Toast::info(format!(
        "Adoption started for {} — sending set-inform and provisioning in progress.",
        dev.name
    ));
    let query = parse_query(&uri);
    match view_mode(&query, &headers).as_str() {
        "dashboard" => {
            let data = s.compute_dashboard_data(&sess.username);
            s.render_partial_with_toast("partials/dashboard_live.html", &data, Some(&toast), &[])
        }
        "faceplate" => {
            let data = s
                .build_device_detail_data(&sess.username, &mac, 1)
                .unwrap_or_default();
            s.render_partial_with_toast("partials/device_faceplate.html", &data, Some(&toast), &[])
        }
        _ => {
            let mut data = s.base_data(&sess.username, "UniFi Devices", "", "devices");
            data.devices = s
                .store
                .list_devices()
                .unwrap_or_default()
                .into_iter()
                .map(DeviceView::from)
                .collect();
            s.render_partial_with_toast("partials/device_table.html", &data, Some(&toast), &[])
        }
    }
}

/// Toggles the Locate LED blinking on the switch.
pub async fn handle_device_locate(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
    Path(mac): Path<String>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let Some(dev) = s.store.get_device(&mac).ok().flatten() else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    let next = !dev.locating;
    let _ = s.store.set_device_locating(&mac, next);
    let (cmd, msg) = if next {
        ("set-locate", format!("Locate LED enabled on {}", dev.name))
    } else {
        (
            "unset-locate",
            format!("Locate LED stopped on {}", dev.name),
        )
    };
    let _ = s.store.enqueue_command(&mac, cmd, "{}");
    s.store.add_event("info", "command", &mac, &msg);
    let toast = Toast::info(msg);

    let query = parse_query(&uri);
    if view_mode(&query, &headers) == "faceplate" {
        let data = s
            .build_device_detail_data(&sess.username, &mac, 1)
            .unwrap_or_default();
        let extras = vec![locate_btn_partial(data.device.as_ref())];
        return s.render_partial_with_toast(
            "partials/device_faceplate.html",
            &data,
            Some(&toast),
            &extras,
        );
    }
    let mut data = s.base_data(&sess.username, "UniFi Devices", "", "devices");
    data.devices = s
        .store
        .list_devices()
        .unwrap_or_default()
        .into_iter()
        .map(DeviceView::from)
        .collect();
    s.render_partial_with_toast("partials/device_table.html", &data, Some(&toast), &[])
}

/// Queues a soft reboot command for the next `/inform`.
pub async fn handle_device_reboot(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
    Path(mac): Path<String>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let Some(dev) = s.store.get_device(&mac).ok().flatten() else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    let _ = s
        .store
        .enqueue_command(&mac, "reboot", r#"{"reboot_type":"soft"}"#);
    s.store.add_event(
        "warn",
        "command",
        &mac,
        &format!("Reboot command queued for {}", dev.name),
    );
    let toast = Toast::warn(format!(
        "Reboot queued for {} (will run on the next inform).",
        dev.name
    ));

    let query = parse_query(&uri);
    if view_mode(&query, &headers) == "faceplate" {
        let data = s
            .build_device_detail_data(&sess.username, &mac, 1)
            .unwrap_or_default();
        return s.render_partial_with_toast(
            "partials/device_faceplate.html",
            &data,
            Some(&toast),
            &[],
        );
    }
    let mut data = s.base_data(&sess.username, "UniFi Devices", "", "devices");
    data.devices = s
        .store
        .list_devices()
        .unwrap_or_default()
        .into_iter()
        .map(DeviceView::from)
        .collect();
    s.render_partial_with_toast("partials/device_table.html", &data, Some(&toast), &[])
}

/// Queues clearing traffic counters for all ports on the switch.
pub async fn handle_device_clear_counters(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
    Path(mac): Path<String>,
) -> Response {
    let _ = s.store.enqueue_command(&mac, "clear-all-counters", "{}");
    s.store.add_event(
        "info",
        "command",
        &mac,
        "Clear counters for all ports queued",
    );
    let data = s
        .build_device_detail_data(&sess.username, &mac, 1)
        .unwrap_or_default();
    let toast = Toast::info("Counter reset (clear-all-counters) queued.");
    s.render_partial_with_toast("partials/device_faceplate.html", &data, Some(&toast), &[])
}

/// Queues the `setdefault` command to restore the switch to factory settings.
pub async fn handle_device_factory_reset(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
    Path(mac): Path<String>,
) -> Response {
    let _ = s.store.enqueue_command(&mac, "setdefault", "{}");
    s.store.add_event(
        "warn",
        "command",
        &mac,
        "Factory Reset command (setdefault) queued",
    );
    let data = s
        .build_device_detail_data(&sess.username, &mac, 1)
        .unwrap_or_default();
    let toast = Toast::warn("Factory Reset (setdefault) queued for the next inform.");
    s.render_partial_with_toast("partials/device_faceplate.html", &data, Some(&toast), &[])
}

/// Updates global switch settings (name, management VLAN, Jumbo, STP, IP).
pub async fn handle_device_meta(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
    Path(mac): Path<String>,
    body: Bytes,
) -> Response {
    let form = parse_form(&body);
    let Some(mut dev) = s.store.get_device(&mac).ok().flatten() else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };

    let name = form_str(&form, "name").trim();
    dev.name = if name.is_empty() {
        "Flex Switch".into()
    } else {
        name.to_string()
    };
    dev.led_enabled = form_str(&form, "led_enabled") == "1";
    dev.management_vlan = parse_i32_default(form_str(&form, "management_vlan"), 1);
    dev.jumbo_frames = form_str(&form, "jumbo_frames") == "1";
    dev.stp_status = form_str(&form, "stp_status") == "1";
    let stp_ver = form_str(&form, "stp_version");
    if !stp_ver.is_empty() {
        dev.stp_version = stp_ver.to_string();
    }
    dev.stp_priority = parse_i32_default(form_str(&form, "stp_priority"), 32768);
    let combo = form_str(&form, "combo_prefer");
    if !combo.is_empty() {
        dev.combo_prefer = combo.to_string();
    }
    let ip_mode = form_str(&form, "ip_mode");
    if !ip_mode.is_empty() {
        dev.ip_mode = ip_mode.to_string();
    }
    dev.static_ip = form_str(&form, "static_ip").trim().to_string();
    dev.static_netmask = form_str(&form, "static_netmask").trim().to_string();
    dev.static_gateway = form_str(&form, "static_gateway").trim().to_string();
    dev.static_dns1 = form_str(&form, "static_dns1").trim().to_string();

    if let Err(err) = s.store.update_device_global_config(&dev) {
        let toast = Toast::error(err.to_string());
        return s.render_partial_with_toast("", &(), Some(&toast), &[]);
    }
    s.store.add_event(
        "info",
        "config",
        &mac,
        &format!(
            "Global settings for {} updated (Mgmt VLAN={}, Jumbo={}, STP={})",
            dev.name, dev.management_vlan, dev.jumbo_frames, dev.stp_status
        ),
    );
    let data = s
        .build_device_detail_data(&sess.username, &mac, 1)
        .unwrap_or_default();
    let extra_preview = format!(
        r##"<hx-partial hx-target="#provision-preview" hx-swap="innerHTML">{}</hx-partial>"##,
        escape_html(&data.provision_preview)
    );
    let toast = Toast::info("Switch configuration saved and queued for provisioning.");
    s.render_partial_with_toast(
        "partials/device_faceplate.html",
        &data,
        Some(&toast),
        &[extra_preview],
    )
}

/// Validates and saves the 32-character hex AES-128 key used to decrypt `/inform` packets.
pub async fn handle_device_auth_key(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
    Path(mac): Path<String>,
    body: Bytes,
) -> Response {
    let form = parse_form(&body);
    let key = form_str(&form, "auth_key").trim().to_string();
    if !key.is_empty() && key.len() != 32 {
        let data = s
            .build_device_detail_data(&sess.username, &mac, 1)
            .unwrap_or_default();
        let toast = Toast::error(
            "AuthKey must be exactly 32 hexadecimal characters (16-byte AES-128).",
        );
        return s.render_partial_with_toast(
            "partials/device_faceplate.html",
            &data,
            Some(&toast),
            &[],
        );
    }
    let _ = s.store.update_device_auth_key(&mac, &key);
    s.store.add_event(
        "info",
        "config",
        &mac,
        "AuthKey updated for Inform decryption",
    );
    let data = s
        .build_device_detail_data(&sess.username, &mac, 1)
        .unwrap_or_default();
    let toast = Toast::info("AuthKey saved to SQLite.");
    s.render_partial_with_toast("partials/device_faceplate.html", &data, Some(&toast), &[])
}

/// Permanently removes the device from the local SQLite database.
pub async fn handle_device_delete(
    State(s): State<WebServer>,
    Path(mac): Path<String>,
) -> Response {
    let _ = s.store.delete_device(&mac);
    s.store
        .add_event("warn", "system", &mac, "Device removed from SwitchLite");
    Redirect::to("/devices").into_response()
}

// --- Port management ---

/// Returns the configuration drawer partial for a single port.
pub async fn handle_port_get(
    State(s): State<WebServer>,
    Path((mac, idx_str)): Path<(String, String)>,
) -> Response {
    let idx = parse_i32_default(&idx_str, 1);
    let Some(dev) = s.store.get_device(&mac).ok().flatten() else {
        return (StatusCode::NOT_FOUND, "device not found").into_response();
    };
    let Some(port) = s.store.get_port(&mac, idx).ok().flatten() else {
        return (StatusCode::NOT_FOUND, "port not found").into_response();
    };
    let vlans = s.store.list_vlans().unwrap_or_default();
    let drawer = PortDrawerData {
        port: Some(PortView::from(port)),
        spec: dev.spec(),
        vlans,
    };
    s.render_partial_with_toast("partials/port_drawer.html", &drawer, None, &[])
}

/// Saves a port's configuration and updates the drawer, faceplate, table, and preview.
pub async fn handle_port_update(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
    Path((mac, idx_str)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let idx = parse_i32_default(&idx_str, 1);
    let form = parse_form(&body);
    let Some(mut existing) = s.store.get_port(&mac, idx).ok().flatten() else {
        return (StatusCode::NOT_FOUND, "port not found").into_response();
    };

    let name = form_str(&form, "name").trim();
    existing.name = if name.is_empty() {
        format!("Port {idx}")
    } else {
        name.to_string()
    };
    existing.enabled = form_str(&form, "enabled") == "1";
    let op_mode = form_str(&form, "op_mode");
    if !op_mode.is_empty() {
        existing.op_mode = op_mode.to_string();
    }
    existing.mirror_src_port = parse_i32_default(form_str(&form, "mirror_src_port"), 0);
    existing.native_vlan_id = parse_i32_default(form_str(&form, "native_vlan_id"), 1);
    let tagged_mode = form_str(&form, "tagged_vlan_mode");
    existing.tagged_vlan_mode = if tagged_mode.is_empty() {
        "all".into()
    } else {
        tagged_mode.to_string()
    };
    existing.tagged_vlans = form_str(&form, "tagged_vlans").trim().to_string();
    existing.excluded_vlans = form_str(&form, "excluded_vlans").trim().to_string();
    let speed_mode = form_str(&form, "speed_mode");
    existing.speed_mode = if speed_mode.is_empty() {
        "auto".into()
    } else {
        speed_mode.to_string()
    };
    let poe_mode = form_str(&form, "poe_mode");
    if !poe_mode.is_empty() {
        existing.poe_mode = poe_mode.to_string();
    }
    existing.port_isolation = form_str(&form, "port_isolation") == "1";
    existing.flow_ctrl = form_str(&form, "flow_ctrl") == "1";
    existing.stp_port_mode = form_str(&form, "stp_port_mode") == "1";
    existing.stp_edge_mode = match form_str(&form, "stp_edge_mode") {
        "enabled" => "enabled".into(),
        "disabled" => "disabled".into(),
        _ => "auto".into(),
    };
    existing.stp_bpdu_guard = form_str(&form, "stp_bpdu_guard") == "1";
    existing.loop_protect = form_str(&form, "loop_protect") == "1";
    existing.egress_limit_kbps = parse_i32_default(form_str(&form, "egress_limit_kbps"), 0);
    existing.storm_ctrl = form_str(&form, "storm_ctrl") == "1";
    existing.storm_bcast = parse_i32_default(form_str(&form, "storm_bcast"), 0);
    existing.storm_mcast = parse_i32_default(form_str(&form, "storm_mcast"), 0);
    existing.storm_ucast = parse_i32_default(form_str(&form, "storm_ucast"), 0);
    existing.lldp_med = form_str(&form, "lldp_med") == "1";

    if let Err(err) = s.store.update_port_config(&existing) {
        let toast = Toast::error(format!("Error saving port: {err}"));
        return s.render_partial_with_toast("", &(), Some(&toast), &[]);
    }

    s.store.add_event(
        "info",
        "port",
        &mac,
        &format!(
            "Port {} ({}) updated: PVID={} Tagged={} Speed={} Mode={}",
            idx,
            existing.name,
            existing.native_vlan_id,
            existing.tagged_vlan_mode,
            existing.speed_mode,
            existing.op_mode
        ),
    );

    let detail = s
        .build_device_detail_data(&sess.username, &mac, idx)
        .unwrap_or_default();
    let faceplate_html = s.render_to_string("partials/device_faceplate.html", &detail);
    let port_table_html = s.render_to_string("partials/device_port_table.html", &detail);
    let extras = vec![
        format!(
            r##"<hx-partial hx-target="#device-faceplate-wrap" hx-swap="innerMorph">{faceplate_html}</hx-partial>"##
        ),
        format!(
            r##"<hx-partial hx-target="#device-port-table-wrap" hx-swap="innerMorph">{port_table_html}</hx-partial>"##
        ),
        format!(
            r##"<hx-partial hx-target="#provision-preview" hx-swap="innerHTML">{}</hx-partial>"##,
            escape_html(&detail.provision_preview)
        ),
    ];
    let toast = Toast::info(format!(
        "Port {idx} saved — provisioning will be sent on the next /inform."
    ));
    let empty_ctx = serde_json::Map::<String, serde_json::Value>::new();
    match detail.port_drawer_data {
        Some(ref pd) => s.render_partial_with_toast(
            "partials/port_drawer.html",
            pd,
            Some(&toast),
            &extras,
        ),
        None => s.render_partial_with_toast(
            "partials/port_drawer.html",
            &empty_ctx,
            Some(&toast),
            &extras,
        ),
    }
}

/// Queues a PoE power cycle on the selected port.
pub async fn handle_port_poe_cycle(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
    Path((mac, idx_str)): Path<(String, String)>,
) -> Response {
    let idx = parse_i32_default(&idx_str, 1);
    let _ = s
        .store
        .enqueue_command(&mac, "power-cycle", &format!(r#"{{"port":{idx}}}"#));
    s.store.add_event(
        "warn",
        "port",
        &mac,
        &format!("PoE power cycle requested on Port {idx}"),
    );
    let detail = s
        .build_device_detail_data(&sess.username, &mac, idx)
        .unwrap_or_default();
    let toast = Toast::warn(format!("PoE power cycle queued for Port {idx}."));
    let empty_ctx = serde_json::Map::<String, serde_json::Value>::new();
    match detail.port_drawer_data {
        Some(ref pd) => {
            s.render_partial_with_toast("partials/port_drawer.html", pd, Some(&toast), &[])
        }
        None => {
            s.render_partial_with_toast("partials/port_drawer.html", &empty_ctx, Some(&toast), &[])
        }
    }
}

/// Queues clearing traffic counters for a single port.
pub async fn handle_port_clear_counters(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
    Path((mac, idx_str)): Path<(String, String)>,
) -> Response {
    let idx = parse_i32_default(&idx_str, 1);
    let _ = s
        .store
        .enqueue_command(&mac, "clear-counters", &format!(r#"{{"port":{idx}}}"#));
    s.store.add_event(
        "info",
        "port",
        &mac,
        &format!("Counter reset queued on Port {idx}"),
    );
    let detail = s
        .build_device_detail_data(&sess.username, &mac, idx)
        .unwrap_or_default();
    let toast = Toast::info(format!("Counter reset queued for Port {idx}."));
    let empty_ctx = serde_json::Map::<String, serde_json::Value>::new();
    match detail.port_drawer_data {
        Some(ref pd) => {
            s.render_partial_with_toast("partials/port_drawer.html", pd, Some(&toast), &[])
        }
        None => {
            s.render_partial_with_toast("partials/port_drawer.html", &empty_ctx, Some(&toast), &[])
        }
    }
}

// --- Networks and VLANs ---

/// Displays the 802.1Q VLAN management page.
pub async fn handle_networks(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
) -> Response {
    let mut data = s.base_data(
        &sess.username,
        "Networks & VLANs",
        "L2 Segmentation Management (802.1Q)",
        "networks",
    );
    data.vlans = s.store.list_vlans().unwrap_or_default();
    s.render_page("pages/networks.html", &data)
}

/// Creates or updates an 802.1Q VLAN and re-renders the list via HTMX.
pub async fn handle_network_save(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
    body: Bytes,
) -> Response {
    let form = parse_form(&body);
    let vlan_id = form_str(&form, "vlan_id").trim().parse::<i32>().ok();
    let name = form_str(&form, "name").trim().to_string();

    let Some(vlan_id) = vlan_id.filter(|&id| (1..=4094).contains(&id)) else {
        let mut data = s.base_data(&sess.username, "Networks & VLANs", "", "networks");
        data.vlans = s.store.list_vlans().unwrap_or_default();
        let toast = Toast::error("Please enter a valid VLAN ID (1-4094) and name.");
        return s.render_partial_with_toast("partials/vlan_list.html", &data, Some(&toast), &[]);
    };
    if name.is_empty() {
        let mut data = s.base_data(&sess.username, "Networks & VLANs", "", "networks");
        data.vlans = s.store.list_vlans().unwrap_or_default();
        let toast = Toast::error("Please enter a valid VLAN ID (1-4094) and name.");
        return s.render_partial_with_toast("partials/vlan_list.html", &data, Some(&toast), &[]);
    }

    let vlan = NetworkVLAN {
        id: 0,
        vlan_id,
        name: name.clone(),
        subnet: form_str(&form, "subnet").trim().to_string(),
        color: form_str(&form, "color").trim().to_string(),
        description: form_str(&form, "description").trim().to_string(),
        is_default: vlan_id == 1,
    };

    if let Err(err) = s.store.upsert_vlan(&vlan) {
        let mut data = s.base_data(&sess.username, "Networks & VLANs", "", "networks");
        data.vlans = s.store.list_vlans().unwrap_or_default();
        let toast = Toast::error(err.to_string());
        return s.render_partial_with_toast("partials/vlan_list.html", &data, Some(&toast), &[]);
    }

    let action = if form_str(&form, "editing") == "1" {
        "updated"
    } else {
        "created"
    };
    s.store.add_event(
        "success",
        "network",
        "",
        &format!("VLAN {vlan_id} ({name}) {action}"),
    );

    let mut data = s.base_data(&sess.username, "Networks & VLANs", "", "networks");
    data.vlans = s.store.list_vlans().unwrap_or_default();
    let toast = Toast::info(format!("VLAN {vlan_id} ({name}) {action}."));
    let mut resp = s.render_partial_with_toast("partials/vlan_list.html", &data, Some(&toast), &[]);
    resp.headers_mut().insert(
        HeaderName::from_static("x-vlan-saved"),
        HeaderValue::from_static("1"),
    );
    resp
}

/// Deletes a custom VLAN and updates the list via HTMX.
pub async fn handle_network_delete(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
    Path(id_str): Path<String>,
) -> Response {
    let vlan_id = parse_i32_default(&id_str, 0);
    let err = s.store.delete_vlan(vlan_id).err();
    let mut data = s.base_data(&sess.username, "Networks & VLANs", "", "networks");
    data.vlans = s.store.list_vlans().unwrap_or_default();
    if let Some(e) = err {
        let toast = Toast::error(e.to_string());
        return s.render_partial_with_toast("partials/vlan_list.html", &data, Some(&toast), &[]);
    }
    s.store
        .add_event("warn", "network", "", &format!("VLAN {vlan_id} deleted"));
    let toast = Toast::warn(format!("VLAN {vlan_id} deleted."));
    s.render_partial_with_toast("partials/vlan_list.html", &data, Some(&toast), &[])
}

// --- Vendor-agnostic network topology ---

/// Displays the full LAN topology map page.
pub async fn handle_topology(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
    uri: Uri,
) -> Response {
    let query = parse_query(&uri);
    let data = s.build_topology_data(&sess.username, &query, &HashMap::new(), "");
    s.render_page("pages/topology.html", &data)
}

/// Updates the topology SVG canvas and host list via HTMX.
pub async fn handle_topology_partial(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
    uri: Uri,
) -> Response {
    let query = parse_query(&uri);
    let data = s.build_topology_data(&sess.username, &query, &HashMap::new(), "");
    s.render_partial_with_toast("partials/topology_canvas.html", &data, None, &[])
}

/// Runs an immediate LAN scan and updates the topology map.
pub async fn handle_topology_scan(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
    uri: Uri,
    body: Bytes,
) -> Response {
    let query = parse_query(&uri);
    let form = parse_form(&body);
    let settings = s.store.get_settings().unwrap_or_default();
    let toast = if let Some(ref scanner) = s.scanner {
        match scanner.scan(&settings.scan_cidr).await {
            Ok(summary) => Some(Toast::info(format!(
                "Scan of {} completed: {} hosts discovered in {:.1}s.",
                summary.cidr,
                summary.hosts_found,
                summary.duration_ms as f64 / 1000.0
            ))),
            Err(err) => Some(Toast::error(format!("Scan failed: {err}"))),
        }
    } else {
        None
    };
    let data = s.build_topology_data(&sess.username, &query, &form, "");
    s.render_partial_with_toast("partials/topology_canvas.html", &data, toast.as_ref(), &[])
}

/// Returns the detail and edit drawer for a LAN host.
pub async fn handle_host_get(
    State(s): State<WebServer>,
    Path(mac): Path<String>,
) -> Response {
    let Some(host) = s.store.get_lan_host(&mac).ok().flatten() else {
        return (StatusCode::NOT_FOUND, "host not found").into_response();
    };
    let switches = s.store.list_devices().unwrap_or_default();
    let all_hosts = s.store.list_lan_hosts().unwrap_or_default();
    let vlans = s.store.list_vlans().unwrap_or_default();
    let parent_candidates = filter_parent_candidates(&all_hosts, &switches, &mac);
    let drawer = HostDrawerData {
        host: Some(HostView::from(host)),
        switches: switches.into_iter().map(DeviceView::from).collect(),
        parent_candidates,
        vlans,
    };
    s.render_partial_with_toast("partials/host_drawer.html", &drawer, None, &[])
}

/// Saves a host's custom name, type, switch port, and manual parent.
pub async fn handle_host_save(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
    Path(mac): Path<String>,
    uri: Uri,
    body: Bytes,
) -> Response {
    let query = parse_query(&uri);
    let form = parse_form(&body);
    let err = s
        .store
        .update_lan_host_meta(
            &mac,
            form_str(&form, "custom_name"),
            form_str(&form, "device_type"),
            form_str(&form, "switch_mac"),
            parse_i32_default(form_str(&form, "switch_port"), 0),
            parse_i32_default(form_str(&form, "vlan_id"), 1),
            form_str(&form, "parent_mac"),
            form_str(&form, "notes"),
        )
        .err();
    let toast = match err {
        Some(e) => Toast::error(e.to_string()),
        None => Toast::info("Host details updated on the map."),
    };
    let data = s.build_topology_data(&sess.username, &query, &form, &mac);
    s.render_partial_with_toast("partials/topology_canvas.html", &data, Some(&toast), &[])
}

/// Removes a LAN host from the topology map.
pub async fn handle_host_delete(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
    Path(mac): Path<String>,
    uri: Uri,
    body: Bytes,
) -> Response {
    let query = parse_query(&uri);
    let form = parse_form(&body);
    let _ = s.store.delete_lan_host(&mac);
    let data = s.build_topology_data(&sess.username, &query, &form, "");
    let toast = Toast::warn("Host removed from the map.");
    s.render_partial_with_toast("partials/topology_canvas.html", &data, Some(&toast), &[])
}

// --- Firmware management ---

/// Displays the OTA updates and local `.bin` firmware images page.
pub async fn handle_firmware(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
) -> Response {
    let data = s.build_firmware_data(&sess.username);
    s.render_page("pages/firmware.html", &data)
}

/// Updates switch status and the OTA progress bar via HTMX.
pub async fn handle_firmware_partial(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
) -> Response {
    let data = s.build_firmware_data(&sess.username);
    s.render_partial_with_toast("partials/firmware_panel.html", &data, None, &[])
}

/// Queries the official Ubiquiti feed and updates the firmware panel.
pub async fn handle_firmware_check(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
) -> Response {
    let toast = if let Some(ref fw) = s.firmware {
        match fw.check_official_updates().await {
            Ok(rels) => Some(Toast::info(format!(
                "Ubiquiti feed updated: {} Flex 2.5G platforms checked.",
                rels.len()
            ))),
            Err(err) => Some(Toast::error(format!("Ubiquiti feed error: {err}"))),
        }
    } else {
        None
    };
    let data = s.build_firmware_data(&sess.username);
    s.render_partial_with_toast("partials/firmware_panel.html", &data, toast.as_ref(), &[])
}

/// Saves a manually uploaded `.bin` firmware file via multipart form.
pub async fn handle_firmware_upload(
    State(s): State<WebServer>,
    mut multipart: Multipart,
) -> Response {
    let mut platform = String::new();
    let mut version = String::new();
    let mut orig_name = String::new();
    let mut file_bytes: Option<Vec<u8>> = None;

    while let Ok(Some(field)) = multipart.next_field().await {
        match field.name() {
            Some("platform") => {
                if let Ok(v) = field.text().await {
                    platform = v;
                }
            }
            Some("version") => {
                if let Ok(v) = field.text().await {
                    version = v;
                }
            }
            Some("file") => {
                orig_name = field.file_name().unwrap_or("").to_string();
                if let Ok(bytes) = field.bytes().await {
                    file_bytes = Some(bytes.to_vec());
                }
            }
            _ => {}
        }
    }

    let Some(bytes) = file_bytes else {
        return Redirect::to("/firmware").into_response();
    };

    if let Some(fw) = s.firmware.clone() {
        let store = s.store.clone();
        let name_log = orig_name.clone();
        let save_res = tokio::task::spawn_blocking(move || {
            fw.save_local_firmware(&platform, &version, &orig_name, &bytes)
        })
        .await;
        match save_res {
            Ok(Ok(rel)) => {
                store.add_event(
                    "success",
                    "firmware",
                    "",
                    &format!(
                        "Local image {} ({} v{}) uploaded",
                        rel.filename, rel.platform, rel.version
                    ),
                );
            }
            Ok(Err(err)) => {
                store.add_event(
                    "error",
                    "firmware",
                    "",
                    &format!("Firmware upload {name_log} rejected: {err}"),
                );
            }
            Err(err) => {
                store.add_event(
                    "error",
                    "firmware",
                    "",
                    &format!("Internal firmware upload error for {name_log}: {err}"),
                );
            }
        }
    }

    Redirect::to("/firmware").into_response()
}

/// Queues an OTA update from an official URL for an online switch.
pub async fn handle_firmware_upgrade(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
    Path(mac): Path<String>,
    body: Bytes,
) -> Response {
    let form = parse_form(&body);
    let fw_url = form_str(&form, "url").trim().to_string();
    let ver = form_str(&form, "version").trim().to_string();
    let md5sum = form_str(&form, "md5").trim().to_string();

    let Some(dev) = s.store.get_device(&mac).ok().flatten() else {
        let data = s.build_firmware_data(&sess.username);
        let toast = Toast::error("Switch not found.");
        return s.render_partial_with_toast(
            "partials/firmware_panel.html",
            &data,
            Some(&toast),
            &[],
        );
    };
    if dev.state != "connected" {
        let data = s.build_firmware_data(&sess.username);
        let toast = Toast::error(format!(
            "Cannot upgrade: switch is in state '{}' (must be Online).",
            dev.state
        ));
        return s.render_partial_with_toast(
            "partials/firmware_panel.html",
            &data,
            Some(&toast),
            &[],
        );
    }
    if s.store.has_active_upgrade(&mac) {
        let data = s.build_firmware_data(&sess.username);
        let toast = Toast::warn("A firmware update is already queued or in progress for this switch.");
        return s.render_partial_with_toast(
            "partials/firmware_panel.html",
            &data,
            Some(&toast),
            &[],
        );
    }

    let toast = if s.firmware.is_none() || fw_url.is_empty() {
        Toast::error("Invalid firmware URL.")
    } else if let Err(err) = s
        .firmware
        .as_ref()
        .unwrap()
        .queue_device_upgrade(&mac, &fw_url, &ver, &md5sum)
    {
        Toast::error(err.to_string())
    } else {
        Toast::warn(format!(
            "Firmware update v{ver} queued — will be delivered on the next /inform."
        ))
    };

    let data = s.build_firmware_data(&sess.username);
    s.render_partial_with_toast("partials/firmware_panel.html", &data, Some(&toast), &[])
}

/// Verifies platform/state and queues an upgrade from a local `.bin` image.
pub async fn handle_firmware_upgrade_local(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
    body: Bytes,
) -> Response {
    let form = parse_form(&body);
    let mac = form_str(&form, "mac");
    let filename = form_str(&form, "filename");

    let Some(fw) = s.store.get_local_firmware(filename).ok().flatten() else {
        let data = s.build_firmware_data(&sess.username);
        let toast = Toast::error("Local firmware file not found.");
        return s.render_partial_with_toast(
            "partials/firmware_panel.html",
            &data,
            Some(&toast),
            &[],
        );
    };
    let Some(dev) = s.store.get_device(mac).ok().flatten() else {
        let data = s.build_firmware_data(&sess.username);
        let toast = Toast::error("Switch not found.");
        return s.render_partial_with_toast(
            "partials/firmware_panel.html",
            &data,
            Some(&toast),
            &[],
        );
    };
    let dev_platform = dev.spec().platform;
    if !fw.platform.eq_ignore_ascii_case(&dev_platform) {
        let data = s.build_firmware_data(&sess.username);
        let toast = Toast::error(format!(
            "Blocked: image is for platform {} but {} is {}!",
            fw.platform, dev.name, dev_platform
        ));
        return s.render_partial_with_toast(
            "partials/firmware_panel.html",
            &data,
            Some(&toast),
            &[],
        );
    }
    if dev.state != "connected" {
        let data = s.build_firmware_data(&sess.username);
        let toast = Toast::error(format!(
            "Cannot upgrade: {} is in state '{}' (must be Online).",
            dev.name, dev.state
        ));
        return s.render_partial_with_toast(
            "partials/firmware_panel.html",
            &data,
            Some(&toast),
            &[],
        );
    }
    if s.store.has_active_upgrade(mac) {
        let data = s.build_firmware_data(&sess.username);
        let toast = Toast::warn(format!(
            "A firmware update is already queued or in progress for {}.",
            dev.name
        ));
        return s.render_partial_with_toast(
            "partials/firmware_panel.html",
            &data,
            Some(&toast),
            &[],
        );
    }

    let settings = s.store.get_settings().unwrap_or_default();
    let dl_url = build_local_download_url(&settings.controller_inform_url, &fw.filename);
    let Some(ref fw_mgr) = s.firmware else {
        let data = s.build_firmware_data(&sess.username);
        let toast = Toast::error("Firmware manager unavailable.");
        return s.render_partial_with_toast(
            "partials/firmware_panel.html",
            &data,
            Some(&toast),
            &[],
        );
    };
    if let Err(err) = fw_mgr.queue_device_upgrade(mac, &dl_url, &fw.version, &fw.md5) {
        let data = s.build_firmware_data(&sess.username);
        let toast = Toast::error(err.to_string());
        return s.render_partial_with_toast(
            "partials/firmware_panel.html",
            &data,
            Some(&toast),
            &[],
        );
    }

    let data = s.build_firmware_data(&sess.username);
    let toast = Toast::warn(format!(
        "Local upgrade {} queued for {} (URL: {dl_url}).",
        fw.filename, dev.name
    ));
    s.render_partial_with_toast("partials/firmware_panel.html", &data, Some(&toast), &[])
}

/// Deletes a local firmware image from disk and the database.
pub async fn handle_firmware_delete_local(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
    Path(filename): Path<String>,
) -> Response {
    if let Some(ref fw) = s.firmware {
        let _ = fw.delete_local_firmware(&filename);
    }
    let data = s.build_firmware_data(&sess.username);
    let toast = Toast::info("Local firmware image deleted.");
    s.render_partial_with_toast("partials/firmware_panel.html", &data, Some(&toast), &[])
}

// --- Inform Inspector and Proxy ---

/// Displays the TNBU packet inspector and proxy configuration page.
pub async fn handle_inspector(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
) -> Response {
    let mut data = s.base_data(
        &sess.username,
        "Inform Inspector",
        "TNBU Protocol & UOS Proxy",
        "inspector",
    );
    data.captures = s.store.list_captures(60, "").unwrap_or_default();
    s.render_page("pages/inspector.html", &data)
}

/// Updates the `/inform` capture feed via HTMX.
pub async fn handle_inspector_feed_partial(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
) -> Response {
    let mut data = s.base_data(&sess.username, "Inform Inspector", "", "inspector");
    data.captures = s.store.list_captures(60, "").unwrap_or_default();
    s.render_partial_with_toast("partials/inspector_feed.html", &data, None, &[])
}

/// Switches between native controller and upstream proxy/capture mode.
pub async fn handle_inspector_mode(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
    body: Bytes,
) -> Response {
    let form = parse_form(&body);
    let mut st = s.store.get_settings().unwrap_or_default();
    st.proxy_enabled = form_str(&form, "proxy_enabled") == "1";
    st.capture_enabled = form_str(&form, "capture_enabled") == "1";
    let up = form_str(&form, "proxy_upstream_url").trim();
    if !up.is_empty() {
        st.proxy_upstream_url = up.to_string();
    }
    let _ = s.store.save_settings(&st);

    let mode_label = if st.proxy_enabled {
        format!("Inform Proxy to {}", st.proxy_upstream_url)
    } else {
        "Native Controller".into()
    };
    s.store.add_event(
        "info",
        "inform",
        "",
        &format!("Inform mode set to: {mode_label}"),
    );

    let mut data = s.base_data(&sess.username, "Inform Inspector", "", "inspector");
    data.captures = s.store.list_captures(60, "").unwrap_or_default();
    let toast = Toast::info(format!("Mode updated: {mode_label}"));
    s.render_partial_with_toast("partials/inspector_feed.html", &data, Some(&toast), &[])
}

/// Clears the `/inform` packet capture log.
pub async fn handle_inspector_clear(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
) -> Response {
    let _ = s.store.clear_captures();
    let data = s.base_data(&sess.username, "Inform Inspector", "", "inspector");
    let toast = Toast::info("Packet log cleared.");
    s.render_partial_with_toast("partials/inspector_feed.html", &data, Some(&toast), &[])
}

// --- L2 Discovery API ---

/// Sends an L2 UDP broadcast probe to discover Ubiquiti devices on the LAN.
pub async fn handle_discovery_probe(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let toast = if let Some(ref disc) = s.discovery {
        match disc.probe_once(Duration::from_millis(1500)).await {
            Ok(found) => Toast::info(format!(
                "L2 scan completed: {found} Ubiquiti devices discovered."
            )),
            Err(err) => Toast::warn(format!("L2 scan: {err}")),
        }
    } else {
        Toast::info("L2 scan completed: 0 Ubiquiti devices discovered.")
    };

    let query = parse_query(&uri);
    if view_mode(&query, &headers) == "devices" {
        let mut data = s.base_data(&sess.username, "UniFi Devices", "", "devices");
        data.devices = s
            .store
            .list_devices()
            .unwrap_or_default()
            .into_iter()
            .map(DeviceView::from)
            .collect();
        return s.render_partial_with_toast("partials/device_table.html", &data, Some(&toast), &[]);
    }
    let data = s.compute_dashboard_data(&sess.username);
    s.render_partial_with_toast("partials/dashboard_live.html", &data, Some(&toast), &[])
}

// --- Settings and UniFi OS migration ---

/// Displays the general controller settings page.
pub async fn handle_settings(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
) -> Response {
    let data = s.base_data(
        &sess.username,
        "Settings",
        "Controller, Migration & System",
        "settings",
    );
    s.render_page("pages/settings.html", &data)
}

/// Persists global controller settings (Inform URL, CIDR, proxy, LED).
pub async fn handle_settings_save(State(s): State<WebServer>, body: Bytes) -> Response {
    let form = parse_form(&body);
    let mut st = s.store.get_settings().unwrap_or_default();

    let site_name = form_str(&form, "site_name").trim();
    if !site_name.is_empty() {
        st.site_name = site_name.to_string();
    }
    let inform_url = form_str(&form, "controller_inform_url").trim();
    if !inform_url.is_empty() {
        st.controller_inform_url = inform_url.to_string();
    }
    let upstream = form_str(&form, "proxy_upstream_url").trim();
    if !upstream.is_empty() {
        st.proxy_upstream_url = upstream.to_string();
    }
    st.scan_cidr = form_str(&form, "scan_cidr").trim().to_string();
    st.default_led_enabled = form_str(&form, "default_led_enabled") == "1";
    st.capture_enabled = form_str(&form, "capture_enabled") == "1";

    let _ = s.store.save_settings(&st);
    s.store
        .add_event("info", "system", "", "Controller settings updated");
    let toast = Toast::info("Controller settings saved successfully.");
    s.render_partial_with_toast("", &(), Some(&toast), &[])
}

/// Updates the administrator password after verifying the current password.
pub async fn handle_settings_password(
    State(s): State<WebServer>,
    Extension(sess): Extension<Session>,
    body: Bytes,
) -> Response {
    let form = parse_form(&body);
    let curr = form_str(&form, "current_password");
    let next = form_str(&form, "new_password");
    if next.len() < 6 {
        let toast = Toast::error("The new password must be at least 6 characters long.");
        return s.render_partial_with_toast("", &(), Some(&toast), &[]);
    }
    let ok_auth = matches!(s.auth.authenticate(&sess.username, curr), Ok(Some(_)));
    if !ok_auth {
        let toast = Toast::error("Current password is incorrect.");
        return s.render_partial_with_toast("", &(), Some(&toast), &[]);
    }
    let hash = match hash_password(next) {
        Ok(h) => h,
        Err(_) => {
            let toast = Toast::error("Password hashing error.");
            return s.render_partial_with_toast("", &(), Some(&toast), &[]);
        }
    };
    let _ = s.store.update_user_password(sess.user_id, &hash);
    s.store
        .add_event("info", "security", "", "Administrator password updated");
    let toast = Toast::info("Password updated successfully.");
    s.render_partial_with_toast("", &(), Some(&toast), &[])
}

/// Imports switches, VLANs, and clients from a local UniFi OS controller.
pub async fn handle_import_unifi_os(State(s): State<WebServer>, body: Bytes) -> Response {
    let form = parse_form(&body);
    let uos_url = form_str(&form, "uos_url").trim().to_string();
    let uos_user = form_str(&form, "uos_user").trim().to_string();
    let uos_pass = form_str(&form, "uos_password").to_string();

    let res = match import_from_uos(&s.store, &uos_url, &uos_user, &uos_pass).await {
        Ok(r) => r,
        Err(err) => {
            let err_str = err.to_string();
            let msg = format!(
                r#"<div class="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-600 dark:text-red-300">{}</div>"#,
                escape_html(&err_str)
            );
            let toast = Toast::error(format!("Import failed: {err_str}"));
            return s.render_partial_with_toast("", &(), Some(&toast), &[msg]);
        }
    };

    // Refresh firmware info for newly imported switches right away (best-effort)
    if let Some(ref fw) = s.firmware {
        let _ = fw.check_official_updates().await;
    }

    let summary = format!(
        "Imported {} switch(es) ({}), {} VLAN(s), and {} wired client(s). You can now stop your previous UniFi OS controller and run SwitchLite on :8080.",
        res.devices_imported,
        res.device_names.join(", "),
        res.vlans_imported,
        res.clients_imported
    );
    let banner = format!(
        r#"<div class="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-700 dark:text-emerald-300">{}</div>"#,
        escape_html(&summary)
    );
    let toast = Toast::info("UniFi OS import completed!");
    s.render_partial_with_toast("", &(), Some(&toast), &[banner])
}

/// Exports all controller settings, VLANs, and switch/port configurations as a downloadable JSON file.
pub async fn handle_backup_export(State(s): State<WebServer>) -> Response {
    let backup = match s.store.export_config_backup() {
        Ok(b) => b,
        Err(err) => {
            tracing::error!("[web] configuration backup export failed: {err}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to export configuration backup: {err}"),
            )
                .into_response();
        }
    };

    let json = match serde_json::to_string_pretty(&backup) {
        Ok(j) => j,
        Err(err) => {
            tracing::error!("[web] configuration backup serialization failed: {err}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to serialize configuration backup: {err}"),
            )
                .into_response();
        }
    };

    let filename = format!(
        "switchlite-backup-{}.json",
        Utc::now().format("%Y%m%d-%H%M%S")
    );
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    if let Ok(val) = HeaderValue::from_str(&format!(r#"attachment; filename="{filename}""#)) {
        headers.insert(CONTENT_DISPOSITION, val);
    }
    (StatusCode::OK, headers, json).into_response()
}

/// Opens a native OS Save-As dialog on loopback (Tauri desktop app / localhost) and writes
/// the JSON configuration backup directly to the user-selected path.
/// Returns `501 Not Implemented` for remote clients or when no native dialog utility is available,
/// allowing the browser frontend to fall back to `showSaveFilePicker` or standard download.
pub async fn handle_backup_save_as(
    State(s): State<WebServer>,
    extensions: axum::http::Extensions,
) -> Response {
    if let Some(ConnectInfo(addr)) = extensions.get::<ConnectInfo<SocketAddr>>() {
        if !addr.ip().is_loopback() {
            return StatusCode::NOT_IMPLEMENTED.into_response();
        }
    }

    let backup = match s.store.export_config_backup() {
        Ok(b) => b,
        Err(err) => {
            let err_str = err.to_string();
            let msg = format!(
                r#"<div class="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-600 dark:text-red-300">Export failed: {}</div>"#,
                escape_html(&err_str)
            );
            return (StatusCode::INTERNAL_SERVER_ERROR, msg).into_response();
        }
    };

    let json = match serde_json::to_string_pretty(&backup) {
        Ok(j) => j,
        Err(err) => {
            let err_str = err.to_string();
            let msg = format!(
                r#"<div class="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-600 dark:text-red-300">Serialization failed: {}</div>"#,
                escape_html(&err_str)
            );
            return (StatusCode::INTERNAL_SERVER_ERROR, msg).into_response();
        }
    };

    let filename = format!(
        "switchlite-backup-{}.json",
        Utc::now().format("%Y%m%d-%H%M%S")
    );

    let dialog_res = tokio::task::spawn_blocking(move || prompt_native_save_dialog(&filename))
        .await
        .unwrap_or(NativeSaveDialog::Unavailable);

    match dialog_res {
        NativeSaveDialog::Unavailable => StatusCode::NOT_IMPLEMENTED.into_response(),
        NativeSaveDialog::Cancelled => {
            let msg = r#"<div class="p-3 rounded-lg bg-slate-500/10 border border-slate-500/30 text-xs text-slate-600 dark:text-slate-300">Backup export cancelled.</div>"#.to_string();
            (StatusCode::OK, msg).into_response()
        }
        NativeSaveDialog::Selected(path) => match std::fs::write(&path, json.as_bytes()) {
            Ok(()) => {
                s.store.add_event(
                    "info",
                    "config",
                    "",
                    &format!("Configuration backup saved to {path}"),
                );
                let msg = format!(
                    r#"<div class="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-700 dark:text-emerald-300">Backup saved to <code class="font-mono break-all">{}</code></div>"#,
                    escape_html(&path)
                );
                (StatusCode::OK, msg).into_response()
            }
            Err(err) => {
                let err_str = err.to_string();
                let msg = format!(
                    r#"<div class="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-600 dark:text-red-300">Failed to write backup file: {}</div>"#,
                    escape_html(&err_str)
                );
                (StatusCode::INTERNAL_SERVER_ERROR, msg).into_response()
            }
        },
    }
}

enum NativeSaveDialog {
    Selected(String),
    Cancelled,
    Unavailable,
}

fn prompt_native_save_dialog(default_filename: &str) -> NativeSaveDialog {
    let default_dir = std::env::var("HOME")
        .ok()
        .map(std::path::PathBuf::from)
        .map(|home| {
            let dl = home.join("Downloads");
            if dl.is_dir() { dl } else { home }
        });
    let default_path = default_dir
        .as_ref()
        .map(|d| d.join(default_filename).to_string_lossy().to_string())
        .unwrap_or_else(|| default_filename.to_string());

    #[cfg(target_os = "macos")]
    {
        let script = format!(
            r#"POSIX path of (choose file name with prompt "Save SwitchLite Configuration Backup" default name "{}")"#,
            default_filename.replace('"', "")
        );
        match std::process::Command::new("osascript")
            .args(["-e", &script])
            .output()
        {
            Ok(out) if out.status.success() => {
                let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if p.is_empty() {
                    NativeSaveDialog::Cancelled
                } else {
                    NativeSaveDialog::Selected(p)
                }
            }
            Ok(_) => NativeSaveDialog::Cancelled,
            Err(_) => NativeSaveDialog::Unavailable,
        }
    }

    #[cfg(target_os = "linux")]
    {
        // Try zenity first (GNOME/GTK/Ubuntu/Debian), then kdialog (KDE)
        match std::process::Command::new("zenity")
            .args([
                "--file-selection",
                "--save",
                "--confirm-overwrite",
                "--title=Save SwitchLite Configuration Backup",
                &format!("--filename={default_path}"),
                "--file-filter=JSON files (*.json)|*.json",
                "--file-filter=All files|*",
            ])
            .output()
        {
            Ok(out) => {
                if out.status.success() {
                    let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if p.is_empty() {
                        return NativeSaveDialog::Cancelled;
                    }
                    return NativeSaveDialog::Selected(p);
                }
                return NativeSaveDialog::Cancelled;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return NativeSaveDialog::Unavailable,
        }

        match std::process::Command::new("kdialog")
            .args([
                "--getsavefilename",
                &default_path,
                "application/json",
                "--title",
                "Save SwitchLite Configuration Backup",
            ])
            .output()
        {
            Ok(out) => {
                if out.status.success() {
                    let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if p.is_empty() {
                        NativeSaveDialog::Cancelled
                    } else {
                        NativeSaveDialog::Selected(p)
                    }
                } else {
                    NativeSaveDialog::Cancelled
                }
            }
            Err(_) => NativeSaveDialog::Unavailable,
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = default_path;
        NativeSaveDialog::Unavailable
    }
}

/// Restores controller settings, VLANs, and switch/port configurations from an uploaded JSON backup file.
pub async fn handle_backup_import(
    State(s): State<WebServer>,
    mut multipart: Multipart,
) -> Response {
    const MAX_BACKUP_BYTES: usize = 10 * 1024 * 1024; // 10 MiB

    let mut payload: Option<Vec<u8>> = None;
    loop {
        match multipart.next_field().await {
            Ok(Some(field)) => {
                if field.name().unwrap_or("") == "backup_file" {
                    match field.bytes().await {
                        Ok(bytes) => {
                            if bytes.len() > MAX_BACKUP_BYTES {
                                let msg = r#"<div class="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-600 dark:text-red-300">Backup file exceeds the 10 MiB size limit.</div>"#.to_string();
                                let toast = Toast::error("Backup file is too large (max 10 MiB).");
                                return s.render_partial_with_toast("", &(), Some(&toast), &[msg]);
                            }
                            payload = Some(bytes.to_vec());
                            break;
                        }
                        Err(err) => {
                            let err_str = err.to_string();
                            let msg = format!(
                                r#"<div class="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-600 dark:text-red-300">Failed to read uploaded file: {}</div>"#,
                                escape_html(&err_str)
                            );
                            let toast = Toast::error("Failed to read uploaded backup file.");
                            return s.render_partial_with_toast("", &(), Some(&toast), &[msg]);
                        }
                    }
                }
            }
            Ok(None) => break,
            Err(err) => {
                let err_str = err.to_string();
                let msg = format!(
                    r#"<div class="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-600 dark:text-red-300">Invalid multipart upload: {}</div>"#,
                    escape_html(&err_str)
                );
                let toast = Toast::error("Invalid backup upload request.");
                return s.render_partial_with_toast("", &(), Some(&toast), &[msg]);
            }
        }
    }

    let Some(bytes) = payload.filter(|b| !b.is_empty()) else {
        let msg = r#"<div class="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-600 dark:text-red-300">Please select a valid SwitchLite JSON backup file.</div>"#.to_string();
        let toast = Toast::error("No backup file selected.");
        return s.render_partial_with_toast("", &(), Some(&toast), &[msg]);
    };

    let backup: ConfigBackup = match serde_json::from_slice(&bytes) {
        Ok(b) => b,
        Err(err) => {
            let err_str = err.to_string();
            let msg = format!(
                r#"<div class="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-600 dark:text-red-300">Invalid backup JSON: {}</div>"#,
                escape_html(&err_str)
            );
            let toast = Toast::error("Backup file is not valid JSON.");
            return s.render_partial_with_toast("", &(), Some(&toast), &[msg]);
        }
    };

    match s.store.restore_config_backup(&backup) {
        Ok(summary) => {
            let text = format!(
                "Restored {} VLAN(s), {} switch(es), and {} port configuration(s). Adopted switches will sync automatically on their next /inform.",
                summary.vlans_restored, summary.switches_restored, summary.ports_restored
            );
            let banner = format!(
                r#"<div class="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-700 dark:text-emerald-300">{} <a href="/settings" class="underline font-semibold ml-1">Refresh page</a></div>"#,
                escape_html(&text)
            );
            let toast = Toast::info("Configuration backup restored successfully!");
            s.render_partial_with_toast("", &(), Some(&toast), &[banner])
        }
        Err(err) => {
            let err_str = err.to_string();
            let msg = format!(
                r#"<div class="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-600 dark:text-red-300">Restore failed: {}</div>"#,
                escape_html(&err_str)
            );
            let toast = Toast::error(format!("Restore failed: {err_str}"));
            s.render_partial_with_toast("", &(), Some(&toast), &[msg])
        }
    }
}
