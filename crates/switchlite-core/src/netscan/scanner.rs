//! Cross-platform multi-protocol LAN scanner (Linux and macOS) and SVG topology engine.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;

use crate::models::{normalize_mac, Device, LANHost, NetworkVLAN, Port};
use crate::netscan::oui::{classify_device, lookup_vendor};
use crate::store::Store;

/// Common TCP ports probed during the LAN scan.
const COMMON_PORTS: &[(u16, &str)] = &[
    (22, "SSH"),
    (53, "DNS"),
    (80, "HTTP"),
    (443, "HTTPS"),
    (445, "SMB"),
    (5000, "Synology"),
    (8006, "Proxmox"),
    (8123, "HomeAssistant"),
    (9100, "Printer"),
    (3389, "RDP"),
];

/// Summary of a completed LAN scan.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanSummary {
    pub cidr: String,
    pub gateway_ip: String,
    pub local_ip: String,
    pub hosts_found: usize,
    pub duration_ms: u64,
}

/// Node in the interactive SVG topology map.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TopologyNode {
    pub id: String,
    pub kind: String, // gateway, switch, ext_switch, unmanaged_switch, ap, host
    pub label: String,
    pub sublabel: String,
    pub ip: String,
    pub mac: String,
    pub vendor: String,
    pub device_type: String,
    pub badge: String,
    pub vlan_id: i32,
    pub client_count: usize,
    pub online: bool,
    pub x: i32,
    pub y: i32,
    pub detail_url: String,
    pub tooltip: String,
}

/// Edge connecting two nodes in the SVG topology map.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TopologyEdge {
    pub from_id: String,
    pub to_id: String,
    pub x1: i32,
    pub y1: i32,
    pub x2: i32,
    pub y2: i32,
    pub label: String,
    pub label_x: i32,
    pub label_y: i32,
    pub label_width: i32,
    pub label_half_w: i32,
    pub color: String,
    pub dashed: bool,
    pub kind: String, // uplink, trunk, ap, wifi, client
}

/// Complete topology map graph with canvas dimensions and counters.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TopologyGraph {
    pub width: i32,
    pub height: i32,
    pub nodes: Vec<TopologyNode>,
    pub edges: Vec<TopologyEdge>,
    pub total_hosts: usize,
    pub online: usize,
    pub switches: usize,
    pub managed_switches: usize,
    pub access_points: usize,
    pub clients: usize,
    pub show_offline: bool,
    pub hide_clients: bool,
    pub vlan_filter: i32,
}

/// Resolved scan target for a single subnet (local L2 or remote L3 VLAN).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanTarget {
    pub cidr: String,
    pub vlan_id: i32,
    pub is_local: bool,
}

/// Filtering options for generating the topology graph.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct TopologyOptions {
    pub only_online: bool,
    pub hide_clients: bool,
    pub vlan_filter: i32,
}

#[derive(Debug, Default)]
struct ScanState {
    scanning: bool,
    last_scan: Option<DateTime<Utc>>,
    last_cidr: String,
}

/// RAII guard to reset the `scanning` flag upon completion or on error/cancellation.
struct ScanGuard {
    state: Arc<Mutex<ScanState>>,
}

impl Drop for ScanGuard {
    fn drop(&mut self) {
        if let Ok(mut st) = self.state.lock() {
            st.scanning = false;
        }
    }
}

/// Result of the initial TCP sweep on a single IP address.
#[derive(Debug, Default)]
struct ProbeResult {
    open_ports: Vec<String>,
    latency_ms: f64,
}

/// Multi-protocol LAN scanner and SVG topology map generator.
#[derive(Clone)]
pub struct NetScanner {
    store: Store,
    state: Arc<Mutex<ScanState>>,
}

impl NetScanner {
    /// Initializes a scanner backed by the SQLite store.
    pub fn new(store: Store) -> Self {
        Self {
            store,
            state: Arc::new(Mutex::new(ScanState::default())),
        }
    }

    /// Returns whether a network scan is currently in progress.
    pub fn is_scanning(&self) -> bool {
        self.state.lock().map(|s| s.scanning).unwrap_or(false)
    }

    /// Returns the UTC timestamp and CIDR of the last completed scan.
    pub fn last_scan_info(&self) -> (Option<DateTime<Utc>>, String) {
        self.state
            .lock()
            .map(|s| (s.last_scan, s.last_cidr.clone()))
            .unwrap_or((None, String::new()))
    }

    /// Runs a vendor-agnostic multi-protocol LAN scan and updates hosts in the store.
    pub async fn scan(&self, override_cidr: &str) -> Result<ScanSummary> {
        {
            let mut st = self
                .state
                .lock()
                .map_err(|_| anyhow!("scanner state lock poisoned"))?;
            if st.scanning {
                return Err(anyhow!("scan already in progress"));
            }
            st.scanning = true;
        }
        let _guard = ScanGuard {
            state: Arc::clone(&self.state),
        };

        let start = Instant::now();
        let (local_ip, local_mac, auto_cidr, gw_ip) =
            tokio::task::spawn_blocking(detect_local_network)
                .await
                .unwrap_or_default();

        let store_vlans = self.store.clone();
        let vlans = tokio::task::spawn_blocking(move || store_vlans.list_vlans())
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or_default();

        let targets = resolve_scan_targets(override_cidr, &auto_cidr, &vlans);
        if targets.is_empty() {
            return Err(anyhow!("no active IPv4 interface or valid subnet detected"));
        }

        let scanned_cidrs_label = targets
            .iter()
            .map(|t| t.cidr.as_str())
            .collect::<Vec<_>>()
            .join(", ");

        // Load pre-existing hosts before clearing online status (needed for L3 <-> FDB correlation on remote VLANs)
        let store_pre = self.store.clone();
        let existing_hosts = tokio::task::spawn_blocking(move || store_pre.list_lan_hosts())
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or_default();

        // 1. Concurrent TCP sweep across all target subnets (local + remote L3 VLANs)
        let results: Arc<Mutex<HashMap<String, ProbeResult>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let remote_live_by_vlan: Arc<Mutex<HashMap<i32, Vec<String>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let sem = Arc::new(Semaphore::new(48));
        let mut sweep_handles = Vec::new();

        for target in &targets {
            let Ok(ips) = expand_cidr(&target.cidr, 254) else {
                continue;
            };
            let is_local = target.is_local;
            let vlan_id = target.vlan_id;
            let probe_ports: &'static [u16] = if is_local {
                &[80, 443, 22, 445]
            } else {
                &[80, 443, 22, 445, 53, 8080]
            };

            for ip in ips {
                let permit = Arc::clone(&sem).acquire_owned().await?;
                let results_ref = Arc::clone(&results);
                let remote_ref = Arc::clone(&remote_live_by_vlan);
                sweep_handles.push(tokio::spawn(async move {
                    let _permit = permit;
                    let mut pr = ProbeResult::default();
                    let mut responded = false;
                    for &port in probe_ports {
                        let addr = SocketAddr::new(IpAddr::V4(ip), port);
                        let t0 = Instant::now();
                        match tokio::time::timeout(
                            Duration::from_millis(180),
                            TcpStream::connect(addr),
                        )
                        .await
                        {
                            Ok(Ok(stream)) => {
                                drop(stream);
                                responded = true;
                                let elapsed = t0.elapsed().as_micros() as f64 / 1000.0;
                                if pr.latency_ms == 0.0 || elapsed < pr.latency_ms {
                                    pr.latency_ms = elapsed;
                                }
                                pr.open_ports
                                    .push(format!("{}/{}", port, port_label(port)));
                            }
                            Ok(Err(err)) if err.kind() == ErrorKind::ConnectionRefused => {
                                // A TCP RST confirms the host is alive and provides a real RTT
                                responded = true;
                                let elapsed = t0.elapsed().as_micros() as f64 / 1000.0;
                                if pr.latency_ms == 0.0 || elapsed < pr.latency_ms {
                                    pr.latency_ms = elapsed;
                                }
                            }
                            _ => {}
                        }
                    }
                    let ip_str = ip.to_string();
                    if !is_local
                        && responded
                        && let Ok(mut rmap) = remote_ref.lock()
                    {
                        rmap.entry(vlan_id).or_default().push(ip_str.clone());
                    }
                    if let Ok(mut map) = results_ref.lock() {
                        map.insert(ip_str, pr);
                    }
                }));
            }
        }
        for handle in sweep_handles {
            let _ = handle.await;
        }

        // 2. Read the kernel ARP table to detect all active L2 devices on the local subnet
        let arp_entries = tokio::task::spawn_blocking(read_arp_table)
            .await
            .unwrap_or_default();

        // 3. SSDP/UPnP discovery (900ms) to identify Smart TVs, routers, NAS, and IoT devices
        let ssdp_names = probe_ssdp(Duration::from_millis(900)).await;

        // 4. Merge ARP-discovered IPs with the local host
        let mut discovered_ips: HashMap<String, String> = arp_entries;
        if !local_ip.is_empty() && !local_mac.is_empty() {
            discovered_ips.insert(local_ip.clone(), normalize_arp_mac(&local_mac));
        }

        // Determine the local subnet VLAN (default 1)
        let local_vlan_id = targets
            .iter()
            .find(|t| t.is_local)
            .map(|t| t.vlan_id)
            .unwrap_or(1);

        // Mark existing hosts offline before updating the active set
        let store_ref = self.store.clone();
        let _ = tokio::task::spawn_blocking(move || store_ref.mark_all_hosts_offline()).await;

        // Load managed switches to recognize their MACs
        let store_ref = self.store.clone();
        let switches = tokio::task::spawn_blocking(move || store_ref.list_devices())
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or_default();
        let switch_by_mac: Arc<HashMap<String, Device>> = Arc::new(
            switches
                .into_iter()
                .map(|sw| (sw.mac.clone(), sw))
                .collect(),
        );

        let ssdp_names = Arc::new(ssdp_names);
        let save_sem = Arc::new(Semaphore::new(20));
        let saved_count = Arc::new(Mutex::new(0usize));
        let mut save_handles = Vec::new();
        let mut seen_local_ips: HashSet<String> = HashSet::new();

        for (ip, raw_mac) in discovered_ips {
            let target_mac = normalize_arp_mac(&raw_mac);
            if target_mac.is_empty()
                || target_mac == "00:00:00:00:00:00"
                || target_mac == "ff:ff:ff:ff:ff:ff"
            {
                continue;
            }
            seen_local_ips.insert(ip.clone());
            let permit = Arc::clone(&save_sem).acquire_owned().await?;
            let results_ref = Arc::clone(&results);
            let ssdp_ref = Arc::clone(&ssdp_names);
            let switch_map = Arc::clone(&switch_by_mac);
            let gw_ip_c = gw_ip.clone();
            let local_ip_c = local_ip.clone();
            let store_c = self.store.clone();
            let saved_c = Arc::clone(&saved_count);

            save_handles.push(tokio::spawn(async move {
                let _permit = permit;
                let mut sources = vec!["arp".to_string()];

                let (mut ports, lat) = results_ref
                    .lock()
                    .ok()
                    .and_then(|m| m.get(&ip).map(|pr| (pr.open_ports.clone(), pr.latency_ms)))
                    .unwrap_or_default();

                // Additional service ports for discovered active hosts
                if let Ok(v4) = ip.parse::<Ipv4Addr>() {
                    for extra in [53u16, 5000, 8006, 8123, 9100, 3389] {
                        let addr = SocketAddr::new(IpAddr::V4(v4), extra);
                        if let Ok(Ok(stream)) = tokio::time::timeout(
                            Duration::from_millis(160),
                            TcpStream::connect(addr),
                        )
                        .await
                        {
                            drop(stream);
                            ports.push(format!("{}/{}", extra, port_label(extra)));
                        }
                    }
                }
                ports.sort();

                let mut hostname = lookup_hostname(&ip).await;
                if !hostname.is_empty() {
                    sources.push("dns".to_string());
                }
                if let Some(ssdp_name) = ssdp_ref.get(&ip) {
                    sources.push("ssdp".to_string());
                    if hostname.is_empty() {
                        hostname = ssdp_name.clone();
                    }
                }

                let is_gw = !gw_ip_c.is_empty() && ip == gw_ip_c;
                let is_local = !local_ip_c.is_empty() && ip == local_ip_c;
                if is_local && hostname.is_empty() {
                    hostname = tokio::task::spawn_blocking(read_local_hostname)
                        .await
                        .unwrap_or_default();
                }

                let vendor = lookup_vendor(&target_mac);
                let open_str = ports.join(", ");
                let mut dev_type =
                    classify_device(&vendor, &hostname, &open_str, is_gw).to_string();

                // Align type and name if the host matches a managed switch
                if let Some(sw) = switch_map.get(&target_mac) {
                    dev_type = "switch".to_string();
                    if hostname.is_empty() {
                        hostname = sw.name.clone();
                    }
                    sources.push("unifi".to_string());
                }

                let host = LANHost {
                    mac: target_mac,
                    ip,
                    hostname,
                    vendor,
                    device_type: dev_type,
                    open_ports: open_str,
                    latency_ms: lat,
                    online: true,
                    is_gateway: is_gw,
                    is_local_host: is_local,
                    vlan_id: local_vlan_id,
                    sources: sources.join(","),
                    ..Default::default()
                };

                let res = tokio::task::spawn_blocking(move || store_c.upsert_lan_host(&host)).await;
                if matches!(res, Ok(Ok(())))
                    && let Ok(mut cnt) = saved_c.lock()
                {
                    *cnt += 1;
                }
            }));
        }

        // 5. Process active hosts discovered via L3 on remote VLANs (e.g. VLAN 4 Guest/IoT)
        let remote_snapshot: HashMap<i32, Vec<String>> = remote_live_by_vlan
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default();
        let existing_arc = Arc::new(existing_hosts);

        for (vlan_id, mut remote_ips) in remote_snapshot {
            remote_ips.retain(|ip| !seen_local_ips.contains(ip));
            remote_ips.sort();
            remote_ips.dedup();
            // Count how many remote IPs do not yet match a known DB IP (for 1-to-1 FDB correlation)
            let unmatched_count = remote_ips
                .iter()
                .filter(|ip| !existing_arc.iter().any(|h| h.ip == **ip))
                .count();

            for ip in remote_ips {
                let permit = Arc::clone(&save_sem).acquire_owned().await?;
                let results_ref = Arc::clone(&results);
                let existing_ref = Arc::clone(&existing_arc);
                let store_c = self.store.clone();
                let saved_c = Arc::clone(&saved_count);

                save_handles.push(tokio::spawn(async move {
                    let _permit = permit;
                    let mut sources = vec!["l3-scan".to_string()];
                    let (mut ports, lat) = results_ref
                        .lock()
                        .ok()
                        .and_then(|m| m.get(&ip).map(|pr| (pr.open_ports.clone(), pr.latency_ms)))
                        .unwrap_or_default();

                    if let Ok(v4) = ip.parse::<Ipv4Addr>() {
                        for extra in [5000u16, 8006, 8123, 9100, 3389] {
                            let addr = SocketAddr::new(IpAddr::V4(v4), extra);
                            if let Ok(Ok(stream)) = tokio::time::timeout(
                                Duration::from_millis(160),
                                TcpStream::connect(addr),
                            )
                            .await
                            {
                                drop(stream);
                                ports.push(format!("{}/{}", extra, port_label(extra)));
                            }
                        }
                    }
                    ports.sort();
                    ports.dedup();

                    let hostname = lookup_hostname(&ip).await;
                    if !hostname.is_empty() {
                        sources.push("dns".to_string());
                    }

                    let target_mac =
                        correlate_remote_l3_mac(&ip, vlan_id, &existing_ref, unmatched_count);
                    let vendor = if target_mac.starts_with("l3:") {
                        String::new()
                    } else {
                        lookup_vendor(&target_mac)
                    };
                    let open_str = ports.join(", ");
                    let dev_type =
                        classify_device(&vendor, &hostname, &open_str, false).to_string();

                    let host = LANHost {
                        mac: target_mac,
                        ip,
                        hostname,
                        vendor,
                        device_type: dev_type,
                        open_ports: open_str,
                        latency_ms: lat,
                        online: true,
                        vlan_id,
                        sources: sources.join(","),
                        ..Default::default()
                    };

                    let res =
                        tokio::task::spawn_blocking(move || store_c.upsert_lan_host(&host)).await;
                    if matches!(res, Ok(Ok(())))
                        && let Ok(mut cnt) = saved_c.lock()
                    {
                        *cnt += 1;
                    }
                }));
            }
        }

        for handle in save_handles {
            let _ = handle.await;
        }

        // Keep hosts on non-default VLANs online if recently seen in a switch's active FDB
        // (e.g. IoT devices on VLAN 4 that block inbound TCP connections)
        let recent_cutoff = Utc::now() - chrono::Duration::seconds(120);
        for prev in existing_arc.iter() {
            if prev.vlan_id > 1
                && !prev.switch_mac.is_empty()
                && prev.switch_port > 0
                && prev.last_seen >= recent_cutoff
            {
                let mut refreshed = prev.clone();
                refreshed.online = true;
                let store_c = self.store.clone();
                let _ = tokio::task::spawn_blocking(move || store_c.upsert_lan_host(&refreshed))
                    .await;
            }
        }

        let hosts_found = saved_count.lock().map(|c| *c).unwrap_or(0);
        let elapsed = start.elapsed();

        if let Ok(mut st) = self.state.lock() {
            st.last_scan = Some(Utc::now());
            st.last_cidr = scanned_cidrs_label.clone();
        }

        let summary = ScanSummary {
            cidr: scanned_cidrs_label.clone(),
            gateway_ip: gw_ip,
            local_ip,
            hosts_found,
            duration_ms: elapsed.as_millis() as u64,
        };

        let store_ev = self.store.clone();
        let msg = format!(
            "Network scan {} completed: {} active hosts in {:.1}s",
            scanned_cidrs_label,
            hosts_found,
            elapsed.as_secs_f64()
        );
        let _ = tokio::task::spawn_blocking(move || {
            store_ev.add_event("info", "topology", "", &msg);
        })
        .await;

        Ok(summary)
    }

    /// Builds the hierarchical SVG topology map (tidy-tree):
    /// Gateway -> Core Switch -> Downstream Switches/APs (managed, external, unmanaged) -> Wired & Wi-Fi Clients.
    pub fn build_topology_graph(&self, opts: TopologyOptions) -> TopologyGraph {
        let devices = self.store.list_devices().unwrap_or_default();
        let raw_hosts = self.store.list_lan_hosts().unwrap_or_default();

        let mut switch_set: HashMap<String, Device> = HashMap::new();
        let mut port_lookup: HashMap<String, HashMap<i32, Port>> = HashMap::new();
        for d in &devices {
            switch_set.insert(d.mac.clone(), d.clone());
            let mut pm = HashMap::new();
            for p in &d.ports {
                pm.insert(p.port_idx, p.clone());
            }
            port_lookup.insert(d.mac.clone(), pm);
        }

        // Enrich legacy host OUI and classification in memory without overriding manual edits
        let mut hosts_by_mac: HashMap<String, LANHost> = HashMap::new();
        let mut all_hosts: Vec<LANHost> = Vec::with_capacity(raw_hosts.len());
        let mut gw_host: Option<LANHost> = None;
        let mut online_count = 0usize;

        for mut h in raw_hosts {
            if h.vendor.is_empty()
                || h.vendor == "Unknown"
                || h.vendor == "Router/Gateway"
            {
                let v = lookup_vendor(&h.mac);
                if v != "Unknown" {
                    h.vendor = v;
                }
            }
            let lower_host = h.hostname.to_lowercase();
            if h.device_type.is_empty()
                || h.device_type == "unknown"
                || (h.device_type == "server" && lower_host.contains("htr"))
                || (h.device_type == "iot" && lower_host.starts_with("tv_"))
            {
                let inferred =
                    classify_device(&h.vendor, &h.hostname, &h.open_ports, h.is_gateway);
                if inferred != "unknown" {
                    h.device_type = inferred.to_string();
                }
            }
            if h.online {
                online_count += 1;
            }
            if h.is_gateway && gw_host.is_none() {
                gw_host = Some(h.clone());
            }
            hosts_by_mac.insert(h.mac.clone(), h.clone());
            all_hosts.push(h);
        }

        // Root Gateway / Router node
        let mut gw_label = "Gateway / Router".to_string();
        let mut gw_sub = "Internet & Routing".to_string();
        let mut gw_detail = String::new();
        let mut gw_ip = String::new();
        let mut gw_mac = String::new();
        let mut gw_vendor = String::new();
        let mut gw_online = true;

        if let Some(ref gw) = gw_host {
            gw_label = gw.display_name();
            if gw_label == "_gateway" {
                gw_label = "Router / Gateway".to_string();
            }
            gw_sub = gw.ip.clone();
            gw_ip = gw.ip.clone();
            gw_mac = gw.mac.clone();
            gw_vendor = gw.vendor.clone();
            gw_online = gw.online;
            gw_detail = format!("/topology/host/{}", gw.mac);
        }

        let mut arena: Vec<TopoTreeNode> = Vec::new();
        let root_idx = push_tree_node(
            &mut arena,
            TopoTreeNode {
                node: TopologyNode {
                    id: "gateway-root".to_string(),
                    kind: "gateway".to_string(),
                    label: truncate_label(&gw_label, 22),
                    sublabel: gw_sub,
                    ip: gw_ip.clone(),
                    mac: gw_mac.clone(),
                    vendor: gw_vendor,
                    device_type: "gateway".to_string(),
                    badge: "Router".to_string(),
                    online: gw_online,
                    detail_url: gw_detail,
                    tooltip: format!("{} ({} · {})", gw_label, gw_ip, gw_mac),
                    ..Default::default()
                },
                ..Default::default()
            },
        );

        // Managed switch nodes and inter-switch hierarchy resolution (e.g. Flex 8 -> Flex 5)
        let mut sw_tree: HashMap<String, usize> = HashMap::new();
        for d in &devices {
            let active_ports = d.active_ports_count();
            let total_ports = d.ports.len();
            let idx = push_tree_node(
                &mut arena,
                TopoTreeNode {
                    node: TopologyNode {
                        id: format!("sw-{}", d.mac),
                        kind: "switch".to_string(),
                        label: truncate_label(&d.name, 22),
                        sublabel: d.ip.clone(),
                        ip: d.ip.clone(),
                        mac: d.mac.clone(),
                        vendor: "Ubiquiti".to_string(),
                        device_type: "switch".to_string(),
                        badge: format!("{}/{} ports", active_ports, total_ports),
                        online: d.state == "connected" || d.state == "provisioning",
                        detail_url: format!("/devices/{}", d.mac),
                        tooltip: format!(
                            "{} · {} ({}) · {}/{} active ports",
                            d.name, d.display_model, d.ip, active_ports, total_ports
                        ),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            );
            sw_tree.insert(d.mac.clone(), idx);
        }

        // Identify the core switch directly below the gateway (the one hosting gw_host or with the most ports)
        let mut core_switch_mac = String::new();
        if let Some(ref gw) = gw_host
            && !gw.switch_mac.is_empty()
            && sw_tree.contains_key(&gw.switch_mac)
        {
            core_switch_mac = gw.switch_mac.clone();
        }
        if core_switch_mac.is_empty() && !devices.is_empty() {
            let mut best_ports: isize = -1;
            for d in &devices {
                let count = d.ports.len() as isize;
                if count > best_ports {
                    best_ports = count;
                    core_switch_mac = d.mac.clone();
                }
            }
        }

        // Link each managed switch to its parent switch (on a non-uplink port) or directly to the gateway
        let mut sw_parent: HashMap<String, String> = HashMap::new();
        for d in &devices {
            if d.mac == core_switch_mac {
                continue;
            }
            if let Some(lh) = hosts_by_mac.get(&d.mac)
                && !lh.switch_mac.is_empty()
                && lh.switch_mac != d.mac
                && sw_tree.contains_key(&lh.switch_mac)
            {
                let is_uplink = port_lookup
                    .get(&lh.switch_mac)
                    .and_then(|pm| pm.get(&lh.switch_port))
                    .map(|p| p.is_uplink)
                    .unwrap_or(false);
                if !is_uplink {
                    sw_parent.insert(d.mac.clone(), lh.switch_mac.clone());
                }
            }
        }

        // Cycle check and attachment of managed switches to the tree
        for d in &devices {
            let tn_idx = sw_tree[&d.mac];
            let p_mac = sw_parent.get(&d.mac).cloned().unwrap_or_default();
            if !p_mac.is_empty() && !would_cycle_switch(&d.mac, &p_mac, &sw_parent) {
                let lh = &hosts_by_mac[&d.mac];
                let p = port_lookup
                    .get(&p_mac)
                    .and_then(|pm| pm.get(&lh.switch_port));
                arena[tn_idx].edge_label = format_port_edge_label(lh.switch_port, p);
                arena[tn_idx].edge_color = "#006FFF".to_string();
                arena[tn_idx].edge_kind = "trunk".to_string();
                arena[tn_idx].sort_key = lh.switch_port;
                let parent_idx = sw_tree[&p_mac];
                arena[parent_idx].children.push(tn_idx);
            } else {
                let mut uplink_lbl = "Uplink".to_string();
                if let Some(ref gw) = gw_host {
                    if gw.switch_mac == d.mac && gw.switch_port > 0 {
                        let p = port_lookup
                            .get(&d.mac)
                            .and_then(|pm| pm.get(&gw.switch_port));
                        uplink_lbl =
                            format!("Uplink {}", format_port_edge_label(gw.switch_port, p));
                    } else if let Some(p) = d.ports.iter().find(|p| p.is_uplink && p.link_up) {
                        uplink_lbl =
                            format!("Uplink {}", format_port_edge_label(p.port_idx, Some(p)));
                    }
                } else if let Some(p) = d.ports.iter().find(|p| p.is_uplink && p.link_up) {
                    uplink_lbl =
                        format!("Uplink {}", format_port_edge_label(p.port_idx, Some(p)));
                }
                arena[tn_idx].edge_label = uplink_lbl;
                arena[tn_idx].edge_color = "#006FFF".to_string();
                arena[tn_idx].edge_kind = "uplink".to_string();
                arena[tn_idx].sort_key = 0;
                arena[root_idx].children.push(tn_idx);
            }
        }

        // Filter LAN hosts (excluding gateway and managed switches) while keeping referenced manual parents
        let mut included_macs: HashSet<String> = HashSet::new();
        let mut active_hosts: Vec<LANHost> = Vec::new();
        for h in &all_hosts {
            if switch_set.contains_key(&h.mac) {
                continue;
            }
            if gw_host.as_ref().is_some_and(|gw| gw.mac == h.mac) {
                continue;
            }
            if opts.vlan_filter > 0 && h.vlan_id != opts.vlan_filter {
                continue;
            }
            if opts.only_online && !h.online {
                continue;
            }
            // Exclude MAC-only ghost entries on VLAN 1; preserve devices on non-default VLANs
            // detected via switch FDB (where local ARP cannot resolve the IP).
            if opts.only_online
                && h.ip.is_empty()
                && h.hostname.is_empty()
                && h.custom_name.is_empty()
                && !(h.vlan_id > 1 && !h.switch_mac.is_empty())
            {
                continue;
            }
            included_macs.insert(h.mac.clone());
            active_hosts.push(h.clone());
        }

        // Also include manually assigned parents even if temporarily offline
        let mut scan_idx = 0;
        while scan_idx < active_hosts.len() {
            let parent_mac = active_hosts[scan_idx].parent_mac.clone();
            scan_idx += 1;
            if !parent_mac.is_empty()
                && !included_macs.contains(&parent_mac)
                && let Some(ph) = hosts_by_mac.get(&parent_mac)
            {
                let is_gw = gw_host.as_ref().is_some_and(|gw| gw.mac == ph.mac);
                if !switch_set.contains_key(&ph.mac) && !is_gw {
                    included_macs.insert(ph.mac.clone());
                    active_hosts.push(ph.clone());
                }
            }
        }

        // Build tree nodes for each active host
        let mut host_tree: HashMap<String, usize> = HashMap::new();
        for h in &active_hosts {
            let (kind, badge) = match h.device_type.as_str() {
                "switch" => ("ext_switch".to_string(), "Switch".to_string()),
                "ap" => ("ap".to_string(), "Wi-Fi AP".to_string()),
                _ => ("host".to_string(), format!("V{}", h.vlan_id)),
            };
            let mut sub = if h.ip.is_empty() {
                h.mac.clone()
            } else {
                h.ip.clone()
            };
            if !h.vendor.is_empty()
                && h.vendor != "Unknown"
                && h.vendor != "Private / Virtual MAC"
                && (kind == "ext_switch" || kind == "ap")
            {
                sub = format!("{} · {}", h.vendor, sub);
            }
            let disp = h.display_name();
            let idx = push_tree_node(
                &mut arena,
                TopoTreeNode {
                    node: TopologyNode {
                        id: format!("host-{}", h.mac),
                        kind,
                        label: truncate_label(&disp, 20),
                        sublabel: truncate_label(&sub, 24),
                        ip: h.ip.clone(),
                        mac: h.mac.clone(),
                        vendor: h.vendor.clone(),
                        device_type: h.device_type.clone(),
                        badge,
                        vlan_id: if h.vlan_id > 0 { h.vlan_id } else { 1 },
                        online: h.online,
                        detail_url: format!("/topology/host/{}", h.mac),
                        tooltip: format!("{} · {} · {} ({})", disp, h.ip, h.mac, h.vendor),
                        ..Default::default()
                    },
                    sort_key: h.switch_port,
                    ..Default::default()
                },
            );
            host_tree.insert(h.mac.clone(), idx);
        }

        // Phase 1: separate hosts with manual parent_mac from those grouped by (switch_mac, switch_port)
        let mut port_groups: BTreeMap<(String, i32), Vec<LANHost>> = BTreeMap::new();
        let mut manual_children: Vec<LANHost> = Vec::new();
        let mut unattached: Vec<LANHost> = Vec::new();

        for h in &active_hosts {
            if !h.parent_mac.is_empty()
                && (host_tree.contains_key(&h.parent_mac) || sw_tree.contains_key(&h.parent_mac))
            {
                manual_children.push(h.clone());
                continue;
            }
            if !h.switch_mac.is_empty() && sw_tree.contains_key(&h.switch_mac) && h.switch_port > 0
            {
                let is_uplink = port_lookup
                    .get(&h.switch_mac)
                    .and_then(|pm| pm.get(&h.switch_port))
                    .map(|p| p.is_uplink)
                    .unwrap_or(false);
                let active_cnt = switch_set
                    .get(&h.switch_mac)
                    .map(|sw| sw.active_ports_count())
                    .unwrap_or(0);
                // Defense in depth: avoid attaching to uplink ports or secondary switches with <=1 active port
                if is_uplink || (h.switch_mac != core_switch_mac && active_cnt <= 1) {
                    unattached.push(h.clone());
                    continue;
                }
                port_groups
                    .entry((h.switch_mac.clone(), h.switch_port))
                    .or_default()
                    .push(h.clone());
            } else {
                unattached.push(h.clone());
            }
        }

        let mut unmanaged_switch_count = 0usize;

        // Phase 2: correlate each (switch, port) group into External Switches -> APs -> Unmanaged Switches -> Clients
        for ((sw_mac, port), grp) in port_groups {
            let sw_node_idx = sw_tree[&sw_mac];
            let p_opt = port_lookup.get(&sw_mac).and_then(|pm| pm.get(&port));
            let p_label = format_port_edge_label(port, p_opt);

            let mut ext_switches: Vec<LANHost> = Vec::new();
            let mut aps: Vec<LANHost> = Vec::new();
            let mut clients: Vec<LANHost> = Vec::new();

            for h in grp {
                match h.device_type.as_str() {
                    "switch" => ext_switches.push(h),
                    "ap" => aps.push(h),
                    _ => clients.push(h),
                }
            }

            // Sort prioritizing core/multi-gig models (e.g. XGS1210 before TL-SG108E)
            ext_switches.sort_by(|a, b| {
                switch_priority(a)
                    .cmp(&switch_priority(b))
                    .then_with(|| a.ip.cmp(&b.ip))
                    .then_with(|| a.mac.cmp(&b.mac))
            });
            aps.sort_by(|a, b| a.ip.cmp(&b.ip).then_with(|| a.mac.cmp(&b.mac)));
            clients.sort_by(|a, b| {
                a.display_name()
                    .cmp(&b.display_name())
                    .then_with(|| a.mac.cmp(&b.mac))
            });

            if !ext_switches.is_empty() {
                let primary_idx = host_tree[&ext_switches[0].mac];
                arena[primary_idx].edge_label = p_label;
                arena[primary_idx].edge_color = "#0EA5E9".to_string();
                arena[primary_idx].edge_kind = "trunk".to_string();
                arena[primary_idx].sort_key = port;
                arena[sw_node_idx].children.push(primary_idx);

                for sub_sw in &ext_switches[1..] {
                    let cn_idx = host_tree[&sub_sw.mac];
                    arena[cn_idx].edge_label = "Link".to_string();
                    arena[cn_idx].edge_color = "#0EA5E9".to_string();
                    arena[cn_idx].edge_kind = "trunk".to_string();
                    arena[cn_idx].sort_key = 10;
                    arena[primary_idx].children.push(cn_idx);
                }
                for ap in &aps {
                    let cn_idx = host_tree[&ap.mac];
                    arena[cn_idx].edge_label = "AP".to_string();
                    arena[cn_idx].edge_color = "#8B5CF6".to_string();
                    arena[cn_idx].edge_kind = "ap".to_string();
                    arena[cn_idx].sort_key = 20;
                    arena[primary_idx].children.push(cn_idx);
                }
                for cl in &clients {
                    let cn_idx = host_tree[&cl.mac];
                    arena[cn_idx].edge_color = "#10B981".to_string();
                    arena[cn_idx].edge_kind = "client".to_string();
                    arena[cn_idx].sort_key = 30;
                    arena[primary_idx].children.push(cn_idx);
                }
            } else if !aps.is_empty() {
                let primary_ap_idx = host_tree[&aps[0].mac];
                arena[primary_ap_idx].edge_label = p_label.clone();
                arena[primary_ap_idx].edge_color = "#8B5CF6".to_string();
                arena[primary_ap_idx].edge_kind = "ap".to_string();
                arena[primary_ap_idx].sort_key = port;
                arena[sw_node_idx].children.push(primary_ap_idx);

                for extra_ap in &aps[1..] {
                    let cn_idx = host_tree[&extra_ap.mac];
                    arena[cn_idx].edge_label = p_label.clone();
                    arena[cn_idx].edge_color = "#8B5CF6".to_string();
                    arena[cn_idx].edge_kind = "ap".to_string();
                    arena[cn_idx].sort_key = port;
                    arena[sw_node_idx].children.push(cn_idx);
                }
                for cl in &clients {
                    let cn_idx = host_tree[&cl.mac];
                    arena[cn_idx].edge_label = "Wi-Fi".to_string();
                    arena[cn_idx].edge_color = "#8B5CF6".to_string();
                    arena[cn_idx].edge_dash = true;
                    arena[cn_idx].edge_kind = "wifi".to_string();
                    arena[cn_idx].sort_key = 40;
                    arena[primary_ap_idx].children.push(cn_idx);
                }
            } else {
                let port_name = p_opt.map(|p| p.name.as_str()).unwrap_or("");
                let port_link_up = p_opt.map(|p| p.link_up).unwrap_or(false);
                if clients.len() >= 2
                    || (!clients.is_empty() && port_name.to_lowercase().contains("switch"))
                {
                    // Multiple hosts on the same port (or port named "Switch ...") -> Unmanaged Switch node
                    unmanaged_switch_count += 1;
                    let trimmed = port_name.trim();
                    let u_name =
                        if trimmed.is_empty() || trimmed.to_lowercase().starts_with("port ") {
                            format!("Switch Port {}", port)
                        } else {
                            trimmed.to_string()
                        };
                    let u_idx = push_tree_node(
                        &mut arena,
                        TopoTreeNode {
                            node: TopologyNode {
                                id: format!("unman-{}-{}", sw_mac, port),
                                kind: "unmanaged_switch".to_string(),
                                label: truncate_label(&u_name, 20),
                                sublabel: format!("Unmanaged · Port {}", port),
                                device_type: "switch".to_string(),
                                badge: "Unmanaged".to_string(),
                                online: port_link_up,
                                detail_url: format!("/devices/{}?port={}", sw_mac, port),
                                tooltip: format!("{} (Unmanaged switch on Port {})", u_name, port),
                                ..Default::default()
                            },
                            edge_label: p_label,
                            edge_color: "#64748B".to_string(),
                            edge_kind: "trunk".to_string(),
                            sort_key: port,
                            ..Default::default()
                        },
                    );
                    for cl in &clients {
                        let cn_idx = host_tree[&cl.mac];
                        arena[cn_idx].edge_color = "#10B981".to_string();
                        arena[cn_idx].edge_kind = "client".to_string();
                        arena[cn_idx].sort_key = 30;
                        arena[u_idx].children.push(cn_idx);
                    }
                    arena[sw_node_idx].children.push(u_idx);
                } else if clients.len() == 1 {
                    let cn_idx = host_tree[&clients[0].mac];
                    arena[cn_idx].edge_label = p_label;
                    arena[cn_idx].edge_color = "#10B981".to_string();
                    arena[cn_idx].edge_kind = "client".to_string();
                    arena[cn_idx].sort_key = port;
                    arena[sw_node_idx].children.push(cn_idx);
                }
            }
        }

        // Phase 3: attach hosts with manual parent (with cycle guard)
        for h in &manual_children {
            let cn_idx = host_tree[&h.mac];
            let parent_idx = if let Some(&p_sw) = sw_tree.get(&h.parent_mac) {
                p_sw
            } else if let Some(&p_host) = host_tree.get(&h.parent_mac) {
                if !is_descendant(&arena, cn_idx, p_host) {
                    p_host
                } else {
                    root_idx
                }
            } else {
                root_idx
            };

            let parent_is_ap = arena[parent_idx].node.kind == "ap";
            let cn_is_ext_sw = arena[cn_idx].node.kind == "ext_switch";
            let cn_is_ap = arena[cn_idx].node.kind == "ap";
            if parent_is_ap {
                arena[cn_idx].edge_label = "Wi-Fi".to_string();
                arena[cn_idx].edge_color = "#8B5CF6".to_string();
                arena[cn_idx].edge_dash = true;
                arena[cn_idx].edge_kind = "wifi".to_string();
            } else if cn_is_ext_sw {
                arena[cn_idx].edge_label = "Link".to_string();
                arena[cn_idx].edge_color = "#0EA5E9".to_string();
                arena[cn_idx].edge_kind = "trunk".to_string();
            } else if cn_is_ap {
                arena[cn_idx].edge_label = "AP".to_string();
                arena[cn_idx].edge_color = "#8B5CF6".to_string();
                arena[cn_idx].edge_kind = "ap".to_string();
            } else {
                arena[cn_idx].edge_color = "#10B981".to_string();
                arena[cn_idx].edge_kind = "client".to_string();
            }
            arena[parent_idx].children.push(cn_idx);
        }

        // Phase 4: attach remaining hosts without a known port to the core switch (or gateway)
        let fallback_parent = sw_tree
            .get(&core_switch_mac)
            .copied()
            .unwrap_or(root_idx);
        for h in &unattached {
            let cn_idx = host_tree[&h.mac];
            arena[cn_idx].edge_color = "#64748B".to_string();
            arena[cn_idx].edge_dash = true;
            arena[cn_idx].edge_kind = "client".to_string();
            arena[cn_idx].sort_key = 999;
            arena[fallback_parent].children.push(cn_idx);
        }

        // Phase 5: annotate client counts on APs/switches and prune leaf clients if hide_clients is enabled
        annotate_counts(&mut arena, root_idx);
        if opts.hide_clients {
            prune_leaf_clients(&mut arena, root_idx);
        }

        // Sort children stably by port and then label
        sort_tree_children(&mut arena, root_idx);

        // Phase 6: overlap-free proportional-width tidy-tree layout
        const UNIT_W: f64 = 172.0;
        const LEVEL_H: i32 = 148;
        const TOP_PAD: i32 = 58;
        const SIDE_PAD: i32 = 76;

        let total_units = compute_subtree_units(&mut arena, root_idx);
        let width = 1080.max((total_units * UNIT_W) as i32 + SIDE_PAD * 2);
        let max_depth = compute_max_depth(&arena, root_idx, 0);
        let height = 460.max(TOP_PAD + max_depth * LEVEL_H + 96);

        let mut layout = LayoutCollector {
            top_pad: TOP_PAD,
            level_h: LEVEL_H,
            nodes: Vec::new(),
            edges: Vec::new(),
            ap_count: 0,
            ext_switch_count: 0,
            client_count: 0,
        };
        layout.place(
            &mut arena,
            root_idx,
            0,
            SIDE_PAD as f64,
            (width - SIDE_PAD * 2) as f64,
        );

        TopologyGraph {
            width,
            height,
            nodes: layout.nodes,
            edges: layout.edges,
            total_hosts: all_hosts.len(),
            online: online_count,
            switches: devices.len() + layout.ext_switch_count + unmanaged_switch_count,
            managed_switches: devices.len(),
            access_points: layout.ap_count,
            clients: layout.client_count,
            show_offline: !opts.only_online,
            hide_clients: opts.hide_clients,
            vlan_filter: opts.vlan_filter,
        }
    }
}

/// Returns whether a VLAN represents a WAN/ISP uplink (to be excluded from automatic sweeps).
pub fn is_wan_vlan(v: &NetworkVLAN) -> bool {
    let hay = format!("{} {}", v.name, v.description).to_lowercase();
    hay.contains("wan") || hay.contains("eolo") || hay.contains("isp") || hay.contains("internet")
}

/// Resolves the list of subnets (local L2 + remote L3 VLANs) to scan.
/// Supports comma/semicolon-separated multi-subnet `override_cidr`, or automatic detection
/// from the local subnet + private subnets configured in Networks & VLANs (excluding WANs).
pub fn resolve_scan_targets(
    override_cidr: &str,
    auto_cidr: &str,
    vlans: &[NetworkVLAN],
) -> Vec<ScanTarget> {
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let match_vlan = |cidr: &str| -> i32 {
        vlans
            .iter()
            .find(|v| v.subnet.trim().eq_ignore_ascii_case(cidr.trim()))
            .map(|v| v.vlan_id)
            .unwrap_or(1)
    };

    if !override_cidr.trim().is_empty() {
        for raw in override_cidr.split([',', ';', ' ', '\n', '\t']) {
            let c = raw.trim();
            if c.is_empty() || !seen.insert(c.to_string()) {
                continue;
            }
            if expand_cidr(c, 254).is_err() {
                continue;
            }
            out.push(ScanTarget {
                cidr: c.to_string(),
                vlan_id: match_vlan(c),
                is_local: !auto_cidr.is_empty() && c.eq_ignore_ascii_case(auto_cidr.trim()),
            });
        }
        return out;
    }

    if !auto_cidr.trim().is_empty() && expand_cidr(auto_cidr.trim(), 254).is_ok() {
        let local = auto_cidr.trim().to_string();
        seen.insert(local.clone());
        out.push(ScanTarget {
            vlan_id: match_vlan(&local),
            cidr: local,
            is_local: true,
        });
    }

    for v in vlans {
        let sub = v.subnet.trim();
        if sub.is_empty() || is_wan_vlan(v) || seen.contains(sub) {
            continue;
        }
        if expand_cidr(sub, 254).is_ok() {
            seen.insert(sub.to_string());
            out.push(ScanTarget {
                cidr: sub.to_string(),
                vlan_id: if v.vlan_id > 0 { v.vlan_id } else { 1 },
                is_local: false,
            });
        }
    }

    out
}

/// Correlates an IP discovered via L3 on a remote VLAN with an existing MAC (or 1-to-1 FDB) avoiding duplicates.
pub fn correlate_remote_l3_mac(
    ip: &str,
    vlan_id: i32,
    existing_hosts: &[LANHost],
    unmatched_l3_count: usize,
) -> String {
    // 1. If a record with this IP already exists (real or synthetic MAC), update it without duplicating
    if let Some(h) = existing_hosts.iter().find(|h| h.ip == ip) {
        return h.mac.clone();
    }
    // 2. Automatic 1-to-1 correlation: if this VLAN has exactly 1 IP-less FDB MAC and 1 new L3 IP
    if unmatched_l3_count == 1 {
        let fdb_only: Vec<&LANHost> = existing_hosts
            .iter()
            .filter(|h| {
                h.vlan_id == vlan_id
                    && h.ip.is_empty()
                    && !h.switch_mac.is_empty()
                    && !h.mac.starts_with("l3:")
            })
            .collect();
        if fdb_only.len() == 1 {
            return fdb_only[0].mac.clone();
        }
    }
    // 3. Otherwise use a safe synthetic L3 key (never collides with physical MACs)
    format!("l3:{ip}")
}

/// Internal topology tree node stored in the indexed arena.
#[derive(Default)]
struct TopoTreeNode {
    node: TopologyNode,
    edge_label: String,
    edge_color: String,
    edge_dash: bool,
    edge_kind: String,
    sort_key: i32,
    children: Vec<usize>,
    units: f64,
}

fn push_tree_node(arena: &mut Vec<TopoTreeNode>, tn: TopoTreeNode) -> usize {
    let idx = arena.len();
    arena.push(tn);
    idx
}

struct LayoutCollector {
    top_pad: i32,
    level_h: i32,
    nodes: Vec<TopologyNode>,
    edges: Vec<TopologyEdge>,
    ap_count: usize,
    ext_switch_count: usize,
    client_count: usize,
}

impl LayoutCollector {
    fn place(
        &mut self,
        arena: &mut [TopoTreeNode],
        idx: usize,
        depth: i32,
        left_x: f64,
        span_w: f64,
    ) {
        let nx = (left_x + span_w / 2.0) as i32;
        let ny = self.top_pad + depth * self.level_h;
        arena[idx].node.x = nx;
        arena[idx].node.y = ny;

        match arena[idx].node.kind.as_str() {
            "ap" => self.ap_count += 1,
            "ext_switch" => self.ext_switch_count += 1,
            "host" => self.client_count += 1,
            _ => {}
        }
        self.nodes.push(arena[idx].node.clone());

        let children = arena[idx].children.clone();
        if children.is_empty() {
            return;
        }

        let child_units: f64 = children.iter().map(|&c| arena[c].units).sum();
        let parent_id = arena[idx].node.id.clone();
        let parent_half_h = node_half_height(&arena[idx].node.kind);

        let mut cur_x = left_x;
        for ch_idx in children {
            let ch_span = span_w * (arena[ch_idx].units / child_units);
            self.place(arena, ch_idx, depth + 1, cur_x, ch_span);

            let ch = &arena[ch_idx];
            let y1 = ny + parent_half_h;
            let y2 = ch.node.y - node_half_height(&ch.node.kind);
            // Position the label along the Bézier curve toward the child to avoid collisions
            let lx = (0.32 * nx as f64 + 0.68 * ch.node.x as f64) as i32;
            let ly = (0.34 * y1 as f64 + 0.66 * y2 as f64) as i32;
            let lw = 44.max((ch.edge_label.chars().count() as i32) * 6 + 14);

            self.edges.push(TopologyEdge {
                from_id: parent_id.clone(),
                to_id: ch.node.id.clone(),
                x1: nx,
                y1,
                x2: ch.node.x,
                y2,
                label: ch.edge_label.clone(),
                label_x: lx,
                label_y: ly,
                label_width: lw,
                label_half_w: lw / 2,
                color: ch.edge_color.clone(),
                dashed: ch.edge_dash,
                kind: ch.edge_kind.clone(),
            });
            cur_x += ch_span;
        }
    }
}

fn node_half_height(kind: &str) -> i32 {
    match kind {
        "gateway" | "switch" => 30,
        "ext_switch" | "unmanaged_switch" | "ap" => 28,
        _ => 25,
    }
}

fn format_port_edge_label(port_idx: i32, port: Option<&Port>) -> String {
    if port_idx <= 0 {
        return String::new();
    }
    if let Some(p) = port
        && p.link_up
        && p.link_speed_mbps > 0
    {
        return format!("P{} · {}", port_idx, p.speed_badge());
    }
    format!("P{}", port_idx)
}

fn switch_priority(h: &LANHost) -> i32 {
    let name = h.display_name().to_lowercase();
    if name.contains("xgs") {
        1
    } else if name.contains("usw") || name.contains("flex") {
        2
    } else if name.contains("tl-sg") || name.contains("sg10") {
        4
    } else {
        3
    }
}

fn would_cycle_switch(
    child_mac: &str,
    parent_mac: &str,
    parents: &HashMap<String, String>,
) -> bool {
    let mut cur = parent_mac;
    for _ in 0..16 {
        if cur.is_empty() {
            return false;
        }
        if cur == child_mac {
            return true;
        }
        match parents.get(cur) {
            Some(next) => cur = next.as_str(),
            None => return false,
        }
    }
    false
}

fn is_descendant(arena: &[TopoTreeNode], root_idx: usize, target_idx: usize) -> bool {
    if root_idx == target_idx {
        return true;
    }
    for &ch in &arena[root_idx].children {
        if is_descendant(arena, ch, target_idx) {
            return true;
        }
    }
    false
}

fn annotate_counts(arena: &mut [TopoTreeNode], idx: usize) {
    let children = arena[idx].children.clone();
    let mut direct_clients = 0usize;
    for ch in &children {
        annotate_counts(arena, *ch);
        if arena[*ch].node.kind == "host" {
            direct_clients += 1;
        }
    }
    let child_count = children.len();
    let node = &mut arena[idx].node;
    node.client_count = child_count;
    match node.kind.as_str() {
        "ap" => {
            if direct_clients > 0 {
                node.badge = format!("AP · {} Wi-Fi", direct_clients);
            } else {
                node.badge = "Wi-Fi AP".to_string();
            }
        }
        "ext_switch" if child_count > 0 => {
            node.badge = format!("Switch · {}", child_count);
        }
        "unmanaged_switch" if child_count > 0 => {
            node.badge = format!("Unmanaged · {}", child_count);
        }
        _ => {}
    }
}

fn prune_leaf_clients(arena: &mut [TopoTreeNode], idx: usize) {
    let children = std::mem::take(&mut arena[idx].children);
    let mut kept = Vec::with_capacity(children.len());
    for ch in children {
        if arena[ch].node.kind == "host" {
            continue;
        }
        prune_leaf_clients(arena, ch);
        kept.push(ch);
    }
    arena[idx].children = kept;
}

fn sort_tree_children(arena: &mut [TopoTreeNode], idx: usize) {
    let mut children = std::mem::take(&mut arena[idx].children);
    children.sort_by(|&a, &b| {
        arena[a]
            .sort_key
            .cmp(&arena[b].sort_key)
            .then_with(|| arena[a].node.label.cmp(&arena[b].node.label))
    });
    for &ch in &children {
        sort_tree_children(arena, ch);
    }
    arena[idx].children = children;
}

fn compute_subtree_units(arena: &mut [TopoTreeNode], idx: usize) -> f64 {
    let children = arena[idx].children.clone();
    if children.is_empty() {
        arena[idx].units = 1.0;
        return 1.0;
    }
    let mut sum = 0.0;
    for ch in children {
        sum += compute_subtree_units(arena, ch);
    }
    if sum < 1.15 {
        sum = 1.15;
    }
    arena[idx].units = sum;
    sum
}

fn compute_max_depth(arena: &[TopoTreeNode], idx: usize, depth: i32) -> i32 {
    let mut best = depth;
    for &ch in &arena[idx].children {
        let d = compute_max_depth(arena, ch, depth + 1);
        if d > best {
            best = d;
        }
    }
    best
}

// --- Low-level cross-platform helpers (Linux and macOS) ---

/// Detects the primary local IPv4, local MAC, `/24` CIDR, and default gateway IP.
pub fn detect_local_network() -> (String, String, String, String) {
    let (gw_ip, gw_iface) = read_default_gateway_and_iface();
    let local_v4 = detect_local_ipv4(&gw_ip);

    let Some(v4) = local_v4 else {
        return (String::new(), String::new(), String::new(), gw_ip);
    };

    let local_ip = v4.to_string();
    let oct = v4.octets();
    let cidr = format!("{}.{}.{}.0/24", oct[0], oct[1], oct[2]);
    let local_mac = detect_local_mac(&local_ip, &gw_iface);

    (local_ip, local_mac, cidr, gw_ip)
}

/// Detects the primary local IPv4 by querying the routing table via a UDP socket.
fn detect_local_ipv4(gw_ip: &str) -> Option<Ipv4Addr> {
    let targets = [
        "1.1.1.1:80".to_string(),
        if !gw_ip.is_empty() {
            format!("{}:80", gw_ip)
        } else {
            "192.168.0.1:80".to_string()
        },
    ];
    for target in targets {
        if let Ok(sock) = StdUdpSocket::bind("0.0.0.0:0")
            && sock.connect(&target).is_ok()
            && let Ok(SocketAddr::V4(addr)) = sock.local_addr()
        {
            let ip = *addr.ip();
            if !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified() {
                return Some(ip);
            }
        }
    }
    None
}

/// Reads the default gateway and associated interface on Linux (`/proc/net/route`).
#[cfg(target_os = "linux")]
fn read_default_gateway_and_iface() -> (String, String) {
    let Ok(content) = std::fs::read_to_string("/proc/net/route") else {
        return (String::new(), String::new());
    };
    parse_linux_default_route(&content)
}

/// Reads the default gateway and associated interface on macOS (`route -n get default`).
#[cfg(target_os = "macos")]
fn read_default_gateway_and_iface() -> (String, String) {
    let Ok(out) = std::process::Command::new("route")
        .args(["-n", "get", "default"])
        .output()
    else {
        return (String::new(), String::new());
    };
    let text = String::from_utf8_lossy(&out.stdout);
    parse_macos_default_route(&text)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn read_default_gateway_and_iface() -> (String, String) {
    (String::new(), String::new())
}

/// Parses `/proc/net/route` extracting `(gateway_ip, iface)`.
#[cfg(any(target_os = "linux", test))]
fn parse_linux_default_route(content: &str) -> (String, String) {
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 3
            && fields[1] == "00000000"
            && let Ok(v) = u32::from_str_radix(fields[2], 16)
            && v != 0
        {
            let ip = Ipv4Addr::from(v.to_le_bytes());
            return (ip.to_string(), fields[0].to_string());
        }
    }
    (String::new(), String::new())
}

/// Parses `route -n get default` output on macOS extracting `(gateway_ip, iface)`.
#[cfg(any(target_os = "macos", test))]
fn parse_macos_default_route(output: &str) -> (String, String) {
    let mut gw = String::new();
    let mut iface = String::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("gateway:") {
            let candidate = rest.trim();
            if candidate.parse::<Ipv4Addr>().is_ok() {
                gw = candidate.to_string();
            }
        } else if let Some(rest) = trimmed.strip_prefix("interface:") {
            iface = rest.trim().to_string();
        }
    }
    (gw, iface)
}

/// Detects the local network interface MAC on Linux via `/sys/class/net`.
#[cfg(target_os = "linux")]
fn detect_local_mac(_local_ip: &str, gw_iface: &str) -> String {
    if !gw_iface.is_empty() {
        let path = format!("/sys/class/net/{}/address", gw_iface);
        if let Ok(raw) = std::fs::read_to_string(&path) {
            let mac = normalize_arp_mac(&raw);
            if !mac.is_empty() && mac != "00:00:00:00:00:00" {
                return mac;
            }
        }
    }
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
        return String::new();
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name == "lo" {
            continue;
        }
        let base = entry.path();
        let state = std::fs::read_to_string(base.join("operstate")).unwrap_or_default();
        if state.trim() != "up" {
            continue;
        }
        if let Ok(raw) = std::fs::read_to_string(base.join("address")) {
            let mac = normalize_arp_mac(&raw);
            if !mac.is_empty() && mac != "00:00:00:00:00:00" {
                return mac;
            }
        }
    }
    String::new()
}

/// Detects the local interface MAC on macOS by parsing `ifconfig`.
#[cfg(target_os = "macos")]
fn detect_local_mac(local_ip: &str, gw_iface: &str) -> String {
    if !gw_iface.is_empty() {
        if let Ok(out) = std::process::Command::new("ifconfig").arg(gw_iface).output() {
            let text = String::from_utf8_lossy(&out.stdout);
            let mac = parse_macos_ifconfig_mac(&text, local_ip);
            if !mac.is_empty() {
                return mac;
            }
        }
    }
    if let Ok(out) = std::process::Command::new("ifconfig").output() {
        let text = String::from_utf8_lossy(&out.stdout);
        return parse_macos_ifconfig_mac(&text, local_ip);
    }
    String::new()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn detect_local_mac(_local_ip: &str, _gw_iface: &str) -> String {
    String::new()
}

/// Extracts the MAC address from `ifconfig` output on macOS for the interface with `local_ip`.
#[cfg(any(target_os = "macos", test))]
fn parse_macos_ifconfig_mac(output: &str, local_ip: &str) -> String {
    let mut current_ether = String::new();
    let mut matched_ip = local_ip.is_empty();
    let mut fallback_ether = String::new();

    for line in output.lines() {
        if !line.starts_with('\t') && !line.starts_with(' ') && line.contains(':') {
            if matched_ip && !current_ether.is_empty() {
                return current_ether;
            }
            current_ether.clear();
            matched_ip = local_ip.is_empty();
            continue;
        }
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("ether ") {
            if let Some(raw_mac) = rest.split_whitespace().next() {
                let mac = normalize_arp_mac(raw_mac);
                if !mac.is_empty() && mac != "00:00:00:00:00:00" {
                    current_ether = mac.clone();
                    if fallback_ether.is_empty() {
                        fallback_ether = mac;
                    }
                }
            }
        } else if !local_ip.is_empty()
            && let Some(rest) = trimmed.strip_prefix("inet ")
            && rest.split_whitespace().next() == Some(local_ip)
        {
            matched_ip = true;
        }
    }

    if matched_ip && !current_ether.is_empty() {
        current_ether
    } else {
        fallback_ether
    }
}

/// Reads the kernel ARP table on Linux (`/proc/net/arp`).
#[cfg(target_os = "linux")]
pub fn read_arp_table() -> HashMap<String, String> {
    let Ok(content) = std::fs::read_to_string("/proc/net/arp") else {
        return HashMap::new();
    };
    parse_proc_arp(&content)
}

/// Reads the ARP table on macOS via `arp -an`.
#[cfg(target_os = "macos")]
pub fn read_arp_table() -> HashMap<String, String> {
    let Ok(out) = std::process::Command::new("arp").arg("-an").output() else {
        return HashMap::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    parse_macos_arp(&text)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn read_arp_table() -> HashMap<String, String> {
    HashMap::new()
}

/// Parses `/proc/net/arp` (Linux) returning normalized `IP -> MAC` entries.
#[cfg(any(target_os = "linux", test))]
fn parse_proc_arp(content: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 4 {
            let ip = fields[0];
            let flags = fields[2];
            let mac = normalize_arp_mac(fields[3]);
            if flags != "0x0"
                && !mac.is_empty()
                && mac != "00:00:00:00:00:00"
                && mac != "ff:ff:ff:ff:ff:ff"
            {
                out.insert(ip.to_string(), mac);
            }
        }
    }
    out
}

/// Parses `arp -an` output (macOS), normalizing short MACs (e.g. `0:e2:69:...` -> `00:e2:69:...`).
#[cfg(any(target_os = "macos", test))]
fn parse_macos_arp(output: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for line in output.lines() {
        let Some(open) = line.find('(') else { continue };
        let Some(close_rel) = line[open + 1..].find(')') else {
            continue;
        };
        let ip_str = &line[open + 1..open + 1 + close_rel];
        let Ok(v4) = ip_str.parse::<Ipv4Addr>() else {
            continue;
        };
        if v4.is_multicast() || v4.is_broadcast() || v4.is_loopback() {
            continue;
        }
        let after = &line[open + 1 + close_rel + 1..];
        let Some(at_pos) = after.find(" at ") else {
            continue;
        };
        let Some(raw_mac) = after[at_pos + 4..].split_whitespace().next() else {
            continue;
        };
        let mac = normalize_arp_mac(raw_mac);
        if !mac.is_empty() && mac != "00:00:00:00:00:00" && mac != "ff:ff:ff:ff:ff:ff" {
            out.insert(ip_str.to_string(), mac);
        }
    }
    out
}

/// Normalizes a MAC address even with single-digit octets (typical of `arp -an` on macOS).
fn normalize_arp_mac(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("(incomplete)") {
        return String::new();
    }
    let replaced = trimmed.replace('-', ":");
    let parts: Vec<&str> = replaced.split(':').collect();
    if parts.len() == 6 {
        let mut padded = Vec::with_capacity(6);
        for p in parts {
            if p.is_empty() || p.len() > 2 || !p.chars().all(|c| c.is_ascii_hexdigit()) {
                return String::new();
            }
            if p.len() == 1 {
                padded.push(format!("0{}", p.to_ascii_lowercase()));
            } else {
                padded.push(p.to_ascii_lowercase());
            }
        }
        return padded.join(":");
    }
    normalize_mac(trimmed)
}

/// Sends a UPnP/SSDP multicast M-SEARCH (`239.255.255.250:1900`) and collects SERVER headers.
async fn probe_ssdp(timeout: Duration) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
        return out;
    };

    let msg = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n";
    let target: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)), 1900);
    let _ = sock.send_to(msg.as_bytes(), target).await;

    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 2048];
    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, src))) => {
                let txt = String::from_utf8_lossy(&buf[..n]);
                for line in txt.split('\n') {
                    let clean = line.trim_end_matches('\r');
                    if clean.len() >= 7 && clean[..7].eq_ignore_ascii_case("SERVER:") {
                        let val = clean[7..].trim();
                        let truncated: String = val.chars().take(36).collect();
                        out.insert(src.ip().to_string(), truncated);
                        break;
                    }
                }
            }
            _ => break,
        }
    }
    out
}

/// Resolves reverse DNS for an IPv4 by checking `/etc/hosts` and querying `/etc/resolv.conf` via UDP PTR.
async fn lookup_hostname(ip: &str) -> String {
    let Ok(v4) = ip.parse::<Ipv4Addr>() else {
        return String::new();
    };

    // Quick local lookup in /etc/hosts
    if let Some(name) = lookup_etc_hosts(ip) {
        return name;
    }

    // Standard DNS PTR query (RFC 1035) to system nameservers with a short timeout
    let nameservers = read_system_nameservers();
    if nameservers.is_empty() {
        return String::new();
    }

    let query = build_ptr_query(v4, 0x4C55);
    for ns in nameservers.into_iter().take(2) {
        let bind_addr = match ns {
            IpAddr::V4(_) => "0.0.0.0:0",
            IpAddr::V6(_) => "[::]:0",
        };
        let Ok(sock) = UdpSocket::bind(bind_addr).await else {
            continue;
        };
        let dest = SocketAddr::new(ns, 53);
        if sock.send_to(&query, dest).await.is_err() {
            continue;
        }
        let mut buf = [0u8; 512];
        if let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_millis(350), sock.recv_from(&mut buf)).await
            && let Some(name) = parse_ptr_response(&buf[..n], 0x4C55)
        {
            return name;
        }
    }
    String::new()
}

fn lookup_etc_hosts(ip: &str) -> Option<String> {
    let content = std::fs::read_to_string("/etc/hosts").ok()?;
    for line in content.lines() {
        let clean = line.split('#').next().unwrap_or("").trim();
        let mut parts = clean.split_whitespace();
        if parts.next() == Some(ip)
            && let Some(name) = parts.next()
        {
            return Some(name.trim_end_matches('.').to_string());
        }
    }
    None
}

fn read_system_nameservers() -> Vec<IpAddr> {
    let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in content.lines() {
        let clean = line.split('#').next().unwrap_or("").trim();
        let mut parts = clean.split_whitespace();
        if parts.next() == Some("nameserver")
            && let Some(addr_str) = parts.next()
            && let Ok(ip) = addr_str.parse::<IpAddr>()
        {
            out.push(ip);
        }
    }
    out
}

/// Builds a DNS PTR query packet for `d.c.b.a.in-addr.arpa`.
fn build_ptr_query(ip: Ipv4Addr, tx_id: u16) -> Vec<u8> {
    let oct = ip.octets();
    let qname = format!("{}.{}.{}.{}.in-addr.arpa", oct[3], oct[2], oct[1], oct[0]);
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&tx_id.to_be_bytes());
    buf.extend_from_slice(&[0x01, 0x00]); // RD=1
    buf.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
    buf.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // AN/NS/AR=0

    for label in qname.split('.') {
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(&[0x00, 0x0C]); // QTYPE=PTR
    buf.extend_from_slice(&[0x00, 0x01]); // QCLASS=IN
    buf
}

/// Extracts the first PTR name from an RFC 1035 DNS response (supports `0xC0` compression).
fn parse_ptr_response(pkt: &[u8], expected_id: u16) -> Option<String> {
    if pkt.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    if id != expected_id || (pkt[3] & 0x0F) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    if ancount == 0 {
        return None;
    }

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        pos = pos.checked_add(4)?;
        if pos > pkt.len() {
            return None;
        }
    }

    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            return None;
        }
        if rtype == 12 {
            let name = decode_dns_name(pkt, pos)?;
            let trimmed = name.trim_end_matches('.');
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        pos += rdlen;
    }
    None
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut steps = 0;
    while pos < pkt.len() && steps < 64 {
        steps += 1;
        let len = pkt[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return (pos + 2 <= pkt.len()).then_some(pos + 2);
        }
        pos = pos.checked_add(1 + len as usize)?;
    }
    None
}

fn decode_dns_name(pkt: &[u8], start: usize) -> Option<String> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut jumps = 0;

    while pos < pkt.len() && jumps < 16 {
        let len = pkt[pos];
        if len == 0 {
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            if ptr >= pkt.len() {
                return None;
            }
            pos = ptr;
            jumps += 1;
            continue;
        }
        let end = pos + 1 + len as usize;
        if end > pkt.len() {
            return None;
        }
        let label = std::str::from_utf8(&pkt[pos + 1..end]).ok()?;
        labels.push(label.to_string());
        pos = end;
    }
    Some(labels.join("."))
}

/// Reads the local machine hostname without external dependencies.
fn read_local_hostname() -> String {
    #[cfg(target_os = "linux")]
    if let Ok(raw) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        let name = raw.trim();
        if !name.is_empty() {
            return name.to_string();
        }
    }
    if let Ok(out) = std::process::Command::new("hostname").output() {
        let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !name.is_empty() {
            return name;
        }
    }
    String::new()
}

/// Expands an IPv4 CIDR into the list of host IPs (excluding network and broadcast addresses).
fn expand_cidr(cidr: &str, max_hosts: usize) -> Result<Vec<Ipv4Addr>> {
    let (ip_str, prefix_str) = cidr
        .split_once('/')
        .ok_or_else(|| anyhow!("invalid CIDR: {}", cidr))?;
    let ip: Ipv4Addr = ip_str
        .parse()
        .map_err(|_| anyhow!("only IPv4 subnets are supported: {}", cidr))?;
    let prefix: u32 = prefix_str
        .parse()
        .map_err(|_| anyhow!("invalid CIDR prefix: {}", cidr))?;
    if prefix > 32 {
        return Err(anyhow!("CIDR prefix out of range: {}", cidr));
    }

    let mask: u32 = if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    };
    let network = u32::from(ip) & mask;
    let broadcast = network | !mask;

    let mut ips = Vec::new();
    let mut cur = network;
    loop {
        ips.push(Ipv4Addr::from(cur));
        if cur == broadcast || ips.len() > max_hosts + 2 {
            break;
        }
        cur = cur.wrapping_add(1);
    }

    if ips.len() > 2 {
        Ok(ips[1..ips.len() - 1].to_vec())
    } else {
        Ok(ips)
    }
}

fn port_label(port: u16) -> String {
    for &(p, name) in COMMON_PORTS {
        if p == port {
            return name.to_string();
        }
    }
    port.to_string()
}

fn truncate_label(s: &str, max_len: usize) -> String {
    if s.chars().count() <= max_len {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_len.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::normalize_model;

    #[test]
    fn test_build_topology_graph_hierarchy_and_layout() {
        let st = Store::open(":memory:").expect("open in-memory store");

        // Managed core switch: Flex 8
        let flex8_mac = "8c:ed:e1:12:94:bd";
        st.upsert_device(&Device {
            mac: flex8_mac.into(),
            name: "USW-Flex-2.5G-8".into(),
            model: "USWED36".into(),
            display_model: "USW Flex 2.5G 8".into(),
            ip: "192.168.0.65".into(),
            state: "connected".into(),
            ..Default::default()
        })
        .expect("upsert flex8");
        let _ = st.ensure_default_ports(flex8_mac, &normalize_model("USWED36"));
        let _ = st.update_port_telemetry(
            flex8_mac,
            &Port {
                port_idx: 1,
                link_up: true,
                link_speed_mbps: 2500,
                ..Default::default()
            },
        );
        let _ = st.update_port_telemetry(
            flex8_mac,
            &Port {
                port_idx: 2,
                link_up: true,
                link_speed_mbps: 2500,
                ..Default::default()
            },
        );
        let _ = st.update_port_telemetry(
            flex8_mac,
            &Port {
                port_idx: 5,
                link_up: true,
                link_speed_mbps: 2500,
                ..Default::default()
            },
        );
        let _ = st.update_port_telemetry(
            flex8_mac,
            &Port {
                port_idx: 6,
                link_up: true,
                link_speed_mbps: 1000,
                ..Default::default()
            },
        );
        let _ = st.update_port_telemetry(
            flex8_mac,
            &Port {
                port_idx: 8,
                link_up: true,
                link_speed_mbps: 2500,
                ..Default::default()
            },
        );
        let _ = st.update_port_telemetry(
            flex8_mac,
            &Port {
                port_idx: 9,
                link_up: true,
                link_speed_mbps: 2500,
                is_uplink: true,
                ..Default::default()
            },
        );
        let mut p6 = st
            .get_port(flex8_mac, 6)
            .expect("get_port 6")
            .expect("port 6 present");
        p6.name = "Living Room Switch".into();
        let _ = st.update_port_config(&p6);

        // Downstream managed switch: Flex 5 connected to Flex 8 port 1
        let flex5_mac = "74:f9:2c:98:90:18";
        st.upsert_device(&Device {
            mac: flex5_mac.into(),
            name: "USW-Flex-2.5G-5".into(),
            model: "USWED35".into(),
            display_model: "USW Flex 2.5G 5".into(),
            ip: "192.168.0.87".into(),
            state: "connected".into(),
            ..Default::default()
        })
        .expect("upsert flex5");
        let _ = st.ensure_default_ports(flex5_mac, &normalize_model("USWED35"));
        let _ = st.update_port_telemetry(
            flex5_mac,
            &Port {
                port_idx: 5,
                link_up: true,
                link_speed_mbps: 2500,
                is_uplink: true,
                ..Default::default()
            },
        );

        // Seed mixed LAN hosts (UniFi + Zyxel + TP-Link + unmanaged switch)
        let hosts = vec![
            LANHost {
                mac: "00:e2:69:5b:c0:be".into(),
                ip: "192.168.0.1".into(),
                hostname: "router.lan".into(),
                device_type: "gateway".into(),
                is_gateway: true,
                online: true,
                switch_mac: flex8_mac.into(),
                switch_port: 9,
                vlan_id: 1,
                ..Default::default()
            },
            LANHost {
                mac: flex5_mac.into(),
                ip: "192.168.0.87".into(),
                hostname: "USW-Flex-2.5G-5".into(),
                device_type: "switch".into(),
                online: true,
                switch_mac: flex8_mac.into(),
                switch_port: 1,
                vlan_id: 1,
                ..Default::default()
            },
            // AP + Wi-Fi client behind Flex 8 port 2
            LANHost {
                mac: "c8:a7:76:11:22:33".into(),
                ip: "192.168.0.6".into(),
                hostname: "nwa50ax-p-2.lan".into(),
                vendor: "Zyxel".into(),
                device_type: "ap".into(),
                online: true,
                switch_mac: flex8_mac.into(),
                switch_port: 2,
                vlan_id: 1,
                ..Default::default()
            },
            LANHost {
                mac: "aa:bb:cc:11:22:33".into(),
                ip: "192.168.0.70".into(),
                hostname: "honor-pad.lan".into(),
                device_type: "mobile".into(),
                online: true,
                switch_mac: flex8_mac.into(),
                switch_port: 2,
                vlan_id: 1,
                ..Default::default()
            },
            // Direct PC on port 5
            LANHost {
                mac: "18:69:45:aa:bb:cc".into(),
                ip: "192.168.0.15".into(),
                hostname: "sisco".into(),
                device_type: "workstation".into(),
                online: true,
                switch_mac: flex8_mac.into(),
                switch_port: 5,
                vlan_id: 1,
                ..Default::default()
            },
            // Two clients on port 6 ("Living Room Switch") -> inferred Unmanaged Switch
            LANHost {
                mac: "20:17:42:11:22:33".into(),
                ip: "192.168.0.20".into(),
                hostname: "tv_sala.lan".into(),
                device_type: "tv".into(),
                online: true,
                switch_mac: flex8_mac.into(),
                switch_port: 6,
                vlan_id: 1,
                ..Default::default()
            },
            LANHost {
                mac: "00:a0:de:11:22:33".into(),
                ip: "192.168.0.28".into(),
                hostname: "htr4069.lan".into(),
                device_type: "tv".into(),
                online: true,
                switch_mac: flex8_mac.into(),
                switch_port: 6,
                vlan_id: 1,
                ..Default::default()
            },
            // External switch chain on port 8: XGS1210 -> TL-SG108E -> nwa50ax-p-3 (manual) + NAS
            LANHost {
                mac: "c8:a7:76:aa:bb:01".into(),
                ip: "192.168.0.4".into(),
                hostname: "XGS1210-12-ANN.lan".into(),
                vendor: "Zyxel".into(),
                device_type: "switch".into(),
                online: true,
                switch_mac: flex8_mac.into(),
                switch_port: 8,
                vlan_id: 1,
                ..Default::default()
            },
            LANHost {
                mac: "74:da:88:aa:bb:02".into(),
                ip: "192.168.0.10".into(),
                hostname: "TL-SG108E.lan".into(),
                vendor: "TP-Link".into(),
                device_type: "switch".into(),
                online: true,
                switch_mac: flex8_mac.into(),
                switch_port: 8,
                vlan_id: 1,
                ..Default::default()
            },
            LANHost {
                mac: "c8:a7:76:aa:bb:03".into(),
                ip: "192.168.0.7".into(),
                hostname: "nwa50ax-p-3.lan".into(),
                vendor: "Zyxel".into(),
                device_type: "ap".into(),
                online: true,
                switch_mac: flex8_mac.into(),
                switch_port: 8,
                parent_mac: "74:da:88:aa:bb:02".into(),
                vlan_id: 1,
                ..Default::default()
            },
            LANHost {
                mac: "6c:1f:f7:aa:bb:04".into(),
                ip: "192.168.0.8".into(),
                hostname: "diskstation.lan".into(),
                vendor: "Synology".into(),
                device_type: "server".into(),
                online: true,
                switch_mac: flex8_mac.into(),
                switch_port: 8,
                vlan_id: 1,
                ..Default::default()
            },
            // Offline MAC-only ghost host (hidden with only_online=true)
            LANHost {
                mac: "de:ad:be:ef:00:01".into(),
                online: false,
                switch_mac: flex8_mac.into(),
                switch_port: 3,
                vlan_id: 1,
                ..Default::default()
            },
        ];

        for h in &hosts {
            st.upsert_lan_host(h).expect("upsert host");
            let _ = st.update_lan_host_meta(
                &h.mac,
                &h.custom_name,
                &h.device_type,
                &h.switch_mac,
                h.switch_port,
                h.vlan_id,
                &h.parent_mac,
                &h.notes,
            );
        }

        let sc = NetScanner::new(st);
        let g = sc.build_topology_graph(TopologyOptions {
            only_online: true,
            ..Default::default()
        });

        let node_by_id: HashMap<&str, &TopologyNode> =
            g.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
        let edge_map: HashMap<String, &TopologyEdge> = g
            .edges
            .iter()
            .map(|e| (format!("{}->{}", e.from_id, e.to_id), e))
            .collect();

        // 1. Hierarchy Gateway -> Flex 8 -> Flex 5
        assert!(
            edge_map.contains_key(&format!("gateway-root->sw-{flex8_mac}")),
            "expected edge gateway-root -> Flex 8"
        );
        assert!(
            edge_map.contains_key(&format!("sw-{flex8_mac}->sw-{flex5_mac}")),
            "expected edge Flex 8 -> Flex 5"
        );

        // 2. AP -> Wi-Fi client with dashed edge and Wi-Fi count badge
        let wifi_edge = edge_map
            .get("host-c8:a7:76:11:22:33->host-aa:bb:cc:11:22:33")
            .expect("expected Wi-Fi edge from nwa50ax-p-2 to honor-pad");
        assert!(wifi_edge.dashed);
        assert_eq!(wifi_edge.label, "Wi-Fi");
        assert_eq!(
            node_by_id["host-c8:a7:76:11:22:33"].badge,
            "AP · 1 Wi-Fi"
        );

        // 3. Inferred unmanaged switch on port 6 with 2 children
        let unman_id = format!("unman-{flex8_mac}-6");
        let unman_node = node_by_id
            .get(unman_id.as_str())
            .expect("expected unmanaged switch node on port 6");
        assert_eq!(unman_node.badge, "Unmanaged · 2");
        assert!(
            edge_map.contains_key(&format!("{unman_id}->host-20:17:42:11:22:33")),
            "expected tv_sala connected under Living Room Switch"
        );

        // 4. External switch chain: Flex 8 -> XGS1210 -> TL-SG108E -> nwa50ax-p-3 (manual parent)
        assert!(edge_map.contains_key(&format!("sw-{flex8_mac}->host-c8:a7:76:aa:bb:01")));
        assert!(edge_map.contains_key("host-c8:a7:76:aa:bb:01->host-74:da:88:aa:bb:02"));
        assert!(edge_map.contains_key("host-74:da:88:aa:bb:02->host-c8:a7:76:aa:bb:03"));

        // 5. Offline ghost hidden in only_online mode
        assert!(!node_by_id.contains_key("host-de:ad:be:ef:00:01"));

        // 6. Zero horizontal overlaps at the same Y level (dx >= 150)
        for i in 0..g.nodes.len() {
            for j in (i + 1)..g.nodes.len() {
                let (a, b) = (&g.nodes[i], &g.nodes[j]);
                if a.y == b.y {
                    let dx = (a.x - b.x).abs();
                    assert!(
                        dx >= 150,
                        "overlap between {} ({},{}) and {} ({},{}) with dx={}",
                        a.id,
                        a.x,
                        a.y,
                        b.id,
                        b.x,
                        b.y,
                        dx
                    );
                }
            }
        }

        // 7. hide_clients mode hides leaf clients while keeping switches and APs
        let infra = sc.build_topology_graph(TopologyOptions {
            only_online: true,
            hide_clients: true,
            vlan_filter: 0,
        });
        assert_eq!(infra.clients, 0);
        assert!(infra.switches >= 4);
        assert!(infra.access_points >= 2);
    }

    #[test]
    fn test_cross_platform_arp_and_route_parsers() {
        // Normalization of shortened macOS MACs
        assert_eq!(normalize_arp_mac("0:e2:69:5b:c0:be"), "00:e2:69:5b:c0:be");
        assert_eq!(normalize_arp_mac("0:a:B:1:2:f"), "00:0a:0b:01:02:0f");
        assert_eq!(normalize_arp_mac("(incomplete)"), "");

        // Parser /proc/net/arp (Linux)
        let linux_arp = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.0.1      0x1         0x2         00:e2:69:5b:c0:be     *        eth0
192.168.0.99     0x1         0x0         00:00:00:00:00:00     *        eth0
";
        let parsed_linux = parse_proc_arp(linux_arp);
        assert_eq!(parsed_linux.len(), 1);
        assert_eq!(
            parsed_linux.get("192.168.0.1").map(String::as_str),
            Some("00:e2:69:5b:c0:be")
        );

        // Parser arp -an (macOS)
        let macos_arp = "\
? (192.168.0.1) at 0:e2:69:5b:c0:be on en0 ifscope [ethernet]
? (192.168.0.65) at 8c:ed:e1:12:94:bd on en0 ifscope [ethernet]
? (192.168.0.99) at (incomplete) on en0 ifscope [ethernet]
? (192.168.0.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
";
        let parsed_macos = parse_macos_arp(macos_arp);
        assert_eq!(parsed_macos.len(), 2);
        assert_eq!(
            parsed_macos.get("192.168.0.1").map(String::as_str),
            Some("00:e2:69:5b:c0:be")
        );
        assert_eq!(
            parsed_macos.get("192.168.0.65").map(String::as_str),
            Some("8c:ed:e1:12:94:bd")
        );

        // Linux and macOS route parsers
        let linux_route = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask
enp3s0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000
";
        assert_eq!(
            parse_linux_default_route(linux_route),
            ("192.168.0.1".to_string(), "enp3s0".to_string())
        );

        let macos_route = "\
   route to: default
destination: default
    gateway: 192.168.0.1
  interface: en0
";
        assert_eq!(
            parse_macos_default_route(macos_route),
            ("192.168.0.1".to_string(), "en0".to_string())
        );

        let macos_ifconfig = "\
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether a:bc:12:3:45:6
\tinet 192.168.0.50 netmask 0xffffff00 broadcast 192.168.0.255
en1: flags=8863<UP,BROADCAST> mtu 1500
\tether 11:22:33:44:55:66
";
        assert_eq!(
            parse_macos_ifconfig_mac(macos_ifconfig, "192.168.0.50"),
            "0a:bc:12:03:45:06"
        );
    }

    #[test]
    fn test_expand_cidr_and_dns_ptr_codec() {
        let ips = expand_cidr("192.168.0.65/24", 254).expect("expand /24");
        assert_eq!(ips.len(), 254);
        assert_eq!(ips.first().copied(), Some(Ipv4Addr::new(192, 168, 0, 1)));
        assert_eq!(ips.last().copied(), Some(Ipv4Addr::new(192, 168, 0, 254)));

        // Verify PTR query building and compressed response decoding
        let q = build_ptr_query(Ipv4Addr::new(192, 168, 0, 1), 0x1234);
        let mut resp = q.clone();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, RCODE=0
        resp[7] = 0x01; // ANCOUNT=1
        // PTR response: pointer to QNAME (offset 12) + PTR + IN + TTL + RDATA("router.lan.")
        let rdata = [6, b'r', b'o', b'u', b't', b'e', b'r', 3, b'l', b'a', b'n', 0];
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x0C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C]);
        resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        resp.extend_from_slice(&rdata);
        assert_eq!(
            parse_ptr_response(&resp, 0x1234),
            Some("router.lan".to_string())
        );
    }

    #[test]
    fn test_resolve_scan_targets_multi_vlan_and_wan_exclusion() {
        let vlans = vec![
            NetworkVLAN {
                id: 1,
                vlan_id: 1,
                name: "Default".into(),
                subnet: "192.168.0.0/24".into(),
                color: "#006FFF".into(),
                is_default: true,
                description: "Primary LAN".into(),
            },
            NetworkVLAN {
                id: 2,
                vlan_id: 4,
                name: "Guest Network".into(),
                subnet: "192.168.4.0/24".into(),
                color: "#00C48C".into(),
                is_default: false,
                description: "Guest and IoT Tado".into(),
            },
            NetworkVLAN {
                id: 3,
                vlan_id: 99,
                name: "WAN EOLO Network".into(),
                subnet: "192.168.99.2/24".into(),
                color: "#EF4444".into(),
                is_default: false,
                description: "Secondary Eolo Gateway".into(),
            },
        ];

        // Automatic mode: includes local VLAN 1 + remote VLAN 4, excludes VLAN 99 WAN EOLO
        let auto = resolve_scan_targets("", "192.168.0.0/24", &vlans);
        assert_eq!(auto.len(), 2);
        assert_eq!(
            auto[0],
            ScanTarget {
                cidr: "192.168.0.0/24".into(),
                vlan_id: 1,
                is_local: true,
            }
        );
        assert_eq!(
            auto[1],
            ScanTarget {
                cidr: "192.168.4.0/24".into(),
                vlan_id: 4,
                is_local: false,
            }
        );

        // Comma-separated multi-subnet override mode (backward-compatible with single CIDR)
        let custom = resolve_scan_targets("192.168.0.0/24, 192.168.4.0/24", "192.168.0.0/24", &vlans);
        assert_eq!(custom.len(), 2);
        assert!(custom[0].is_local);
        assert_eq!(custom[1].vlan_id, 4);
        assert!(!custom[1].is_local);
    }

    #[test]
    fn test_correlate_remote_l3_mac_and_vlan_filter_topology() {
        let st = Store::open(":memory:").expect("in-memory store");
        let flex8 = "8c:ed:e1:12:94:bd";
        st.upsert_device(&Device {
            mac: flex8.into(),
            name: "USW-Flex-2.5G-8".into(),
            model: "USWED36".into(),
            ip: "192.168.0.65".into(),
            state: "connected".into(),
            ..Default::default()
        })
        .unwrap();
        let _ = st.update_port_telemetry(
            flex8,
            &Port {
                port_idx: 3,
                link_up: true,
                link_speed_mbps: 100,
                ..Default::default()
            },
        );
        let _ = st.update_port_telemetry(
            flex8,
            &Port {
                port_idx: 5,
                link_up: true,
                link_speed_mbps: 2500,
                ..Default::default()
            },
        );
        let _ = st.update_port_telemetry(
            flex8,
            &Port {
                port_idx: 9,
                link_up: true,
                link_speed_mbps: 2500,
                is_uplink: true,
                ..Default::default()
            },
        );

        let existing = vec![
            // Tado on VLAN 4 discovered via switch FDB (no local ARP IP)
            LANHost {
                mac: "ec:e5:12:00:00:04".into(),
                ip: String::new(),
                online: true,
                switch_mac: flex8.into(),
                switch_port: 3,
                vlan_id: 4,
                ..Default::default()
            },
            // Already-known host with IP
            LANHost {
                mac: "18:69:45:51:f9:28".into(),
                ip: "192.168.0.15".into(),
                hostname: "sisco".into(),
                online: true,
                switch_mac: flex8.into(),
                switch_port: 5,
                vlan_id: 1,
                ..Default::default()
            },
        ];

        // 1-to-1 FDB VLAN 4 -> matches IP 192.168.4.12 to Tado's real MAC
        assert_eq!(
            correlate_remote_l3_mac("192.168.4.12", 4, &existing, 1),
            "ec:e5:12:00:00:04"
        );
        // Host with known IP -> reuses real MAC
        assert_eq!(
            correlate_remote_l3_mac("192.168.0.15", 1, &existing, 1),
            "18:69:45:51:f9:28"
        );
        // Multiple unmatched remote hosts -> synthetic l3:IP key
        assert_eq!(
            correlate_remote_l3_mac("192.168.4.20", 4, &existing, 2),
            "l3:192.168.4.20"
        );

        // Verify build_topology_graph with VLAN 4 filter and VLAN 1 ghost protection
        st.upsert_lan_host(&LANHost {
            mac: "00:e2:69:5b:c0:be".into(),
            ip: "192.168.0.1".into(),
            hostname: "router.lan".into(),
            device_type: "gateway".into(),
            is_gateway: true,
            online: true,
            switch_mac: flex8.into(),
            switch_port: 9,
            vlan_id: 1,
            ..Default::default()
        })
        .unwrap();
        for h in &existing {
            st.upsert_lan_host(h).unwrap();
        }
        // MAC-only VLAN 1 ghost without IP (must remain hidden!)
        st.upsert_lan_host(&LANHost {
            mac: "de:ad:be:ef:00:01".into(),
            online: true,
            switch_mac: flex8.into(),
            switch_port: 5,
            vlan_id: 1,
            ..Default::default()
        })
        .unwrap();

        let sc = NetScanner::new(st);
        let g_all = sc.build_topology_graph(TopologyOptions {
            only_online: true,
            hide_clients: false,
            vlan_filter: 0,
        });
        assert!(
            g_all.nodes.iter().any(|n| n.mac == "ec:e5:12:00:00:04" && n.vlan_id == 4),
            "FDB host on VLAN 4 must appear even without a local ARP IP"
        );
        assert!(
            !g_all.nodes.iter().any(|n| n.mac == "de:ad:be:ef:00:01"),
            "MAC-only ghost on VLAN 1 must remain hidden"
        );

        let g_v4 = sc.build_topology_graph(TopologyOptions {
            only_online: true,
            hide_clients: false,
            vlan_filter: 4,
        });
        assert_eq!(g_v4.vlan_filter, 4);
        assert!(g_v4.nodes.iter().any(|n| n.mac == "ec:e5:12:00:00:04"));
        assert!(!g_v4.nodes.iter().any(|n| n.mac == "18:69:45:51:f9:28"));
    }
}
