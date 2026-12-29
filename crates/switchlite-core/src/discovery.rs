//! Passive listener and active probe for Ubiquiti L2 Discovery on UDP 10001.

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use anyhow::Result;
use chrono::Utc;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{timeout_at, Instant};
use tracing::{info, warn};

use crate::models::{normalize_mac, normalize_model, Device};
use crate::store::Store;

/// Standard UDP port for the Ubiquiti L2 Discovery protocol.
pub const UBNT_DISCOVERY_PORT: u16 = 10001;

// TLV field types used in Ubiquiti L2 Discovery v1/v2 packets.
const TLV_MAC: u8 = 0x01;
const TLV_MAC_IP: u8 = 0x02;
const TLV_FIRMWARE: u8 = 0x03;
const TLV_UPTIME: u8 = 0x0A;
const TLV_HOSTNAME: u8 = 0x0B;
const TLV_PLATFORM: u8 = 0x0C;
const TLV_MODEL_ALT: u8 = 0x14;
const TLV_MODEL: u8 = 0x15;

/// Metadata extracted from a Ubiquiti L2 Discovery packet.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscoveredDevice {
    pub mac: String,
    pub ip: String,
    pub hostname: String,
    pub model: String,
    pub firmware: String,
    pub uptime: i64,
}

/// UDP listener for Ubiquiti L2 Discovery packets that updates the store.
#[derive(Clone, Debug)]
pub struct DiscoveryListener {
    store: Store,
}

impl DiscoveryListener {
    /// Creates a listener backed by the SQLite store.
    pub fn new(store: Store) -> Self {
        Self { store }
    }

    /// Binds UDP `:10001` (with `SO_REUSEADDR`/`SO_BROADCAST`) and spawns the listening task
    /// with clean shutdown via `cancel`.
    pub fn start(&self, mut cancel: watch::Receiver<bool>) -> Result<JoinHandle<()>> {
        let socket = match bind_udp_socket(UBNT_DISCOVERY_PORT, true) {
            Ok(sock) => sock,
            Err(err) => {
                // Non-fatal if another controller (e.g., UniFi OS) already holds UDP 10001
                warn!(
                    "[discovery] UDP :{} unavailable (likely in use by a local UniFi OS instance): {}",
                    UBNT_DISCOVERY_PORT, err
                );
                return Err(err);
            }
        };

        info!(
            "[discovery] Listening for Ubiquiti L2 discovery on UDP :{}",
            UBNT_DISCOVERY_PORT
        );

        let listener = self.clone();
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                if *cancel.borrow() {
                    break;
                }
                tokio::select! {
                    changed = cancel.changed() => {
                        if changed.is_err() || *cancel.borrow() {
                            break;
                        }
                    }
                    recv = socket.recv_from(&mut buf) => {
                        let Ok((n, src)) = recv else {
                            continue;
                        };
                        if let Some(dev) = parse_tlv(&buf[..n], &src.ip().to_string()) {
                            listener.record_discovered(&dev);
                        }
                    }
                }
            }
        });

        Ok(handle)
    }

    /// Sends Ubiquiti L2 Discovery v1/v2 broadcast probes from an ephemeral UDP port and collects replies
    /// until `timeout` (works even if UDP 10001 is occupied by another controller).
    pub async fn probe_once(&self, timeout: Duration) -> Result<usize> {
        let socket = bind_udp_socket(0, false)?;
        let dst = SocketAddrV4::new(Ipv4Addr::BROADCAST, UBNT_DISCOVERY_PORT);

        // Send both Discovery v1 and v2 probes
        let probes: [&[u8]; 2] = [&[0x01, 0x00, 0x00, 0x00], &[0x02, 0x08, 0x00, 0x00]];
        for probe in probes {
            let _ = socket.send_to(probe, dst).await;
        }

        let deadline = Instant::now() + timeout;
        let mut found: HashSet<String> = HashSet::new();
        let mut buf = [0u8; 2048];

        loop {
            match timeout_at(deadline, socket.recv_from(&mut buf)).await {
                Ok(Ok((n, src))) => {
                    if let Some(dev) = parse_tlv(&buf[..n], &src.ip().to_string()) {
                        let mac = normalize_mac(&dev.mac);
                        if !mac.is_empty() && found.insert(mac) {
                            self.record_discovered(&dev);
                        }
                    }
                }
                Ok(Err(_)) | Err(_) => break,
            }
        }

        Ok(found.len())
    }

    /// Records a discovered switch without downgrading already connected or adopting devices.
    fn record_discovered(&self, d: &DiscoveredDevice) {
        let mac = normalize_mac(&d.mac);
        if mac.is_empty() {
            return;
        }
        if let Ok(Some(existing)) = self.store.get_device(&mac) {
            // Do not downgrade a device that is already connected, provisioning, adopting, or upgrading OTA
            if matches!(
                existing.state.as_str(),
                "connected" | "provisioning" | "adopting" | "upgrading"
            ) {
                return;
            }
        }

        let model = if d.model.is_empty() {
            "USW-Flex-2.5G-5"
        } else {
            d.model.as_str()
        };
        let spec = normalize_model(model);
        let name = if d.hostname.is_empty() {
            let suffix = if mac.len() >= 5 {
                &mac[mac.len() - 5..]
            } else {
                &mac
            };
            format!("{} ({suffix})", spec.short_name)
        } else {
            d.hostname.clone()
        };

        let _ = self.store.upsert_device(&Device {
            mac: mac.clone(),
            name,
            model: spec.code.clone(),
            platform: spec.platform.clone(),
            display_model: spec.display_name.clone(),
            ip: d.ip.clone(),
            version: d.firmware.clone(),
            state: "discovered".into(),
            uptime: d.uptime,
            led_enabled: true,
            last_seen: Utc::now(),
            ..Default::default()
        });

        self.store.add_event(
            "info",
            "discovery",
            &mac,
            &format!(
                "Discovered via L2 Discovery: {} ({}) @ {}",
                spec.display_name, mac, d.ip
            ),
        );
    }
}

/// Creates and binds an async IPv4 UDP socket with `SO_BROADCAST` and optional `SO_REUSEADDR`.
fn bind_udp_socket(port: u16, reuse_addr: bool) -> Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    if reuse_addr {
        sock.set_reuse_address(true)?;
    }
    sock.set_broadcast(true)?;
    sock.set_nonblocking(true)?;

    let addr = SockAddr::from(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port));
    sock.bind(&addr)?;

    let std_sock: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_sock)?)
}

/// Decodes the TLV payload of a Ubiquiti L2 Discovery v1/v2 packet.
pub fn parse_tlv(data: &[u8], fallback_ip: &str) -> Option<DiscoveredDevice> {
    if data.len() < 4 {
        return None;
    }
    let ver = data[0];
    if ver != 0x01 && ver != 0x02 {
        return None;
    }
    // Ignore 4-byte empty probe echoes
    if data.len() == 4 {
        return None;
    }

    let mut dev = DiscoveredDevice {
        ip: fallback_ip.to_string(),
        ..Default::default()
    };

    let mut offset = 4;
    while offset + 3 <= data.len() {
        let t = data[offset];
        let length = u16::from_be_bytes([data[offset + 1], data[offset + 2]]) as usize;
        offset += 3;
        if offset + length > data.len() {
            break;
        }
        let val = &data[offset..offset + length];
        offset += length;

        match t {
            TLV_MAC => {
                if val.len() == 6 {
                    dev.mac = format_mac(val);
                }
            }
            TLV_MAC_IP => {
                if val.len() == 10 {
                    if dev.mac.is_empty() {
                        dev.mac = format_mac(&val[..6]);
                    }
                    dev.ip = Ipv4Addr::new(val[6], val[7], val[8], val[9]).to_string();
                }
            }
            TLV_FIRMWARE => {
                dev.firmware = String::from_utf8_lossy(val).into_owned();
            }
            TLV_UPTIME => {
                if val.len() == 4 {
                    dev.uptime = u32::from_be_bytes([val[0], val[1], val[2], val[3]]) as i64;
                }
            }
            TLV_HOSTNAME => {
                dev.hostname = String::from_utf8_lossy(val).into_owned();
            }
            TLV_PLATFORM => {
                if dev.model.is_empty() {
                    dev.model = String::from_utf8_lossy(val).into_owned();
                }
            }
            TLV_MODEL | TLV_MODEL_ALT => {
                dev.model = String::from_utf8_lossy(val).into_owned();
            }
            _ => {}
        }
    }

    if dev.mac.is_empty() {
        None
    } else {
        Some(dev)
    }
}

/// Formats 6 MAC bytes as a lowercase colon-separated string.
fn format_mac(bytes: &[u8]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_tlv(buf: &mut Vec<u8>, t: u8, val: &[u8]) {
        buf.push(t);
        buf.extend_from_slice(&(val.len() as u16).to_be_bytes());
        buf.extend_from_slice(val);
    }

    #[test]
    fn parse_tlv_decodes_v2_packet() {
        let mut pkt = vec![0x02, 0x06, 0x00, 0x00];
        push_tlv(&mut pkt, TLV_MAC, &[0x74, 0xac, 0xb9, 0x11, 0x22, 0x33]);
        push_tlv(
            &mut pkt,
            TLV_MAC_IP,
            &[0x74, 0xac, 0xb9, 0x11, 0x22, 0x33, 192, 168, 0, 50],
        );
        push_tlv(&mut pkt, TLV_FIRMWARE, b"2.1.8.971");
        push_tlv(&mut pkt, TLV_UPTIME, &3600u32.to_be_bytes());
        push_tlv(&mut pkt, TLV_HOSTNAME, b"Switch-Studio");
        push_tlv(&mut pkt, TLV_PLATFORM, b"USWED36");
        push_tlv(&mut pkt, TLV_MODEL, b"USW-Flex-2.5G-8");

        let dev = parse_tlv(&pkt, "10.0.0.1").expect("valid packet");
        assert_eq!(dev.mac, "74:ac:b9:11:22:33");
        assert_eq!(dev.ip, "192.168.0.50");
        assert_eq!(dev.firmware, "2.1.8.971");
        assert_eq!(dev.uptime, 3600);
        assert_eq!(dev.hostname, "Switch-Studio");
        assert_eq!(dev.model, "USW-Flex-2.5G-8");
    }

    #[test]
    fn parse_tlv_ignores_echo_and_invalid_packets() {
        assert!(parse_tlv(&[0x01, 0x00, 0x00, 0x00], "192.168.0.1").is_none());
        assert!(parse_tlv(&[0x02, 0x08, 0x00, 0x00], "192.168.0.1").is_none());
        assert!(parse_tlv(&[0x03, 0x00, 0x00, 0x00, 0x01], "192.168.0.1").is_none());
        assert!(parse_tlv(&[0x01, 0x00], "192.168.0.1").is_none());
    }

    #[test]
    fn record_discovered_does_not_degrade_connected_switch() {
        let store = Store::open(":memory:").expect("in-memory store");
        let listener = DiscoveryListener::new(store.clone());

        let mac = "74:ac:b9:aa:bb:cc";
        store
            .upsert_device(&Device {
                mac: mac.into(),
                name: "Main Switch".into(),
                model: "USWED37".into(),
                state: "connected".into(),
                ..Default::default()
            })
            .expect("upsert");

        listener.record_discovered(&DiscoveredDevice {
            mac: mac.into(),
            ip: "192.168.0.99".into(),
            hostname: "Other".into(),
            model: "USWED35".into(),
            firmware: "2.0.0".into(),
            uptime: 10,
        });

        let dev = store.get_device(mac).unwrap().unwrap();
        assert_eq!(dev.state, "connected");
        assert_eq!(dev.name, "Main Switch");
    }

    #[test]
    fn record_discovered_does_not_degrade_upgrading_switch() {
        let store = Store::open(":memory:").expect("in-memory store");
        let listener = DiscoveryListener::new(store.clone());

        let mac = "8c:ed:e1:12:94:bd";
        store
            .upsert_device(&Device {
                mac: mac.into(),
                name: "USW-Flex-2.5G-8".into(),
                model: "USWED36".into(),
                version: "2.1.8.971".into(),
                state: "upgrading".into(),
                ..Default::default()
            })
            .expect("upsert");

        // L2 Discovery broadcast emitted by the switch on post-OTA reboot
        listener.record_discovered(&DiscoveredDevice {
            mac: mac.into(),
            ip: "192.168.0.3".into(),
            hostname: "USW-Flex-2.5G-8".into(),
            model: "USWED36".into(),
            firmware: "7.4.12.1073".into(),
            uptime: 12,
        });

        let dev = store.get_device(mac).unwrap().unwrap();
        assert_eq!(dev.state, "upgrading");
    }
}
