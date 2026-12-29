//! SQLite persistence layer for SwitchLite (compatible with databases migrated from previous versions).

use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use rand::RngCore;
use rusqlite::{params, types::ValueRef, Connection, OptionalExtension, Row};
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::models::{
    normalize_mac, normalize_model, AppSettings, BackupRestoreSummary, ConfigBackup, Device,
    DeviceCommand, EventLog, FirmwareRelease, InformCapture, LANHost, NetworkVLAN, Port,
    PortBackup, Session, SwitchBackup, SwitchModelSpec, UpgradeProgress, User, VlanBackup,
    CONFIG_BACKUP_FORMAT, CONFIG_BACKUP_SCHEMA_VERSION,
};
use crate::version;

/// Maximum number of user sessions retained in the database.
pub const MAX_SESSIONS: usize = 20;

/// Maximum number of Inform captures retained in the database.
pub const MAX_CAPTURES: usize = 250;

/// Maximum number of events retained in the database.
pub const MAX_EVENTS: usize = 300;

/// Errors returned by the SQLite store.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("record not found")]
    NotFound,
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    InvalidInput(String),
    #[error("database lock poisoned")]
    LockPoisoned,
}

/// Result type alias for the SQLite store.
pub type Result<T> = std::result::Result<T, StoreError>;

/// Specifies a cleanup of stale host links on an uplink port.
#[derive(Debug, Clone)]
pub struct UplinkClear {
    pub port_idx: i32,
    pub keep_gateway_mac: String,
}

/// Records a host MAC address observed on a switch port while processing an Inform packet.
#[derive(Debug, Clone)]
pub struct HostPortLink {
    pub host_mac: String,
    pub port_idx: i32,
    pub only_if_unset: bool,
    pub vlan_id: i32,
}

/// Internal tracking stage of an OTA firmware upgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpgradeStage {
    Queued,
    Delivering,
    Completed,
}

/// In-memory record used to strictly monotonically estimate OTA upgrade progress.
#[derive(Debug, Clone)]
struct UpgradeRecord {
    old_version: String,
    target_version: String,
    stage: UpgradeStage,
    started_at: DateTime<Utc>,
    delivering_at: Option<DateTime<Utc>>,
    completed_at: Option<DateTime<Utc>>,
    estimated_secs: i64,
    local_downloaded: bool,
    entered_rebooting: bool,
    max_percent: u8,
}

/// Thread-safe manager for SQLite persistence and in-memory OTA tracking.
#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
    upgrades: Arc<Mutex<HashMap<String, UpgradeRecord>>>,
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Store").finish_non_exhaustive()
    }
}

/// Columns selected in read queries against the `devices` table.
const DEVICE_SELECT_COLS: &str = "
    mac, name, model, platform, display_model, ip, version, state, auth_key, cfg_version, expected_cfg_version,
    inform_url, uptime, cpu_pct, mem_pct, temperature_c, power_input, poe_budget_w, poe_draw_w,
    led_enabled, locating,
    management_vlan, jumbo_frames, mtu, stp_status, stp_version, stp_priority, combo_prefer,
    ip_mode, static_ip, static_netmask, static_gateway, static_dns1,
    latest_version, firmware_url, firmware_md5,
    last_seen, adopted_at, created_at
";

/// Columns selected in read queries against the `ports` table.
const PORT_SELECT_COLS: &str = "
    device_mac, port_idx, name, media, enabled, op_mode, mirror_src_port,
    native_vlan_id, tagged_vlan_mode, tagged_vlans, excluded_vlans,
    speed_mode, poe_mode, port_isolation, flow_ctrl, stp_port_mode,
    egress_limit_kbps, storm_ctrl, storm_bcast, storm_mcast, storm_ucast, lldp_med,
    link_up, link_speed_mbps, full_duplex, is_uplink, stp_state,
    rx_bytes, tx_bytes, rx_packets, tx_packets, rx_rate_bps, tx_rate_bps,
    rx_errors, tx_errors, rx_dropped, tx_dropped,
    poe_active, poe_power_w, poe_voltage_v, sfp_found, sfp_vendor, peer_label, last_connected_mac,
    stp_edge_mode, stp_bpdu_guard, loop_protect
";

/// Query to update live telemetry for a switch port.
const PORT_TELEMETRY_UPDATE_SQL: &str = "
-- Update link state, traffic counters, PoE, SFP, and detected peer on a port
UPDATE ports SET
    media = COALESCE(NULLIF(?1, ''), media),
    link_up = ?2, link_speed_mbps = ?3, full_duplex = ?4, is_uplink = ?5, stp_state = ?6,
    rx_bytes = ?7, tx_bytes = ?8, rx_packets = ?9, tx_packets = ?10,
    rx_rate_bps = ?11, tx_rate_bps = ?12, rx_errors = ?13, tx_errors = ?14, rx_dropped = ?15, tx_dropped = ?16,
    poe_active = ?17, poe_power_w = ?18, poe_voltage_v = ?19, sfp_found = ?20, sfp_vendor = ?21,
    peer_label = COALESCE(NULLIF(?22, ''), peer_label),
    last_connected_mac = COALESCE(NULLIF(?23, ''), last_connected_mac)
WHERE device_mac = ?24 AND port_idx = ?25";

/// Generates a random hexadecimal string of length `2 * n_bytes` characters.
pub fn random_hex(n_bytes: usize) -> String {
    let mut buf = vec![0u8; n_bytes];
    rand::rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Flexibly parses timestamps in RFC3339, Go format (`2026-12-20 08:02:12.123 +0000 UTC`),
/// or SQLite format (`2026-12-20 08:02:12`).
pub fn parse_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }

    // RFC3339 / RFC3339Nano
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }

    // Go format: "2026-12-20 08:02:12.123456789 +0000 UTC" (with optional "m=+..." suffix)
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() >= 3 && (parts[2].starts_with('+') || parts[2].starts_with('-')) {
        let joined = format!("{} {} {}", parts[0], parts[1], parts[2]);
        for fmt in [
            "%Y-%m-%d %H:%M:%S%.f %z",
            "%Y-%m-%d %H:%M:%S %z",
            "%Y-%m-%d %H:%M:%S%.f %:z",
            "%Y-%m-%d %H:%M:%S %:z",
        ] {
            if let Ok(dt) = DateTime::parse_from_str(&joined, fmt) {
                return Some(dt.with_timezone(&Utc));
            }
        }
    }

    // Space-separated with attached offset (e.g., "2026-12-20 08:02:12+00:00")
    for fmt in [
        "%Y-%m-%d %H:%M:%S%.f%:z",
        "%Y-%m-%d %H:%M:%S%:z",
        "%Y-%m-%d %H:%M:%S%.f%z",
        "%Y-%m-%d %H:%M:%S%z",
    ] {
        if let Ok(dt) = DateTime::parse_from_str(s, fmt) {
            return Some(dt.with_timezone(&Utc));
        }
    }

    // Naive UTC SQLite format or with trailing Z
    let cleaned = s.strip_suffix('Z').unwrap_or(s);
    for fmt in [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
    ] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(cleaned, fmt) {
            return Some(ndt.and_utc());
        }
    }

    // Unix epoch formatted as a numeric string
    if let Ok(secs) = s.parse::<i64>() {
        return DateTime::<Utc>::from_timestamp(secs, 0);
    }

    None
}

/// Formats a UTC timestamp in a sortable format compatible with SQLite and Go.
fn format_ts(dt: DateTime<Utc>) -> String {
    dt.format("%Y-%m-%d %H:%M:%S%.9f").to_string()
}

fn read_ts(row: &Row<'_>, idx: usize) -> rusqlite::Result<DateTime<Utc>> {
    match row.get_ref(idx)? {
        ValueRef::Null => Ok(DateTime::<Utc>::UNIX_EPOCH),
        ValueRef::Integer(secs) => {
            Ok(DateTime::<Utc>::from_timestamp(secs, 0).unwrap_or(DateTime::<Utc>::UNIX_EPOCH))
        }
        ValueRef::Real(secs) => Ok(DateTime::<Utc>::from_timestamp(secs as i64, 0)
            .unwrap_or(DateTime::<Utc>::UNIX_EPOCH)),
        ValueRef::Text(bytes) => {
            let s = std::str::from_utf8(bytes).unwrap_or("");
            Ok(parse_timestamp(s).unwrap_or(DateTime::<Utc>::UNIX_EPOCH))
        }
        ValueRef::Blob(_) => Ok(DateTime::<Utc>::UNIX_EPOCH),
    }
}

fn read_opt_ts(row: &Row<'_>, idx: usize) -> rusqlite::Result<Option<DateTime<Utc>>> {
    match row.get_ref(idx)? {
        ValueRef::Null => Ok(None),
        ValueRef::Integer(secs) => Ok(DateTime::<Utc>::from_timestamp(secs, 0)),
        ValueRef::Real(secs) => Ok(DateTime::<Utc>::from_timestamp(secs as i64, 0)),
        ValueRef::Text(bytes) => {
            let s = std::str::from_utf8(bytes).unwrap_or("").trim();
            if s.is_empty() {
                Ok(None)
            } else {
                Ok(parse_timestamp(s))
            }
        }
        ValueRef::Blob(_) => Ok(None),
    }
}

fn bool_int(b: bool) -> i32 {
    if b { 1 } else { 0 }
}

fn bool_str(b: bool) -> &'static str {
    if b { "true" } else { "false" }
}

impl Store {
    /// Opens or creates the SQLite database, configures PRAGMAs, and runs migrations.
    pub fn open(path: &str) -> Result<Self> {
        let conn = if path == ":memory:" {
            Connection::open_in_memory()?
        } else {
            if let Some(parent) = Path::new(path).parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            Connection::open(path)?
        };

        // Query: configure WAL mode, FK constraints, busy timeout, and synchronization
        conn.execute_batch(
            "
            -- Configure operational SQLite PRAGMAs
            PRAGMA journal_mode=WAL;
            PRAGMA foreign_keys=ON;
            PRAGMA busy_timeout=5000;
            PRAGMA synchronous=NORMAL;
            ",
        )?;

        Self::migrate(&conn)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            upgrades: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Generates a random hexadecimal string of length `2 * n_bytes` characters.
    pub fn random_hex(n_bytes: usize) -> String {
        random_hex(n_bytes)
    }

    fn lock(&self) -> Result<MutexGuard<'_, Connection>> {
        self.conn.lock().map_err(|_| StoreError::LockPoisoned)
    }

    /// Initializes schema, indexes, idempotent migrations, and default data.
    fn migrate(conn: &Connection) -> Result<()> {
        let schema = r#"
-- Users table for dashboard authentication
CREATE TABLE IF NOT EXISTS users (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	username TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL,
	role TEXT NOT NULL DEFAULT 'admin',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Active HTTP sessions table linked to users
CREATE TABLE IF NOT EXISTS sessions (
	token TEXT PRIMARY KEY,
	user_id INTEGER NOT NULL,
	expires_at DATETIME NOT NULL,
	last_used_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- Global key-value settings table
CREATE TABLE IF NOT EXISTS settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

-- Controller-managed VLANs table
CREATE TABLE IF NOT EXISTS vlans (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	vlan_id INTEGER NOT NULL UNIQUE,
	name TEXT NOT NULL,
	subnet TEXT NOT NULL DEFAULT '',
	color TEXT NOT NULL DEFAULT '#006FFF',
	is_default INTEGER NOT NULL DEFAULT 0,
	description TEXT NOT NULL DEFAULT ''
);

-- Managed devices/switches table with state, telemetry, and global configuration
CREATE TABLE IF NOT EXISTS devices (
	mac TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	model TEXT NOT NULL,
	platform TEXT NOT NULL DEFAULT '',
	display_model TEXT NOT NULL,
	ip TEXT NOT NULL DEFAULT '',
	version TEXT NOT NULL DEFAULT '',
	state TEXT NOT NULL DEFAULT 'discovered',
	auth_key TEXT NOT NULL DEFAULT '',
	cfg_version TEXT NOT NULL DEFAULT '',
	expected_cfg_version TEXT NOT NULL DEFAULT '',
	inform_url TEXT NOT NULL DEFAULT '',
	uptime INTEGER NOT NULL DEFAULT 0,
	cpu_pct REAL NOT NULL DEFAULT 0,
	mem_pct REAL NOT NULL DEFAULT 0,
	temperature_c REAL NOT NULL DEFAULT 0,
	power_input TEXT NOT NULL DEFAULT '',
	poe_budget_w REAL NOT NULL DEFAULT 0,
	poe_draw_w REAL NOT NULL DEFAULT 0,
	led_enabled INTEGER NOT NULL DEFAULT 1,
	locating INTEGER NOT NULL DEFAULT 0,
	management_vlan INTEGER NOT NULL DEFAULT 1,
	jumbo_frames INTEGER NOT NULL DEFAULT 0,
	mtu INTEGER NOT NULL DEFAULT 1500,
	stp_status INTEGER NOT NULL DEFAULT 1,
	stp_version TEXT NOT NULL DEFAULT 'rstp',
	stp_priority INTEGER NOT NULL DEFAULT 32768,
	combo_prefer TEXT NOT NULL DEFAULT 'auto',
	ip_mode TEXT NOT NULL DEFAULT 'dhcp',
	static_ip TEXT NOT NULL DEFAULT '',
	static_netmask TEXT NOT NULL DEFAULT '255.255.255.0',
	static_gateway TEXT NOT NULL DEFAULT '',
	static_dns1 TEXT NOT NULL DEFAULT '',
	latest_version TEXT NOT NULL DEFAULT '',
	firmware_url TEXT NOT NULL DEFAULT '',
	firmware_md5 TEXT NOT NULL DEFAULT '',
	last_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	adopted_at DATETIME,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Physical device ports table with configuration and telemetry
CREATE TABLE IF NOT EXISTS ports (
	device_mac TEXT NOT NULL,
	port_idx INTEGER NOT NULL,
	name TEXT NOT NULL DEFAULT '',
	media TEXT NOT NULL DEFAULT '2.5GbE',
	enabled INTEGER NOT NULL DEFAULT 1,
	op_mode TEXT NOT NULL DEFAULT 'switch',
	mirror_src_port INTEGER NOT NULL DEFAULT 0,
	native_vlan_id INTEGER NOT NULL DEFAULT 1,
	tagged_vlan_mode TEXT NOT NULL DEFAULT 'all',
	tagged_vlans TEXT NOT NULL DEFAULT '',
	excluded_vlans TEXT NOT NULL DEFAULT '',
	speed_mode TEXT NOT NULL DEFAULT 'auto',
	poe_mode TEXT NOT NULL DEFAULT 'none',
	port_isolation INTEGER NOT NULL DEFAULT 0,
	flow_ctrl INTEGER NOT NULL DEFAULT 0,
	stp_port_mode INTEGER NOT NULL DEFAULT 1,
	egress_limit_kbps INTEGER NOT NULL DEFAULT 0,
	storm_ctrl INTEGER NOT NULL DEFAULT 0,
	storm_bcast INTEGER NOT NULL DEFAULT 0,
	storm_mcast INTEGER NOT NULL DEFAULT 0,
	storm_ucast INTEGER NOT NULL DEFAULT 0,
	lldp_med INTEGER NOT NULL DEFAULT 1,
	link_up INTEGER NOT NULL DEFAULT 0,
	link_speed_mbps INTEGER NOT NULL DEFAULT 0,
	full_duplex INTEGER NOT NULL DEFAULT 1,
	is_uplink INTEGER NOT NULL DEFAULT 0,
	stp_state TEXT NOT NULL DEFAULT '',
	rx_bytes INTEGER NOT NULL DEFAULT 0,
	tx_bytes INTEGER NOT NULL DEFAULT 0,
	rx_packets INTEGER NOT NULL DEFAULT 0,
	tx_packets INTEGER NOT NULL DEFAULT 0,
	rx_rate_bps INTEGER NOT NULL DEFAULT 0,
	tx_rate_bps INTEGER NOT NULL DEFAULT 0,
	rx_errors INTEGER NOT NULL DEFAULT 0,
	tx_errors INTEGER NOT NULL DEFAULT 0,
	rx_dropped INTEGER NOT NULL DEFAULT 0,
	tx_dropped INTEGER NOT NULL DEFAULT 0,
	poe_active INTEGER NOT NULL DEFAULT 0,
	poe_power_w REAL NOT NULL DEFAULT 0,
	poe_voltage_v REAL NOT NULL DEFAULT 0,
	sfp_found INTEGER NOT NULL DEFAULT 0,
	sfp_vendor TEXT NOT NULL DEFAULT '',
	peer_label TEXT NOT NULL DEFAULT '',
	last_connected_mac TEXT NOT NULL DEFAULT '',
	stp_edge_mode TEXT NOT NULL DEFAULT 'auto',
	stp_bpdu_guard INTEGER NOT NULL DEFAULT 0,
	loop_protect INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (device_mac, port_idx),
	FOREIGN KEY (device_mac) REFERENCES devices(mac) ON DELETE CASCADE
);

-- Metadata table for locally uploaded firmware files
CREATE TABLE IF NOT EXISTS firmware_files (
	id TEXT PRIMARY KEY,
	platform TEXT NOT NULL,
	version TEXT NOT NULL,
	filename TEXT NOT NULL UNIQUE,
	md5 TEXT NOT NULL,
	sha256 TEXT NOT NULL DEFAULT '',
	file_size INTEGER NOT NULL DEFAULT 0,
	uploaded_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Discovered LAN hosts table and their switch port associations
CREATE TABLE IF NOT EXISTS lan_hosts (
	mac TEXT PRIMARY KEY,
	ip TEXT NOT NULL DEFAULT '',
	hostname TEXT NOT NULL DEFAULT '',
	custom_name TEXT NOT NULL DEFAULT '',
	vendor TEXT NOT NULL DEFAULT '',
	device_type TEXT NOT NULL DEFAULT 'unknown',
	open_ports TEXT NOT NULL DEFAULT '',
	latency_ms REAL NOT NULL DEFAULT 0,
	online INTEGER NOT NULL DEFAULT 0,
	is_gateway INTEGER NOT NULL DEFAULT 0,
	is_local_host INTEGER NOT NULL DEFAULT 0,
	switch_mac TEXT NOT NULL DEFAULT '',
	switch_port INTEGER NOT NULL DEFAULT 0,
	parent_mac TEXT NOT NULL DEFAULT '',
	vlan_id INTEGER NOT NULL DEFAULT 1,
	sources TEXT NOT NULL DEFAULT '',
	notes TEXT NOT NULL DEFAULT '',
	first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	last_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Pending device commands queue table
CREATE TABLE IF NOT EXISTS device_commands (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	device_mac TEXT NOT NULL,
	cmd TEXT NOT NULL,
	args_json TEXT NOT NULL DEFAULT '{}',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	FOREIGN KEY (device_mac) REFERENCES devices(mac) ON DELETE CASCADE
);

-- Inform packet capture log table (inspection/debugging)
CREATE TABLE IF NOT EXISTS inform_captures (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	mac TEXT NOT NULL DEFAULT '',
	source_ip TEXT NOT NULL DEFAULT '',
	direction TEXT NOT NULL,
	mode TEXT NOT NULL,
	flags INTEGER NOT NULL DEFAULT 0,
	encryption TEXT NOT NULL DEFAULT '',
	compression TEXT NOT NULL DEFAULT '',
	decrypted_ok INTEGER NOT NULL DEFAULT 0,
	raw_hex_header TEXT NOT NULL DEFAULT '',
	payload_json TEXT NOT NULL DEFAULT '',
	error_msg TEXT NOT NULL DEFAULT ''
);

-- System and device event log table
CREATE TABLE IF NOT EXISTS events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	level TEXT NOT NULL DEFAULT 'info',
	category TEXT NOT NULL DEFAULT 'system',
	device_mac TEXT NOT NULL DEFAULT '',
	message TEXT NOT NULL
);

-- Indexes to speed up reads on captures, events, LAN hosts, and commands
CREATE INDEX IF NOT EXISTS idx_captures_ts ON inform_captures(id DESC);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(id DESC);
CREATE INDEX IF NOT EXISTS idx_lan_hosts_switch ON lan_hosts(switch_mac, switch_port);
CREATE INDEX IF NOT EXISTS idx_commands_mac ON device_commands(device_mac, id);
"#;
        // Query: create all base schema tables and indexes
        conn.execute_batch(schema)?;

        // Idempotent migrations: add missing columns to legacy databases
        let alters = [
            // Additional columns for devices
            "ALTER TABLE devices ADD COLUMN platform TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE devices ADD COLUMN management_vlan INTEGER NOT NULL DEFAULT 1",
            "ALTER TABLE devices ADD COLUMN jumbo_frames INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE devices ADD COLUMN mtu INTEGER NOT NULL DEFAULT 1500",
            "ALTER TABLE devices ADD COLUMN stp_status INTEGER NOT NULL DEFAULT 1",
            "ALTER TABLE devices ADD COLUMN stp_version TEXT NOT NULL DEFAULT 'rstp'",
            "ALTER TABLE devices ADD COLUMN stp_priority INTEGER NOT NULL DEFAULT 32768",
            "ALTER TABLE devices ADD COLUMN combo_prefer TEXT NOT NULL DEFAULT 'auto'",
            "ALTER TABLE devices ADD COLUMN ip_mode TEXT NOT NULL DEFAULT 'dhcp'",
            "ALTER TABLE devices ADD COLUMN static_ip TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE devices ADD COLUMN static_netmask TEXT NOT NULL DEFAULT '255.255.255.0'",
            "ALTER TABLE devices ADD COLUMN static_gateway TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE devices ADD COLUMN static_dns1 TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE devices ADD COLUMN latest_version TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE devices ADD COLUMN firmware_url TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE devices ADD COLUMN firmware_md5 TEXT NOT NULL DEFAULT ''",
            // Additional columns for ports
            "ALTER TABLE ports ADD COLUMN op_mode TEXT NOT NULL DEFAULT 'switch'",
            "ALTER TABLE ports ADD COLUMN mirror_src_port INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE ports ADD COLUMN excluded_vlans TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE ports ADD COLUMN flow_ctrl INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE ports ADD COLUMN stp_port_mode INTEGER NOT NULL DEFAULT 1",
            "ALTER TABLE ports ADD COLUMN egress_limit_kbps INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE ports ADD COLUMN storm_ctrl INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE ports ADD COLUMN storm_bcast INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE ports ADD COLUMN storm_mcast INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE ports ADD COLUMN storm_ucast INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE ports ADD COLUMN stp_state TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE ports ADD COLUMN rx_packets INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE ports ADD COLUMN tx_packets INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE ports ADD COLUMN rx_dropped INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE ports ADD COLUMN tx_dropped INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE ports ADD COLUMN last_connected_mac TEXT NOT NULL DEFAULT ''",
            // STP/Loop Protection columns introduced with Flex 2.5G v7.4+ firmware
            "ALTER TABLE ports ADD COLUMN stp_edge_mode TEXT NOT NULL DEFAULT 'auto'",
            "ALTER TABLE ports ADD COLUMN stp_bpdu_guard INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE ports ADD COLUMN loop_protect INTEGER NOT NULL DEFAULT 0",
            // Additional column for lan_hosts
            "ALTER TABLE lan_hosts ADD COLUMN parent_mac TEXT NOT NULL DEFAULT ''",
            // Additional column for sessions
            "ALTER TABLE sessions ADD COLUMN last_used_at DATETIME NOT NULL DEFAULT '1970-01-01 00:00:00'",
        ];
        for stmt in alters {
            // Query: add legacy column if not already present
            let _ = conn.execute(stmt, []);
        }

        // Query: initialize last_used_at for sessions migrated from previous versions
        let _ = conn.execute(
            "UPDATE sessions SET last_used_at = CURRENT_TIMESTAMP WHERE last_used_at = '' OR last_used_at = '1970-01-01 00:00:00'",
            [],
        );

        // Query: insert default VLAN 1 only if absent
        conn.execute(
            "
            -- Insert VLAN 1 (Default) only if it does not already exist
            INSERT OR IGNORE INTO vlans (vlan_id, name, subnet, color, is_default, description)
            VALUES (1, 'Default', '192.168.0.0/24', '#006FFF', 1, 'Default native network (Management & LAN)')
            ",
            [],
        )?;

        let defaults = [
            ("site_name", "Default"),
            ("controller_inform_url", "http://unifi:8080/inform"),
            ("proxy_enabled", "false"),
            ("proxy_upstream_url", "http://127.0.0.1:8081/inform"),
            ("capture_enabled", "false"),
            ("discovery_enabled", "true"),
            ("default_led_enabled", "true"),
            ("scan_cidr", ""),
        ];
        for (k, v) in defaults {
            // Query: insert a single default setting without overwriting existing values
            conn.execute(
                "INSERT OR IGNORE INTO settings (key, value) VALUES (?1, ?2)",
                params![k, v],
            )?;
        }

        // Query: checkpoint and truncate the WAL file on startup
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        Ok(())
    }

    // --- Users & Sessions ---

    /// Returns the total number of registered users.
    pub fn user_count(&self) -> Result<i64> {
        let conn = self.lock()?;
        // Query: count the total number of registered users
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
        Ok(n)
    }

    /// Creates a new local user and returns the created record.
    pub fn create_user(&self, username: &str, password_hash: &str, role: &str) -> Result<User> {
        let conn = self.lock()?;
        let role = if role.is_empty() { "admin" } else { role };
        let trimmed_user = username.trim();
        // Query: insert a new user with username, password hash, and role
        conn.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?1, ?2, ?3)",
            params![trimmed_user, password_hash, role],
        )?;
        let id = conn.last_insert_rowid();
        Ok(User {
            id,
            username: trimmed_user.to_string(),
            password_hash: password_hash.to_string(),
            role: role.to_string(),
            created_at: Utc::now(),
        })
    }

    /// Retrieves a user by username.
    pub fn get_user_by_username(&self, username: &str) -> Result<Option<User>> {
        let conn = self.lock()?;
        // Query: retrieve a user by username
        let user = conn
            .query_row(
                "SELECT id, username, password_hash, role, created_at FROM users WHERE username = ?1",
                params![username.trim()],
                |r| {
                    Ok(User {
                        id: r.get(0)?,
                        username: r.get(1)?,
                        password_hash: r.get(2)?,
                        role: r.get(3)?,
                        created_at: read_ts(r, 4)?,
                    })
                },
            )
            .optional()?;
        Ok(user)
    }

    /// Updates a user's password hash.
    pub fn update_user_password(&self, user_id: i64, password_hash: &str) -> Result<()> {
        let conn = self.lock()?;
        // Query: update a user's password hash
        conn.execute(
            "UPDATE users SET password_hash = ?1 WHERE id = ?2",
            params![password_hash, user_id],
        )?;
        Ok(())
    }

    /// Creates a new session, retaining at most `MAX_SESSIONS` (20) recent sessions.
    pub fn create_session(&self, user_id: i64, ttl: Duration) -> Result<String> {
        let conn = self.lock()?;
        let token = random_hex(32);
        let now = Utc::now();
        let expires = now + ttl;
        let now_str = format_ts(now);
        let exp_str = format_ts(expires);

        // Query: record a new user session with an expiration timestamp
        conn.execute(
            "INSERT INTO sessions (token, user_id, expires_at, last_used_at) VALUES (?1, ?2, ?3, ?4)",
            params![token, user_id, exp_str, now_str],
        )?;
        // Query: retain at most MAX_SESSIONS (20) sessions by deleting the oldest ones
        let _ = conn.execute(
            "DELETE FROM sessions WHERE token NOT IN (SELECT token FROM sessions ORDER BY last_used_at DESC LIMIT ?1)",
            params![MAX_SESSIONS as i64],
        );
        Ok(token)
    }

    /// Retrieves a valid session by token, deleting it if expired.
    pub fn get_session(&self, token: &str) -> Result<Option<Session>> {
        if token.is_empty() {
            return Ok(None);
        }
        let conn = self.lock()?;
        // Query: retrieve session user and expiration by token
        let sess = conn
            .query_row(
                "
                -- Retrieve session user and expiration by token
                SELECT s.user_id, u.username, s.expires_at
                FROM sessions s JOIN users u ON u.id = s.user_id
                WHERE s.token = ?1
                ",
                params![token],
                |r| {
                    Ok(Session {
                        token: token.to_string(),
                        user_id: r.get(0)?,
                        username: r.get(1)?,
                        expires_at: read_ts(r, 2)?,
                    })
                },
            )
            .optional()?;

        let Some(sess) = sess else {
            return Ok(None);
        };

        let now = Utc::now();
        if now > sess.expires_at {
            // Query: delete the expired session
            let _ = conn.execute("DELETE FROM sessions WHERE token = ?1", params![token]);
            return Ok(None);
        }

        let now_str = format_ts(now);
        let threshold_str = format_ts(now - Duration::minutes(5));
        // Query: update last_used_at only if older than 5 minutes
        let _ = conn.execute(
            "UPDATE sessions SET last_used_at = ?1 WHERE token = ?2 AND last_used_at < ?3",
            params![now_str, token, threshold_str],
        );
        Ok(Some(sess))
    }

    /// Deletes a session by token.
    pub fn delete_session(&self, token: &str) -> Result<()> {
        let conn = self.lock()?;
        // Query: delete a session by token
        conn.execute("DELETE FROM sessions WHERE token = ?1", params![token])?;
        Ok(())
    }

    // --- Settings ---

    /// Reads all global controller settings.
    pub fn get_settings(&self) -> Result<AppSettings> {
        let conn = self.lock()?;
        // Query: read all global settings key-value pairs
        let mut stmt = conn.prepare("SELECT key, value FROM settings")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;

        let mut map = HashMap::new();
        for row in rows {
            let (k, v) = row?;
            map.insert(k, v);
        }

        Ok(AppSettings {
            site_name: map.get("site_name").cloned().unwrap_or_default(),
            controller_inform_url: map
                .get("controller_inform_url")
                .cloned()
                .unwrap_or_default(),
            proxy_enabled: map.get("proxy_enabled").map(|v| v == "true").unwrap_or(false),
            proxy_upstream_url: map.get("proxy_upstream_url").cloned().unwrap_or_default(),
            capture_enabled: map
                .get("capture_enabled")
                .map(|v| v == "true")
                .unwrap_or(false),
            default_led_enabled: map
                .get("default_led_enabled")
                .map(|v| v == "true")
                .unwrap_or(false),
            scan_cidr: map.get("scan_cidr").cloned().unwrap_or_default(),
        })
    }

    /// Saves global controller settings to SQLite.
    pub fn save_settings(&self, st: &AppSettings) -> Result<()> {
        let conn = self.lock()?;
        let pairs = [
            ("site_name", st.site_name.as_str()),
            ("controller_inform_url", st.controller_inform_url.as_str()),
            ("proxy_enabled", bool_str(st.proxy_enabled)),
            ("proxy_upstream_url", st.proxy_upstream_url.as_str()),
            ("capture_enabled", bool_str(st.capture_enabled)),
            ("default_led_enabled", bool_str(st.default_led_enabled)),
            ("scan_cidr", st.scan_cidr.trim()),
        ];
        for (k, v) in pairs {
            // Query: insert or update each key-value setting
            conn.execute(
                "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![k, v],
            )?;
        }
        Ok(())
    }

    // --- VLANs ---

    /// Lists all VLANs ordered by ascending `vlan_id`.
    pub fn list_vlans(&self) -> Result<Vec<NetworkVLAN>> {
        let conn = self.lock()?;
        // Query: list all VLANs ordered by ascending vlan_id
        let mut stmt = conn.prepare(
            "SELECT id, vlan_id, name, subnet, color, is_default, description FROM vlans ORDER BY vlan_id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let def: i32 = r.get(5)?;
            Ok(NetworkVLAN {
                id: r.get(0)?,
                vlan_id: r.get(1)?,
                name: r.get(2)?,
                subnet: r.get(3)?,
                color: r.get(4)?,
                is_default: def == 1,
                description: r.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Inserts or updates a VLAN identified by `vlan_id`.
    pub fn upsert_vlan(&self, v: &NetworkVLAN) -> Result<()> {
        if v.vlan_id < 1 || v.vlan_id > 4094 {
            return Err(StoreError::InvalidInput(format!(
                "invalid vlan_id: {}",
                v.vlan_id
            )));
        }
        let color = if v.color.is_empty() {
            "#006FFF"
        } else {
            v.color.as_str()
        };
        let conn = self.lock()?;
        // Query: insert or update a VLAN identified by vlan_id
        conn.execute(
            "
            -- Insert or update a VLAN identified by vlan_id
            INSERT INTO vlans (vlan_id, name, subnet, color, is_default, description)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            ON CONFLICT(vlan_id) DO UPDATE SET
                name = excluded.name,
                subnet = excluded.subnet,
                color = excluded.color,
                description = excluded.description
            ",
            params![
                v.vlan_id,
                v.name.trim(),
                v.subnet.trim(),
                color,
                bool_int(v.is_default),
                v.description.trim()
            ],
        )?;
        Ok(())
    }

    /// Deletes a VLAN (except Default VLAN 1), resetting affected ports back to VLAN 1.
    pub fn delete_vlan(&self, vlan_id: i32) -> Result<()> {
        if vlan_id == 1 {
            return Err(StoreError::InvalidInput(
                "VLAN 1 (Default) cannot be deleted".into(),
            ));
        }
        let conn = self.lock()?;
        // Query: reset ports using the deleted VLAN as native back to VLAN 1
        let _ = conn.execute(
            "UPDATE ports SET native_vlan_id = 1 WHERE native_vlan_id = ?1",
            params![vlan_id],
        );
        // Query: delete the VLAN from the database
        conn.execute("DELETE FROM vlans WHERE vlan_id = ?1", params![vlan_id])?;
        Ok(())
    }

    // --- Devices & Ports ---

    /// Lists all devices ordered by state priority and name, including their ports.
    pub fn list_devices(&self) -> Result<Vec<Device>> {
        let conn = self.lock()?;
        let sql = format!(
            "
            -- List all devices ordered by state priority and name
            SELECT {DEVICE_SELECT_COLS} FROM devices
            ORDER BY CASE state
                WHEN 'connected' THEN 0
                WHEN 'provisioning' THEN 1
                WHEN 'upgrading' THEN 2
                WHEN 'adopting' THEN 3
                WHEN 'pending' THEN 4
                WHEN 'discovered' THEN 5
                ELSE 6 END, name ASC
            "
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], scan_device)?;
        let mut devices = Vec::new();
        for row in rows {
            devices.push(row?);
        }

        if !devices.is_empty() {
            if let Ok(mut ports_by_mac) = Self::list_all_ports_by_mac_conn(&conn) {
                for dev in &mut devices {
                    if let Some(ports) = ports_by_mac.remove(&dev.mac) {
                        dev.ports = ports;
                    }
                }
            }
        }
        Ok(devices)
    }

    /// Retrieves a single device by MAC address, including its ports.
    pub fn get_device(&self, mac: &str) -> Result<Option<Device>> {
        let conn = self.lock()?;
        Self::get_device_conn(&conn, mac)
    }

    fn get_device_conn(conn: &Connection, mac: &str) -> Result<Option<Device>> {
        let mac = normalize_mac(mac);
        let sql = format!(
            "-- Retrieve a single device by MAC\nSELECT {DEVICE_SELECT_COLS} FROM devices WHERE mac = ?1"
        );
        let mut dev = match conn.query_row(&sql, params![mac], scan_device).optional()? {
            Some(d) => d,
            None => return Ok(None),
        };
        dev.ports = Self::list_ports_conn(conn, &dev.mac)?;
        Ok(Some(dev))
    }

    /// Inserts or updates a device, clearing firmware metadata if `platform` changes,
    /// and ensures the model's default ports exist.
    pub fn upsert_device(&self, d: &Device) -> Result<()> {
        let mac = normalize_mac(&d.mac);
        let spec = normalize_model(&d.model);
        let platform = if d.platform.is_empty() {
            spec.platform.clone()
        } else {
            d.platform.clone()
        };
        let display_model = if d.display_model.is_empty() {
            spec.display_name.clone()
        } else {
            d.display_model.clone()
        };
        let name = if d.name.is_empty() {
            let suffix = if mac.len() >= 5 {
                &mac[mac.len() - 5..]
            } else {
                &mac
            };
            format!("{} ({suffix})", spec.short_name)
        } else {
            d.name.clone()
        };
        let management_vlan = if d.management_vlan <= 0 {
            1
        } else {
            d.management_vlan
        };
        let mtu = if d.mtu <= 0 { 1500 } else { d.mtu };
        let stp_version = if d.stp_version.is_empty() {
            "rstp"
        } else {
            d.stp_version.as_str()
        };
        let stp_priority = if d.stp_priority <= 0 {
            32768
        } else {
            d.stp_priority
        };
        let combo_prefer = if d.combo_prefer.is_empty() {
            "auto"
        } else {
            d.combo_prefer.as_str()
        };
        let ip_mode = if d.ip_mode.is_empty() {
            "dhcp"
        } else {
            d.ip_mode.as_str()
        };
        let last_seen = if d.last_seen == DateTime::<Utc>::UNIX_EPOCH {
            Utc::now()
        } else {
            d.last_seen
        };
        let last_seen_str = format_ts(last_seen);
        let adopted_at_str = d.adopted_at.map(format_ts);

        let mut conn = self.lock()?;
        // Query: insert or update a device, clearing firmware metadata if platform changes
        conn.execute(
            "
            -- Insert or update a device, preserving existing fields when new values are empty
            INSERT INTO devices (
                mac, name, model, platform, display_model, ip, version, state, auth_key, cfg_version, expected_cfg_version,
                inform_url, uptime, cpu_pct, mem_pct, temperature_c, power_input, poe_budget_w, poe_draw_w,
                led_enabled, locating,
                management_vlan, jumbo_frames, mtu, stp_status, stp_version, stp_priority, combo_prefer,
                ip_mode, static_ip, static_netmask, static_gateway, static_dns1,
                latest_version, firmware_url, firmware_md5, last_seen, adopted_at
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
                ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19,
                ?20, ?21,
                ?22, ?23, ?24, ?25, ?26, ?27, ?28,
                ?29, ?30, ?31, ?32, ?33,
                ?34, ?35, ?36, ?37, ?38
            )
            ON CONFLICT(mac) DO UPDATE SET
                name = COALESCE(NULLIF(excluded.name, ''), devices.name),
                model = excluded.model,
                platform = COALESCE(NULLIF(excluded.platform, ''), devices.platform),
                display_model = excluded.display_model,
                ip = COALESCE(NULLIF(excluded.ip, ''), devices.ip),
                version = COALESCE(NULLIF(excluded.version, ''), devices.version),
                state = excluded.state,
                auth_key = COALESCE(NULLIF(excluded.auth_key, ''), devices.auth_key),
                cfg_version = COALESCE(NULLIF(excluded.cfg_version, ''), devices.cfg_version),
                expected_cfg_version = COALESCE(NULLIF(excluded.expected_cfg_version, ''), devices.expected_cfg_version),
                inform_url = COALESCE(NULLIF(excluded.inform_url, ''), devices.inform_url),
                uptime = excluded.uptime,
                cpu_pct = excluded.cpu_pct,
                mem_pct = excluded.mem_pct,
                temperature_c = excluded.temperature_c,
                power_input = COALESCE(NULLIF(excluded.power_input, ''), devices.power_input),
                poe_budget_w = excluded.poe_budget_w,
                poe_draw_w = excluded.poe_draw_w,
                led_enabled = excluded.led_enabled,
                locating = excluded.locating,
                latest_version = CASE WHEN excluded.platform <> '' AND devices.platform <> excluded.platform THEN excluded.latest_version ELSE COALESCE(NULLIF(excluded.latest_version, ''), devices.latest_version) END,
                firmware_url = CASE WHEN excluded.platform <> '' AND devices.platform <> excluded.platform THEN excluded.firmware_url ELSE COALESCE(NULLIF(excluded.firmware_url, ''), devices.firmware_url) END,
                firmware_md5 = CASE WHEN excluded.platform <> '' AND devices.platform <> excluded.platform THEN excluded.firmware_md5 ELSE COALESCE(NULLIF(excluded.firmware_md5, ''), devices.firmware_md5) END,
                last_seen = excluded.last_seen,
                adopted_at = COALESCE(excluded.adopted_at, devices.adopted_at)
            ",
            params![
                mac,
                name,
                spec.code,
                platform,
                display_model,
                d.ip,
                d.version,
                d.state,
                d.auth_key,
                d.cfg_version,
                d.expected_cfg_version,
                d.inform_url,
                d.uptime,
                d.cpu_pct,
                d.mem_pct,
                d.temperature_c,
                d.power_input,
                d.poe_budget_w,
                d.poe_draw_w,
                bool_int(d.led_enabled),
                bool_int(d.locating),
                management_vlan,
                bool_int(d.jumbo_frames),
                mtu,
                bool_int(d.stp_status),
                stp_version,
                stp_priority,
                combo_prefer,
                ip_mode,
                d.static_ip,
                d.static_netmask,
                d.static_gateway,
                d.static_dns1,
                d.latest_version,
                d.firmware_url,
                d.firmware_md5,
                last_seen_str,
                adopted_at_str,
            ],
        )?;

        Self::ensure_default_ports_conn(&mut conn, &mac, &spec)
    }

    /// Ensures all physical ports defined by the model specification exist.
    pub fn ensure_default_ports(&self, mac: &str, spec: &SwitchModelSpec) -> Result<()> {
        let mut conn = self.lock()?;
        Self::ensure_default_ports_conn(&mut conn, mac, spec)
    }

    fn ensure_default_ports_conn(
        conn: &mut Connection,
        mac: &str,
        spec: &SwitchModelSpec,
    ) -> Result<()> {
        let mac = normalize_mac(mac);
        // Query: check if the device already has all ports defined by the model
        let existing: i32 = conn
            .query_row(
                "SELECT COUNT(*) FROM ports WHERE device_mac = ?1",
                params![mac],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if existing >= spec.port_count {
            return Ok(());
        }

        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "
                -- Insert a default port for the device only if absent
                INSERT OR IGNORE INTO ports (device_mac, port_idx, name, media, enabled, op_mode, native_vlan_id, tagged_vlan_mode, speed_mode, poe_mode, stp_port_mode, lldp_med)
                VALUES (?1, ?2, ?3, ?4, 1, 'switch', 1, 'all', 'auto', ?5, 1, 1)
                ",
            )?;
            for idx in 1..=spec.port_count {
                let mut media = "2.5GbE";
                let mut poe_mode = "none";
                let mut name = format!("Port {idx}");
                if spec.has_combo_sfp && idx == spec.uplink_port_idx {
                    media = "10GbE";
                    name = format!("Port {idx} (10G RJ45)");
                } else if spec.has_combo_sfp && idx == spec.sfp_port_idx {
                    media = "SFP+";
                    name = format!("Port {idx} (10G SFP+)");
                } else if spec.has_uplink_10g && idx == spec.uplink_port_idx {
                    media = "10GbE/SFP+";
                    name = format!("Port {idx} (10G Uplink)");
                } else if spec.has_poe_out {
                    poe_mode = "auto";
                }
                stmt.execute(params![mac, idx, name, media, poe_mode])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Deletes a device (and cascades to its associated ports and commands).
    pub fn delete_device(&self, mac: &str) -> Result<()> {
        let conn = self.lock()?;
        // Query: delete a device (and cascade to associated ports and commands)
        conn.execute("DELETE FROM devices WHERE mac = ?1", params![normalize_mac(mac)])?;
        Ok(())
    }

    /// Updates global switch configuration and triggers provisioning if connected.
    pub fn update_device_global_config(&self, d: &Device) -> Result<()> {
        let mac = normalize_mac(&d.mac);
        let new_cfg_ver = random_hex(8);
        let management_vlan = if d.management_vlan <= 0 {
            1
        } else {
            d.management_vlan
        };
        let mut mtu = if d.mtu <= 0 { 1500 } else { d.mtu };
        if d.jumbo_frames && mtu < 9000 {
            mtu = 9216;
        }
        if !d.jumbo_frames {
            mtu = 1500;
        }
        let stp_version = if d.stp_version.is_empty() {
            "rstp"
        } else {
            d.stp_version.as_str()
        };
        let stp_priority = if d.stp_priority < 0 {
            32768
        } else {
            d.stp_priority
        };
        let combo_prefer = if d.combo_prefer.is_empty() {
            "auto"
        } else {
            d.combo_prefer.as_str()
        };
        let ip_mode = if d.ip_mode.is_empty() {
            "dhcp"
        } else {
            d.ip_mode.as_str()
        };

        let conn = self.lock()?;
        // Query: update global device configuration and trigger provisioning if connected
        conn.execute(
            "
            -- Update global device configuration and trigger provisioning if connected
            UPDATE devices SET
                name = ?1, led_enabled = ?2, management_vlan = ?3, jumbo_frames = ?4, mtu = ?5,
                stp_status = ?6, stp_version = ?7, stp_priority = ?8, combo_prefer = ?9,
                ip_mode = ?10, static_ip = ?11, static_netmask = ?12, static_gateway = ?13, static_dns1 = ?14,
                expected_cfg_version = ?15,
                state = CASE WHEN state='connected' THEN 'provisioning' ELSE state END
            WHERE mac = ?16
            ",
            params![
                d.name.trim(),
                bool_int(d.led_enabled),
                management_vlan,
                bool_int(d.jumbo_frames),
                mtu,
                bool_int(d.stp_status),
                stp_version,
                stp_priority,
                combo_prefer,
                ip_mode,
                d.static_ip.trim(),
                d.static_netmask.trim(),
                d.static_gateway.trim(),
                d.static_dns1.trim(),
                new_cfg_ver,
                mac,
            ],
        )?;
        Ok(())
    }

    /// Updates the latest available firmware version, URL, and MD5 for the device.
    pub fn update_device_firmware_info(
        &self,
        mac: &str,
        latest_ver: &str,
        fw_url: &str,
        fw_md5: &str,
    ) -> Result<()> {
        let conn = self.lock()?;
        // Query: update latest available firmware version, URL, and MD5 for the device
        conn.execute(
            "UPDATE devices SET latest_version = ?1, firmware_url = ?2, firmware_md5 = ?3 WHERE mac = ?4",
            params![latest_ver, fw_url, fw_md5, normalize_mac(mac)],
        )?;
        Ok(())
    }

    /// Updates the device's operational state.
    pub fn set_device_state(&self, mac: &str, state: &str) -> Result<()> {
        let conn = self.lock()?;
        // Query: update the device's operational state
        conn.execute(
            "UPDATE devices SET state = ?1 WHERE mac = ?2",
            params![state, normalize_mac(mac)],
        )?;
        Ok(())
    }

    /// Updates the device's authentication key (`auth_key`).
    pub fn update_device_auth_key(&self, mac: &str, auth_key: &str) -> Result<()> {
        let conn = self.lock()?;
        // Query: update the device's authentication key (auth_key)
        conn.execute(
            "UPDATE devices SET auth_key = ?1 WHERE mac = ?2",
            params![auth_key.trim().to_lowercase(), normalize_mac(mac)],
        )?;
        Ok(())
    }

    /// Enables or disables the device's LED locate mode.
    pub fn set_device_locating(&self, mac: &str, locating: bool) -> Result<()> {
        let conn = self.lock()?;
        // Query: enable or disable the device's LED locate mode
        conn.execute(
            "UPDATE devices SET locating = ?1 WHERE mac = ?2",
            params![bool_int(locating), normalize_mac(mac)],
        )?;
        Ok(())
    }

    /// Starts device adoption, generating `auth_key` (if missing) and `expected_cfg_version`.
    pub fn adopt_device(&self, mac: &str) -> Result<Device> {
        let mac = normalize_mac(mac);
        let conn = self.lock()?;
        let dev = Self::get_device_conn(&conn, &mac)?.ok_or(StoreError::NotFound)?;

        let auth_key = if dev.auth_key.is_empty() {
            random_hex(16)
        } else {
            dev.auth_key
        };
        let expected_cfg_version = random_hex(8);
        let adopted_at_str = format_ts(Utc::now());

        // Query: start device adoption, saving auth_key, expected config version, and timestamp
        conn.execute(
            "
            -- Start device adoption, saving auth_key, expected config version, and timestamp
            UPDATE devices SET state = 'adopting', auth_key = ?1, expected_cfg_version = ?2, adopted_at = ?3
            WHERE mac = ?4
            ",
            params![auth_key, expected_cfg_version, adopted_at_str, mac],
        )?;

        Self::get_device_conn(&conn, &mac)?.ok_or(StoreError::NotFound)
    }

    /// Bumps `expected_cfg_version` and moves the device into provisioning if connected.
    pub fn bump_device_config(&self, mac: &str) -> Result<String> {
        let conn = self.lock()?;
        Self::bump_device_config_conn(&conn, mac)
    }

    fn bump_device_config_conn(conn: &Connection, mac: &str) -> Result<String> {
        let mac = normalize_mac(mac);
        let ver = random_hex(8);
        // Query: bump expected_cfg_version and move device into provisioning if connected
        conn.execute(
            "
            -- Bump expected_cfg_version and move device into provisioning if connected
            UPDATE devices SET expected_cfg_version = ?1, state = CASE WHEN state='connected' THEN 'provisioning' ELSE state END
            WHERE mac = ?2
            ",
            params![ver, mac],
        )?;
        Ok(ver)
    }

    fn list_all_ports_by_mac_conn(conn: &Connection) -> Result<HashMap<String, Vec<Port>>> {
        let sql = format!(
            "-- Read all ports ordered by device and port index\nSELECT {PORT_SELECT_COLS} FROM ports ORDER BY device_mac ASC, port_idx ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], scan_port)?;
        let mut out: HashMap<String, Vec<Port>> = HashMap::new();
        for row in rows {
            let p = row?;
            out.entry(p.device_mac.clone()).or_default().push(p);
        }
        Ok(out)
    }

    fn list_ports_conn(conn: &Connection, mac: &str) -> Result<Vec<Port>> {
        let sql = format!(
            "-- List ports for a single device ordered by port_idx\nSELECT {PORT_SELECT_COLS} FROM ports WHERE device_mac = ?1 ORDER BY port_idx ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params![normalize_mac(mac)], scan_port)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Lists ports for a single device ordered by `port_idx`.
    pub fn list_ports(&self, mac: &str) -> Result<Vec<Port>> {
        let conn = self.lock()?;
        Self::list_ports_conn(&conn, mac)
    }

    /// Retrieves a single port by device MAC and `port_idx`.
    pub fn get_port(&self, mac: &str, port_idx: i32) -> Result<Option<Port>> {
        let conn = self.lock()?;
        let sql = format!(
            "-- Retrieve a specific port by device MAC and port_idx\nSELECT {PORT_SELECT_COLS} FROM ports WHERE device_mac = ?1 AND port_idx = ?2"
        );
        let port = conn
            .query_row(&sql, params![normalize_mac(mac), port_idx], scan_port)
            .optional()?;
        Ok(port)
    }

    /// Updates a port's configuration and bumps the switch's `expected_cfg_version`.
    pub fn update_port_config(&self, p: &Port) -> Result<()> {
        let mac = normalize_mac(&p.device_mac);
        let op_mode = if p.op_mode.is_empty() {
            "switch"
        } else {
            p.op_mode.as_str()
        };
        let stp_edge_mode = match p.stp_edge_mode.as_str() {
            "enabled" => "enabled",
            "disabled" => "disabled",
            _ => "auto",
        };
        let conn = self.lock()?;
        // Query: update full port configuration (including 7.4+ STP/Loop Protect flags)
        conn.execute(
            "
            -- Update port configuration (VLAN, speed, PoE, 7.4+ STP, Loop Protect, storm control)
            UPDATE ports SET
                name = ?1, enabled = ?2, op_mode = ?3, mirror_src_port = ?4,
                native_vlan_id = ?5, tagged_vlan_mode = ?6, tagged_vlans = ?7, excluded_vlans = ?8,
                speed_mode = ?9, poe_mode = ?10, port_isolation = ?11, flow_ctrl = ?12, stp_port_mode = ?13,
                egress_limit_kbps = ?14, storm_ctrl = ?15, storm_bcast = ?16, storm_mcast = ?17, storm_ucast = ?18, lldp_med = ?19,
                stp_edge_mode = ?20, stp_bpdu_guard = ?21, loop_protect = ?22
            WHERE device_mac = ?23 AND port_idx = ?24
            ",
            params![
                p.name.trim(),
                bool_int(p.enabled),
                op_mode,
                p.mirror_src_port,
                p.native_vlan_id,
                p.tagged_vlan_mode,
                p.tagged_vlans.trim(),
                p.excluded_vlans.trim(),
                p.speed_mode,
                p.poe_mode,
                bool_int(p.port_isolation),
                bool_int(p.flow_ctrl),
                bool_int(p.stp_port_mode),
                p.egress_limit_kbps,
                bool_int(p.storm_ctrl),
                p.storm_bcast,
                p.storm_mcast,
                p.storm_ucast,
                bool_int(p.lldp_med),
                stp_edge_mode,
                bool_int(p.stp_bpdu_guard),
                bool_int(p.loop_protect),
                mac,
                p.port_idx,
            ],
        )?;
        let _ = Self::bump_device_config_conn(&conn, &mac)?;
        Ok(())
    }

    /// Updates live telemetry for a single port.
    pub fn update_port_telemetry(&self, mac: &str, p: &Port) -> Result<()> {
        let mac = normalize_mac(mac);
        let conn = self.lock()?;
        // Query: update live telemetry for a single port via PORT_TELEMETRY_UPDATE_SQL
        conn.execute(
            PORT_TELEMETRY_UPDATE_SQL,
            params![
                p.media,
                bool_int(p.link_up),
                p.link_speed_mbps,
                bool_int(p.full_duplex),
                bool_int(p.is_uplink),
                p.stp_state,
                p.rx_bytes,
                p.tx_bytes,
                p.rx_packets,
                p.tx_packets,
                p.rx_rate_bps,
                p.tx_rate_bps,
                p.rx_errors,
                p.tx_errors,
                p.rx_dropped,
                p.tx_dropped,
                bool_int(p.poe_active),
                p.poe_power_w,
                p.poe_voltage_v,
                bool_int(p.sfp_found),
                p.sfp_vendor,
                p.peer_label,
                normalize_mac(&p.last_connected_mac),
                mac,
                p.port_idx,
            ],
        )?;
        Ok(())
    }

    /// Applies port telemetry, uplink cleanup, and FDB host associations in a single transaction.
    pub fn apply_inform_port_batch(
        &self,
        switch_mac: &str,
        ports: &[Port],
        clears: &[UplinkClear],
        links: &[HostPortLink],
    ) -> Result<()> {
        let switch_mac = normalize_mac(switch_mac);
        if switch_mac.is_empty() {
            return Ok(());
        }

        let mut conn = self.lock()?;
        let tx = conn.transaction()?;

        if !ports.is_empty() {
            let mut stmt = tx.prepare(PORT_TELEMETRY_UPDATE_SQL)?;
            for p in ports {
                stmt.execute(params![
                    p.media,
                    bool_int(p.link_up),
                    p.link_speed_mbps,
                    bool_int(p.full_duplex),
                    bool_int(p.is_uplink),
                    p.stp_state,
                    p.rx_bytes,
                    p.tx_bytes,
                    p.rx_packets,
                    p.tx_packets,
                    p.rx_rate_bps,
                    p.tx_rate_bps,
                    p.rx_errors,
                    p.tx_errors,
                    p.rx_dropped,
                    p.tx_dropped,
                    bool_int(p.poe_active),
                    p.poe_power_w,
                    p.poe_voltage_v,
                    bool_int(p.sfp_found),
                    p.sfp_vendor,
                    p.peer_label,
                    normalize_mac(&p.last_connected_mac),
                    switch_mac,
                    p.port_idx,
                ])?;
            }
        }

        for c in clears {
            if c.port_idx <= 0 {
                continue;
            }
            let gw = normalize_mac(&c.keep_gateway_mac);
            if !gw.is_empty() {
                // Query: unlink hosts associated with the uplink port while preserving the gateway
                let _ = tx.execute(
                    "UPDATE lan_hosts SET switch_mac='', switch_port=0 WHERE switch_mac=?1 AND switch_port=?2 AND mac<>?3",
                    params![switch_mac, c.port_idx, gw],
                );
            } else {
                // Query: unlink all hosts associated with the uplink port
                let _ = tx.execute(
                    "UPDATE lan_hosts SET switch_mac='', switch_port=0 WHERE switch_mac=?1 AND switch_port=?2",
                    params![switch_mac, c.port_idx],
                );
            }
        }

        if !links.is_empty() {
            let now_str = format_ts(Utc::now());
            let mut stmt_direct = tx.prepare(
                "
                -- Insert or overwrite host-to-switch-port association (+ FDB VLAN if known)
                INSERT INTO lan_hosts (mac, switch_mac, switch_port, vlan_id, online, sources, first_seen, last_seen)
                VALUES (?1, ?2, ?3, CASE WHEN ?4 > 0 THEN ?4 ELSE 1 END, 1, 'switch-fdb', ?5, ?6)
                ON CONFLICT(mac) DO UPDATE SET
                    switch_mac = excluded.switch_mac,
                    switch_port = excluded.switch_port,
                    vlan_id = CASE WHEN ?4 > 0 THEN ?4 ELSE lan_hosts.vlan_id END,
                    online = 1,
                    last_seen = excluded.last_seen
                ",
            )?;
            let mut stmt_if_unset = tx.prepare(
                "
                -- Insert or associate host with switch port only if not already assigned to a switch
                INSERT INTO lan_hosts (mac, switch_mac, switch_port, vlan_id, online, sources, first_seen, last_seen)
                VALUES (?1, ?2, ?3, CASE WHEN ?4 > 0 THEN ?4 ELSE 1 END, 1, 'switch-fdb', ?5, ?6)
                ON CONFLICT(mac) DO UPDATE SET
                    switch_mac = CASE WHEN lan_hosts.switch_mac = '' THEN excluded.switch_mac ELSE lan_hosts.switch_mac END,
                    switch_port = CASE WHEN lan_hosts.switch_mac = '' THEN excluded.switch_port ELSE lan_hosts.switch_port END,
                    vlan_id = CASE WHEN lan_hosts.switch_mac = '' AND ?4 > 0 THEN ?4 ELSE lan_hosts.vlan_id END,
                    last_seen = excluded.last_seen
                ",
            )?;

            for l in links {
                let h_mac = normalize_mac(&l.host_mac);
                if h_mac.is_empty() || l.port_idx <= 0 || h_mac == switch_mac {
                    continue;
                }
                if l.only_if_unset {
                    let _ = stmt_if_unset.execute(params![
                        h_mac,
                        switch_mac,
                        l.port_idx,
                        l.vlan_id,
                        now_str,
                        now_str
                    ]);
                } else {
                    let _ = stmt_direct.execute(params![
                        h_mac,
                        switch_mac,
                        l.port_idx,
                        l.vlan_id,
                        now_str,
                        now_str
                    ]);
                }
            }
        }

        tx.commit()?;
        Ok(())
    }

    // --- Local Firmware Files ---

    /// Inserts or updates metadata for a locally uploaded firmware file.
    pub fn add_local_firmware(&self, fw: &FirmwareRelease) -> Result<()> {
        let conn = self.lock()?;
        let now_str = format_ts(Utc::now());
        // Query: insert or update metadata for a locally uploaded firmware file
        conn.execute(
            "
            -- Insert or update metadata for a locally uploaded firmware file
            INSERT INTO firmware_files (id, platform, version, filename, md5, sha256, file_size, uploaded_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            ON CONFLICT(filename) DO UPDATE SET
                platform=excluded.platform, version=excluded.version, md5=excluded.md5,
                sha256=excluded.sha256, file_size=excluded.file_size, uploaded_at=excluded.uploaded_at
            ",
            params![
                fw.id,
                fw.platform,
                fw.version,
                fw.filename,
                fw.md5,
                fw.sha256,
                fw.file_size,
                now_str,
            ],
        )?;
        Ok(())
    }

    /// Lists all local firmware files ordered from newest to oldest.
    pub fn list_local_firmware(&self) -> Result<Vec<FirmwareRelease>> {
        let conn = self.lock()?;
        // Query: list all local firmware files ordered from newest to oldest
        let mut stmt = conn.prepare(
            "SELECT id, platform, version, filename, md5, sha256, file_size, uploaded_at FROM firmware_files ORDER BY uploaded_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            let platform: String = r.get(1)?;
            let model_name = normalize_model(&platform).display_name;
            Ok(FirmwareRelease {
                id: r.get(0)?,
                platform,
                model_name,
                version: r.get(2)?,
                channel: "local".into(),
                url: String::new(),
                md5: r.get(4)?,
                sha256: r.get(5)?,
                file_size: r.get(6)?,
                filename: r.get(3)?,
                is_local: true,
                published_at: read_ts(r, 7)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Retrieves metadata for a local firmware file by `filename`.
    pub fn get_local_firmware(&self, filename: &str) -> Result<Option<FirmwareRelease>> {
        let conn = self.lock()?;
        // Query: retrieve metadata for a local firmware file by filename
        let fw = conn
            .query_row(
                "SELECT id, platform, version, filename, md5, sha256, file_size, uploaded_at FROM firmware_files WHERE filename = ?1",
                params![filename],
                |r| {
                    let platform: String = r.get(1)?;
                    let model_name = normalize_model(&platform).display_name;
                    Ok(FirmwareRelease {
                        id: r.get(0)?,
                        platform,
                        model_name,
                        version: r.get(2)?,
                        channel: "local".into(),
                        url: String::new(),
                        md5: r.get(4)?,
                        sha256: r.get(5)?,
                        file_size: r.get(6)?,
                        filename: r.get(3)?,
                        is_local: true,
                        published_at: read_ts(r, 7)?,
                    })
                },
            )
            .optional()?;
        Ok(fw)
    }

    /// Deletes metadata for a local firmware file by `filename`.
    pub fn delete_local_firmware(&self, filename: &str) -> Result<()> {
        let conn = self.lock()?;
        // Query: delete metadata for a local firmware file by filename
        conn.execute(
            "DELETE FROM firmware_files WHERE filename = ?1",
            params![filename],
        )?;
        Ok(())
    }

    // --- LAN Hosts ---

    /// Inserts or updates a host discovered on the LAN.
    pub fn upsert_lan_host(&self, h: &LANHost) -> Result<()> {
        let mac = normalize_mac(&h.mac);
        if mac.is_empty() {
            return Err(StoreError::InvalidInput("empty mac".into()));
        }
        let device_type = if h.device_type.is_empty() {
            "unknown"
        } else {
            h.device_type.as_str()
        };
        let vlan_id = if h.vlan_id <= 0 { 1 } else { h.vlan_id };
        let now_str = format_ts(Utc::now());

        let conn = self.lock()?;
        // Query: insert or update a LAN host, preserving existing data when new values are empty
        conn.execute(
            "
            -- Insert or update a LAN host, preserving existing data when new values are empty
            INSERT INTO lan_hosts (
                mac, ip, hostname, custom_name, vendor, device_type, open_ports, latency_ms,
                online, is_gateway, is_local_host, switch_mac, switch_port, vlan_id, sources, notes, first_seen, last_seen
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)
            ON CONFLICT(mac) DO UPDATE SET
                ip = COALESCE(NULLIF(excluded.ip, ''), lan_hosts.ip),
                hostname = COALESCE(NULLIF(excluded.hostname, ''), lan_hosts.hostname),
                vendor = COALESCE(NULLIF(excluded.vendor, ''), lan_hosts.vendor),
                device_type = CASE WHEN lan_hosts.device_type='unknown' OR lan_hosts.device_type='' THEN excluded.device_type ELSE lan_hosts.device_type END,
                open_ports = COALESCE(NULLIF(excluded.open_ports, ''), lan_hosts.open_ports),
                latency_ms = CASE WHEN excluded.latency_ms > 0 THEN excluded.latency_ms ELSE lan_hosts.latency_ms END,
                online = excluded.online,
                is_gateway = MAX(lan_hosts.is_gateway, excluded.is_gateway),
                is_local_host = MAX(lan_hosts.is_local_host, excluded.is_local_host),
                switch_mac = COALESCE(NULLIF(excluded.switch_mac, ''), lan_hosts.switch_mac),
                switch_port = CASE WHEN excluded.switch_port > 0 THEN excluded.switch_port ELSE lan_hosts.switch_port END,
                vlan_id = CASE WHEN excluded.vlan_id > 0 THEN excluded.vlan_id ELSE lan_hosts.vlan_id END,
                sources = COALESCE(NULLIF(excluded.sources, ''), lan_hosts.sources),
                last_seen = excluded.last_seen
            ",
            params![
                mac,
                h.ip,
                h.hostname,
                h.custom_name,
                h.vendor,
                device_type,
                h.open_ports,
                h.latency_ms,
                bool_int(h.online),
                bool_int(h.is_gateway),
                bool_int(h.is_local_host),
                normalize_mac(&h.switch_mac),
                h.switch_port,
                vlan_id,
                h.sources,
                h.notes,
                now_str,
                now_str,
            ],
        )?;
        Ok(())
    }

    /// Marks all LAN hosts as offline before a scan cycle.
    pub fn mark_all_hosts_offline(&self) -> Result<()> {
        let conn = self.lock()?;
        // Query: mark all LAN hosts as offline before a scan cycle
        conn.execute("UPDATE lan_hosts SET online = 0", [])?;
        Ok(())
    }

    /// Updates manual metadata for a LAN host (name, type, switch port, parent, VLAN, notes).
    #[allow(clippy::too_many_arguments)]
    pub fn update_lan_host_meta(
        &self,
        mac: &str,
        custom_name: &str,
        device_type: &str,
        switch_mac: &str,
        switch_port: i32,
        vlan_id: i32,
        parent_mac: &str,
        notes: &str,
    ) -> Result<()> {
        let mac = normalize_mac(mac);
        let mut parent_mac = normalize_mac(parent_mac);
        if parent_mac == mac {
            parent_mac.clear();
        }
        let vlan_id = if vlan_id <= 0 { 1 } else { vlan_id };

        let conn = self.lock()?;
        // Query: update custom name, type, switch port, parent, VLAN, and notes for a LAN host
        conn.execute(
            "
            -- Update custom name, type, switch port, parent, VLAN, and notes for a LAN host
            UPDATE lan_hosts SET custom_name = ?1, device_type = ?2, switch_mac = ?3, switch_port = ?4, parent_mac = ?5, vlan_id = ?6, notes = ?7
            WHERE mac = ?8
            ",
            params![
                custom_name.trim(),
                device_type.trim(),
                normalize_mac(switch_mac),
                switch_port,
                parent_mac,
                vlan_id,
                notes.trim(),
                mac,
            ],
        )?;
        Ok(())
    }

    /// Associates a LAN host with a switch port detected via FDB.
    pub fn link_host_to_switch_port(
        &self,
        host_mac: &str,
        switch_mac: &str,
        port_idx: i32,
        uplink_only_if_unset: bool,
    ) -> Result<()> {
        let host_mac = normalize_mac(host_mac);
        let switch_mac = normalize_mac(switch_mac);
        if host_mac.is_empty() || switch_mac.is_empty() || port_idx <= 0 || host_mac == switch_mac {
            return Ok(());
        }
        let now_str = format_ts(Utc::now());
        let conn = self.lock()?;
        if uplink_only_if_unset {
            // Query: associate host with switch port only if not already assigned to a switch
            conn.execute(
                "
                -- Associate host with switch port only if not already assigned to a switch
                INSERT INTO lan_hosts (mac, switch_mac, switch_port, online, sources, first_seen, last_seen)
                VALUES (?1, ?2, ?3, 1, 'switch-fdb', ?4, ?5)
                ON CONFLICT(mac) DO UPDATE SET
                    switch_mac = CASE WHEN lan_hosts.switch_mac = '' THEN excluded.switch_mac ELSE lan_hosts.switch_mac END,
                    switch_port = CASE WHEN lan_hosts.switch_mac = '' THEN excluded.switch_port ELSE lan_hosts.switch_port END,
                    last_seen = excluded.last_seen
                ",
                params![host_mac, switch_mac, port_idx, now_str, now_str],
            )?;
        } else {
            // Query: insert or overwrite host-to-switch-port association detected via FDB
            conn.execute(
                "
                -- Insert or overwrite host-to-switch-port association detected via FDB
                INSERT INTO lan_hosts (mac, switch_mac, switch_port, online, sources, first_seen, last_seen)
                VALUES (?1, ?2, ?3, 1, 'switch-fdb', ?4, ?5)
                ON CONFLICT(mac) DO UPDATE SET switch_mac=excluded.switch_mac, switch_port=excluded.switch_port, last_seen=excluded.last_seen
                ",
                params![host_mac, switch_mac, port_idx, now_str, now_str],
            )?;
        }
        Ok(())
    }

    /// Clears stale host-to-port associations on an uplink port, optionally preserving `keep_gateway_mac`.
    pub fn clear_uplink_port_links(
        &self,
        switch_mac: &str,
        port_idx: i32,
        keep_gateway_mac: &str,
    ) -> Result<()> {
        let switch_mac = normalize_mac(switch_mac);
        let keep_gateway_mac = normalize_mac(keep_gateway_mac);
        if switch_mac.is_empty() || port_idx <= 0 {
            return Ok(());
        }
        let conn = self.lock()?;
        if !keep_gateway_mac.is_empty() {
            // Query: unlink hosts from the uplink port while preserving the gateway
            conn.execute(
                "UPDATE lan_hosts SET switch_mac='', switch_port=0 WHERE switch_mac=?1 AND switch_port=?2 AND mac<>?3",
                params![switch_mac, port_idx, keep_gateway_mac],
            )?;
        } else {
            // Query: unlink all hosts from the uplink port
            conn.execute(
                "UPDATE lan_hosts SET switch_mac='', switch_port=0 WHERE switch_mac=?1 AND switch_port=?2",
                params![switch_mac, port_idx],
            )?;
        }
        Ok(())
    }

    /// Returns normalized `(gw_mac, gw_switch_mac, local_mac)` for the LAN gateway and controller host.
    pub fn get_gateway_and_local_macs(&self) -> (String, String, String) {
        let Ok(conn) = self.lock() else {
            return (String::new(), String::new(), String::new());
        };
        // Query: read MAC and switch for hosts marked as gateway or local host
        let Ok(mut stmt) = conn.prepare(
            "SELECT mac, is_gateway, is_local_host, switch_mac FROM lan_hosts WHERE is_gateway=1 OR is_local_host=1",
        ) else {
            return (String::new(), String::new(), String::new());
        };

        let mut gw_mac = String::new();
        let mut gw_switch_mac = String::new();
        let mut local_mac = String::new();

        if let Ok(rows) = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i32>(1)?,
                r.get::<_, i32>(2)?,
                r.get::<_, String>(3)?,
            ))
        }) {
            for row in rows.flatten() {
                let (mac, is_gw, is_local, sw_mac) = row;
                if is_gw == 1 && gw_mac.is_empty() {
                    gw_mac = normalize_mac(&mac);
                    gw_switch_mac = normalize_mac(&sw_mac);
                }
                if is_local == 1 && local_mac.is_empty() {
                    local_mac = normalize_mac(&mac);
                }
            }
        }
        (gw_mac, gw_switch_mac, local_mac)
    }

    /// Lists all LAN hosts ordered by gateway flag, online status, and IP.
    pub fn list_lan_hosts(&self) -> Result<Vec<LANHost>> {
        let conn = self.lock()?;
        // Query: list all LAN hosts ordered by gateway flag, online status, and IP
        let mut stmt = conn.prepare(
            "
            -- List all LAN hosts ordered by gateway flag, online status, and IP
            SELECT mac, ip, hostname, custom_name, vendor, device_type, open_ports, latency_ms,
                   online, is_gateway, is_local_host, switch_mac, switch_port, parent_mac, vlan_id, sources, notes, first_seen, last_seen
            FROM lan_hosts
            ORDER BY is_gateway DESC, online DESC, CASE WHEN ip='' THEN 1 ELSE 0 END, ip ASC
            ",
        )?;
        let rows = stmt.query_map([], scan_lan_host)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Retrieves details for a single LAN host by MAC address.
    pub fn get_lan_host(&self, mac: &str) -> Result<Option<LANHost>> {
        let conn = self.lock()?;
        // Query: retrieve details for a single LAN host by MAC
        let host = conn
            .query_row(
                "
                -- Retrieve details for a single LAN host by MAC
                SELECT mac, ip, hostname, custom_name, vendor, device_type, open_ports, latency_ms,
                       online, is_gateway, is_local_host, switch_mac, switch_port, parent_mac, vlan_id, sources, notes, first_seen, last_seen
                FROM lan_hosts WHERE mac = ?1
                ",
                params![normalize_mac(mac)],
                scan_lan_host,
            )
            .optional()?;
        Ok(host)
    }

    /// Deletes a LAN host by MAC address.
    pub fn delete_lan_host(&self, mac: &str) -> Result<()> {
        let conn = self.lock()?;
        // Query: delete a LAN host by MAC
        conn.execute(
            "DELETE FROM lan_hosts WHERE mac = ?1",
            params![normalize_mac(mac)],
        )?;
        Ok(())
    }

    // --- Device Commands ---

    /// Enqueues a new pending command for a device.
    pub fn enqueue_command(&self, mac: &str, cmd: &str, args_json: &str) -> Result<()> {
        let args = if args_json.is_empty() { "{}" } else { args_json };
        let conn = self.lock()?;
        // Query: enqueue a new pending command for a device
        conn.execute(
            "INSERT INTO device_commands (device_mac, cmd, args_json) VALUES (?1, ?2, ?3)",
            params![normalize_mac(mac), cmd, args],
        )?;
        Ok(())
    }

    /// Pops and removes the oldest pending command from the queue for a device.
    pub fn pop_next_command(&self, mac: &str) -> Result<Option<DeviceCommand>> {
        let mac = normalize_mac(mac);
        let conn = self.lock()?;
        // Query: fetch the oldest pending command in the queue for the device
        let cmd = conn
            .query_row(
                "
                -- Fetch the oldest pending command in the queue for the device
                SELECT id, device_mac, cmd, args_json, created_at
                FROM device_commands WHERE device_mac = ?1 ORDER BY id ASC LIMIT 1
                ",
                params![mac],
                |r| {
                    Ok(DeviceCommand {
                        id: r.get(0)?,
                        device_mac: r.get(1)?,
                        cmd: r.get(2)?,
                        args_json: r.get(3)?,
                        created_at: read_ts(r, 4)?,
                    })
                },
            )
            .optional()?;

        if let Some(ref c) = cmd {
            // Query: remove the fetched command from the queue
            let _ = conn.execute("DELETE FROM device_commands WHERE id = ?1", params![c.id]);
        }
        Ok(cmd)
    }

    // --- Inform Packet Captures ---

    /// Saves an Inform packet capture, retaining at most `MAX_CAPTURES` (250) records.
    pub fn add_capture(&self, c: &InformCapture) -> Result<()> {
        let conn = self.lock()?;
        let now_str = format_ts(Utc::now());
        // Query: save a new Inform packet capture
        conn.execute(
            "
            -- Save a new Inform packet capture
            INSERT INTO inform_captures (
                timestamp, mac, source_ip, direction, mode, flags, encryption, compression,
                decrypted_ok, raw_hex_header, payload_json, error_msg
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
            ",
            params![
                now_str,
                normalize_mac(&c.mac),
                c.source_ip,
                c.direction,
                c.mode,
                c.flags as i64,
                c.encryption,
                c.compression,
                bool_int(c.decrypted_ok),
                c.raw_hex_header,
                c.payload_json,
                c.error_msg,
            ],
        )?;
        // Query: retain only the latest MAX_CAPTURES (250) captures by deleting the oldest ones
        let _ = conn.execute(
            "DELETE FROM inform_captures WHERE id NOT IN (SELECT id FROM inform_captures ORDER BY id DESC LIMIT ?1)",
            params![MAX_CAPTURES as i64],
        );
        Ok(())
    }

    /// Lists the latest Inform captures, optionally filtered by device MAC.
    pub fn list_captures(&self, limit: usize, mac_filter: &str) -> Result<Vec<InformCapture>> {
        let limit = if limit == 0 || limit > 200 { 50 } else { limit } as i64;
        let conn = self.lock()?;
        let mut out = Vec::new();
        if !mac_filter.is_empty() {
            // Query: list the latest Inform captures filtered by device MAC
            let mut stmt = conn.prepare(
                "
                -- List the latest Inform captures filtered by device MAC
                SELECT id, timestamp, mac, source_ip, direction, mode, flags, encryption, compression,
                       decrypted_ok, raw_hex_header, payload_json, error_msg
                FROM inform_captures WHERE mac = ?1 ORDER BY id DESC LIMIT ?2
                ",
            )?;
            let rows = stmt.query_map(params![normalize_mac(mac_filter), limit], scan_capture)?;
            for row in rows {
                out.push(row?);
            }
        } else {
            // Query: list the latest Inform captures across all devices
            let mut stmt = conn.prepare(
                "
                -- List the latest Inform captures across all devices
                SELECT id, timestamp, mac, source_ip, direction, mode, flags, encryption, compression,
                       decrypted_ok, raw_hex_header, payload_json, error_msg
                FROM inform_captures ORDER BY id DESC LIMIT ?1
                ",
            )?;
            let rows = stmt.query_map(params![limit], scan_capture)?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    /// Deletes all Inform captures and compacts the database.
    pub fn clear_captures(&self) -> Result<()> {
        let conn = self.lock()?;
        // Query: delete all recorded Inform captures
        conn.execute("DELETE FROM inform_captures", [])?;
        // Query: compact the database file and truncate the WAL to reclaim space
        let _ = conn.execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE);");
        Ok(())
    }

    // --- Events ---

    /// Records a system or device event, retaining at most `MAX_EVENTS` (300) entries.
    pub fn add_event(&self, level: &str, category: &str, mac: &str, message: &str) {
        let Ok(conn) = self.lock() else {
            return;
        };
        let now_str = format_ts(Utc::now());
        // Query: record a new system or device event
        let _ = conn.execute(
            "
            -- Record a new system or device event
            INSERT INTO events (timestamp, level, category, device_mac, message) VALUES (?1, ?2, ?3, ?4, ?5)
            ",
            params![now_str, level, category, normalize_mac(mac), message],
        );
        // Query: retain only the latest MAX_EVENTS (300) events by deleting the oldest ones
        let _ = conn.execute(
            "DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT ?1)",
            params![MAX_EVENTS as i64],
        );
    }

    /// Lists the latest events ordered from newest to oldest.
    pub fn list_events(&self, limit: usize) -> Result<Vec<EventLog>> {
        let limit = if limit == 0 || limit > 200 { 30 } else { limit } as i64;
        let conn = self.lock()?;
        // Query: list the latest events ordered from newest to oldest
        let mut stmt = conn.prepare(
            "SELECT id, timestamp, level, category, device_mac, message FROM events ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], |r| {
            Ok(EventLog {
                id: r.get(0)?,
                timestamp: read_ts(r, 1)?,
                level: r.get(2)?,
                category: r.get(3)?,
                device_mac: r.get(4)?,
                message: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    // --- OTA Firmware Upgrade Progress Tracking (In-Memory) ---

    /// Records a newly queued firmware upgrade waiting for the next `/inform`.
    pub fn set_upgrade_queued(&self, mac: &str, old_ver: &str, target_ver: &str, est_secs: i64) {
        let mac = normalize_mac(mac);
        if mac.is_empty() {
            return;
        }
        let Ok(mut map) = self.upgrades.lock() else {
            return;
        };
        map.insert(
            mac,
            UpgradeRecord {
                old_version: old_ver.trim().to_string(),
                target_version: target_ver.trim().to_string(),
                stage: UpgradeStage::Queued,
                started_at: Utc::now(),
                delivering_at: None,
                completed_at: None,
                estimated_secs: est_secs.max(60),
                local_downloaded: false,
                entered_rebooting: false,
                max_percent: 5,
            },
        );
    }

    /// Transitions OTA state to delivering/downloading when the `upgrade` command is sent to the switch.
    pub fn set_upgrade_delivering(
        &self,
        mac: &str,
        old_ver: &str,
        target_ver: &str,
        est_secs: Option<i64>,
    ) {
        let mac = normalize_mac(mac);
        if mac.is_empty() {
            return;
        }
        let now = Utc::now();
        let Ok(mut map) = self.upgrades.lock() else {
            return;
        };
        let entry = map.entry(mac).or_insert_with(|| UpgradeRecord {
            old_version: old_ver.trim().to_string(),
            target_version: target_ver.trim().to_string(),
            stage: UpgradeStage::Delivering,
            started_at: now,
            delivering_at: Some(now),
            completed_at: None,
            estimated_secs: est_secs.unwrap_or(110).max(60),
            local_downloaded: false,
            entered_rebooting: false,
            max_percent: 12,
        });
        entry.stage = UpgradeStage::Delivering;
        entry.delivering_at = Some(now);
        entry.completed_at = None;
        entry.entered_rebooting = false;
        entry.max_percent = entry.max_percent.max(12);
        if !old_ver.trim().is_empty() && entry.old_version.is_empty() {
            entry.old_version = old_ver.trim().to_string();
        }
        if !target_ver.trim().is_empty() {
            entry.target_version = target_ver.trim().to_string();
        }
        if let Some(secs) = est_secs.filter(|&s| s >= 30) {
            entry.estimated_secs = secs;
        }
    }

    /// Updates the OTA duration estimate (`update_duration`) reported by the switch in `/inform` packets.
    pub fn update_upgrade_duration(&self, mac: &str, est_secs: i64) {
        if est_secs < 30 {
            return;
        }
        let mac = normalize_mac(mac);
        if let Ok(mut map) = self.upgrades.lock() {
            if let Some(rec) = map.get_mut(&mac) {
                rec.estimated_secs = est_secs;
            }
        }
    }

    /// Marks that the switch at the given IP has downloaded the local `.bin` image from the controller.
    pub fn mark_upgrade_local_download_by_ip(&self, peer_ip: &str) {
        let ip = peer_ip.trim();
        if ip.is_empty() {
            return;
        }
        let matching_macs: Vec<String> = self
            .list_devices()
            .unwrap_or_default()
            .into_iter()
            .filter(|d| d.ip.trim() == ip)
            .map(|d| normalize_mac(&d.mac))
            .collect();
        if matching_macs.is_empty() {
            return;
        }
        let now = Utc::now();
        if let Ok(mut map) = self.upgrades.lock() {
            for mac in matching_macs {
                if let Some(rec) = map.get_mut(&mac) {
                    rec.local_downloaded = true;
                    if rec.stage == UpgradeStage::Queued {
                        rec.stage = UpgradeStage::Delivering;
                        rec.delivering_at = Some(now);
                    }
                }
            }
        }
    }

    /// Marks the OTA upgrade as completed when the switch comes back online.
    pub fn set_upgrade_completed(&self, mac: &str, new_ver: &str) {
        let mac = normalize_mac(mac);
        if mac.is_empty() {
            return;
        }
        let now = Utc::now();
        let Ok(mut map) = self.upgrades.lock() else {
            return;
        };
        if let Some(rec) = map.get_mut(&mac) {
            rec.stage = UpgradeStage::Completed;
            rec.completed_at = Some(now);
            rec.max_percent = 100;
            if !new_ver.trim().is_empty() {
                rec.target_version = new_ver.trim().to_string();
            }
        }
    }

    /// Returns `true` if an OTA upgrade is already active or queued for the switch.
    pub fn has_active_upgrade(&self, mac: &str) -> bool {
        let mac = normalize_mac(mac);
        let Ok(map) = self.upgrades.lock() else {
            return false;
        };
        matches!(
            map.get(&mac).map(|r| r.stage),
            Some(UpgradeStage::Queued | UpgradeStage::Delivering)
        )
    }

    /// Computes the stage and strictly monotonic percentage of the OTA upgrade for the firmware UI.
    pub fn get_upgrade_progress(&self, dev: &Device) -> Option<UpgradeProgress> {
        let mac = normalize_mac(&dev.mac);
        let now = Utc::now();

        let progress = {
            let Ok(mut map) = self.upgrades.lock() else {
                return None;
            };
            let should_remove = match map.get(&mac) {
                Some(r) if r.stage == UpgradeStage::Completed => r
                    .completed_at
                    .map(|t| (now - t).num_seconds() > 60)
                    .unwrap_or(true),
                Some(r) if r.stage == UpgradeStage::Queued => {
                    (now - r.started_at).num_seconds() > 600
                }
                _ => false,
            };
            if should_remove {
                map.remove(&mac);
            }

            if let Some(r) = map.get_mut(&mac) {
                let est = r.estimated_secs.max(60);

                // Safety auto-completion: if the switch already reports a different version
                // from the starting one and is back connected, mark completed (100%) immediately.
                if r.stage == UpgradeStage::Delivering
                    && dev.state == "connected"
                    && !dev.version.is_empty()
                    && !r.old_version.is_empty()
                    && dev.version != r.old_version
                {
                    r.stage = UpgradeStage::Completed;
                    r.completed_at = Some(now);
                    r.max_percent = 100;
                    r.target_version = dev.version.clone();
                }

                match r.stage {
                    UpgradeStage::Completed => {
                        let t0 = r.delivering_at.unwrap_or(r.started_at);
                        let end = r.completed_at.unwrap_or(now);
                        let elapsed = (end - t0).num_seconds().max(0);
                        let ver = if !dev.version.is_empty() {
                            dev.version.clone()
                        } else {
                            r.target_version.clone()
                        };
                        Some(UpgradeProgress {
                            mac: mac.clone(),
                            target_version: ver.clone(),
                            old_version: r.old_version.clone(),
                            stage: "completed".into(),
                            stage_label: format!("Upgrade completed (v{ver})"),
                            percent: 100,
                            elapsed_secs: elapsed,
                            estimated_secs: est,
                            active: false,
                            local_downloaded: r.local_downloaded,
                        })
                    }
                    UpgradeStage::Queued => {
                        let elapsed = (now - r.started_at).num_seconds().max(0);
                        let pct = (5 + elapsed.min(6)) as u8;
                        r.max_percent = r.max_percent.max(pct).min(11);
                        Some(UpgradeProgress {
                            mac: mac.clone(),
                            target_version: r.target_version.clone(),
                            old_version: r.old_version.clone(),
                            stage: "queued".into(),
                            stage_label: "Queued — waiting for next /inform (within 10s)".into(),
                            percent: r.max_percent,
                            elapsed_secs: elapsed,
                            estimated_secs: est,
                            active: true,
                            local_downloaded: false,
                        })
                    }
                    UpgradeStage::Delivering => {
                        let t0 = r.delivering_at.unwrap_or(r.started_at);
                        let elapsed = (now - t0).num_seconds().max(0);
                        let since_seen = (now - dev.last_seen).num_seconds().max(0);

                        // Once shutdown for flash writing/reboot is detected, the latch
                        // prevents regressing back to the "downloading" stage.
                        if elapsed >= 20 && since_seen >= 15 {
                            r.entered_rebooting = true;
                        }

                        if r.entered_rebooting {
                            let reboot_span = (est - 20).max(30) as f64;
                            let frac = ((elapsed - 20).max(0) as f64 / reboot_span).clamp(0.0, 1.0);
                            let raw_pct = (68.0 + frac * 28.0).round() as u8;
                            r.max_percent = r.max_percent.max(raw_pct).clamp(68, 96);
                            Some(UpgradeProgress {
                                mac: mac.clone(),
                                target_version: r.target_version.clone(),
                                old_version: r.old_version.clone(),
                                stage: "rebooting".into(),
                                stage_label: "Writing flash and rebooting switch...".into(),
                                percent: r.max_percent,
                                elapsed_secs: elapsed,
                                estimated_secs: est,
                                active: true,
                                local_downloaded: r.local_downloaded,
                            })
                        } else if r.local_downloaded {
                            let dl_span = (est as f64 * 0.60).max(30.0);
                            let frac = (elapsed as f64 / dl_span).clamp(0.0, 1.0);
                            let raw_pct = (45.0 + frac * 23.0).round() as u8;
                            r.max_percent = r.max_percent.max(raw_pct).clamp(45, 68);
                            Some(UpgradeProgress {
                                mac: mac.clone(),
                                target_version: r.target_version.clone(),
                                old_version: r.old_version.clone(),
                                stage: "downloading".into(),
                                stage_label: "Local firmware downloaded — writing to flash..."
                                    .into(),
                                percent: r.max_percent,
                                elapsed_secs: elapsed,
                                estimated_secs: est,
                                active: true,
                                local_downloaded: true,
                            })
                        } else {
                            let dl_span = (est as f64 * 0.60).max(30.0);
                            let frac = (elapsed as f64 / dl_span).clamp(0.0, 1.0);
                            let raw_pct = (12.0 + frac * 56.0).round() as u8;
                            r.max_percent = r.max_percent.max(raw_pct).clamp(12, 68);
                            Some(UpgradeProgress {
                                mac: mac.clone(),
                                target_version: r.target_version.clone(),
                                old_version: r.old_version.clone(),
                                stage: "downloading".into(),
                                stage_label: "Downloading firmware and verifying integrity...".into(),
                                percent: r.max_percent,
                                elapsed_secs: elapsed,
                                estimated_secs: est,
                                active: true,
                                local_downloaded: false,
                            })
                        }
                    }
                }
            } else {
                None
            }
        };

        if progress.is_some() {
            return progress;
        }

        // Fallback if the controller was restarted while the switch was already in upgrading state
        if dev.state == "upgrading" {
            return Some(UpgradeProgress {
                mac,
                target_version: dev.latest_version.clone(),
                old_version: dev.version.clone(),
                stage: "downloading".into(),
                stage_label: "Firmware upgrade in progress...".into(),
                percent: 50,
                elapsed_secs: 0,
                estimated_secs: 110,
                active: true,
                local_downloaded: false,
            });
        }
        None
    }

    // --- Configuration Backup & Restore ---

    /// Exports all configurable controller settings, VLANs, switches (including AuthKeys),
    /// and per-port configurations into a portable `ConfigBackup` snapshot.
    /// Ephemeral topology/LAN hosts, events, captures, and runtime telemetry are excluded.
    pub fn export_config_backup(&self) -> Result<ConfigBackup> {
        let settings = self.get_settings()?;
        let vlans = self
            .list_vlans()?
            .into_iter()
            .map(|v| VlanBackup {
                vlan_id: v.vlan_id,
                name: v.name,
                subnet: v.subnet,
                color: v.color,
                is_default: v.is_default || v.vlan_id == 1,
                description: v.description,
            })
            .collect();

        let switches = self
            .list_devices()?
            .into_iter()
            .map(|d| SwitchBackup {
                mac: d.mac,
                name: d.name,
                model: d.model,
                platform: d.platform,
                display_model: d.display_model,
                ip: d.ip,
                auth_key: d.auth_key,
                inform_url: d.inform_url,
                led_enabled: d.led_enabled,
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
                ports: d
                    .ports
                    .into_iter()
                    .map(|p| PortBackup {
                        port_idx: p.port_idx,
                        name: p.name,
                        media: p.media,
                        enabled: p.enabled,
                        op_mode: p.op_mode,
                        mirror_src_port: p.mirror_src_port,
                        native_vlan_id: p.native_vlan_id,
                        tagged_vlan_mode: p.tagged_vlan_mode,
                        tagged_vlans: p.tagged_vlans,
                        excluded_vlans: p.excluded_vlans,
                        speed_mode: p.speed_mode,
                        poe_mode: p.poe_mode,
                        port_isolation: p.port_isolation,
                        flow_ctrl: p.flow_ctrl,
                        stp_port_mode: p.stp_port_mode,
                        stp_edge_mode: p.stp_edge_mode,
                        stp_bpdu_guard: p.stp_bpdu_guard,
                        loop_protect: p.loop_protect,
                        egress_limit_kbps: p.egress_limit_kbps,
                        storm_ctrl: p.storm_ctrl,
                        storm_bcast: p.storm_bcast,
                        storm_mcast: p.storm_mcast,
                        storm_ucast: p.storm_ucast,
                        lldp_med: p.lldp_med,
                    })
                    .collect(),
            })
            .collect();

        Ok(ConfigBackup {
            format: CONFIG_BACKUP_FORMAT.to_string(),
            schema_version: CONFIG_BACKUP_SCHEMA_VERSION,
            app_version: version::VERSION.to_string(),
            exported_at: Utc::now(),
            settings,
            vlans,
            switches,
        })
    }

    /// Atomically restores controller settings, VLANs, switches, and port configurations
    /// from a `ConfigBackup` snapshot. Preserves user accounts, sessions, firmware files,
    /// and discovered topology/LAN hosts.
    pub fn restore_config_backup(&self, backup: &ConfigBackup) -> Result<BackupRestoreSummary> {
        if backup.format != CONFIG_BACKUP_FORMAT {
            return Err(StoreError::InvalidInput(format!(
                "unsupported backup format '{}': expected '{}'",
                backup.format, CONFIG_BACKUP_FORMAT
            )));
        }
        if backup.schema_version == 0 || backup.schema_version > CONFIG_BACKUP_SCHEMA_VERSION {
            return Err(StoreError::InvalidInput(format!(
                "unsupported backup schema_version {}",
                backup.schema_version
            )));
        }
        for v in &backup.vlans {
            if v.vlan_id < 1 || v.vlan_id > 4094 {
                return Err(StoreError::InvalidInput(format!(
                    "invalid vlan_id in backup: {}",
                    v.vlan_id
                )));
            }
        }
        for sw in &backup.switches {
            let mac = normalize_mac(&sw.mac);
            if mac.is_empty() {
                return Err(StoreError::InvalidInput(
                    "switch entry in backup has an empty MAC address".into(),
                ));
            }
            for p in &sw.ports {
                if p.port_idx < 1 || p.port_idx > 64 {
                    return Err(StoreError::InvalidInput(format!(
                        "invalid port_idx {} for switch {}",
                        p.port_idx, mac
                    )));
                }
            }
        }

        let mut summary = BackupRestoreSummary::default();
        let now_str = format_ts(Utc::now());

        {
            let mut conn = self.lock()?;
            let tx = conn.transaction()?;

            // 1. Restore global controller settings
            let settings_pairs: [(&str, String); 7] = [
                ("site_name", backup.settings.site_name.clone()),
                (
                    "controller_inform_url",
                    backup.settings.controller_inform_url.clone(),
                ),
                (
                    "proxy_enabled",
                    bool_str(backup.settings.proxy_enabled).to_string(),
                ),
                (
                    "proxy_upstream_url",
                    backup.settings.proxy_upstream_url.clone(),
                ),
                (
                    "capture_enabled",
                    bool_str(backup.settings.capture_enabled).to_string(),
                ),
                (
                    "default_led_enabled",
                    bool_str(backup.settings.default_led_enabled).to_string(),
                ),
                ("scan_cidr", backup.settings.scan_cidr.clone()),
            ];
            for (k, v) in settings_pairs {
                tx.execute(
                    "INSERT INTO settings(key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![k, v],
                )?;
            }

            // 2. Restore VLANs (remove non-default VLANs not present in backup, upsert all backup VLANs)
            let mut keep_vlan_ids: Vec<i32> = Vec::with_capacity(backup.vlans.len() + 1);
            keep_vlan_ids.push(1);
            for v in &backup.vlans {
                if !keep_vlan_ids.contains(&v.vlan_id) {
                    keep_vlan_ids.push(v.vlan_id);
                }
                let color = if v.color.trim().is_empty() {
                    "#006FFF"
                } else {
                    v.color.trim()
                };
                let name = if v.name.trim().is_empty() {
                    format!("VLAN {}", v.vlan_id)
                } else {
                    v.name.trim().to_string()
                };
                let is_def = if v.vlan_id == 1 { 1 } else { 0 };
                tx.execute(
                    "
                    -- Upsert restored VLAN
                    INSERT INTO vlans(vlan_id, name, subnet, color, is_default, description)
                    VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                    ON CONFLICT(vlan_id) DO UPDATE SET
                        name = excluded.name,
                        subnet = excluded.subnet,
                        color = excluded.color,
                        is_default = CASE WHEN vlans.vlan_id = 1 THEN 1 ELSE excluded.is_default END,
                        description = excluded.description
                    ",
                    params![v.vlan_id, name, v.subnet, color, is_def, v.description],
                )?;
                summary.vlans_restored += 1;
            }
            {
                let mut stmt = tx.prepare("SELECT vlan_id FROM vlans WHERE vlan_id != 1")?;
                let existing_ids: Vec<i32> = stmt
                    .query_map([], |r| r.get::<_, i32>(0))?
                    .filter_map(|r| r.ok())
                    .collect();
                for vid in existing_ids {
                    if !keep_vlan_ids.contains(&vid) {
                        tx.execute("DELETE FROM vlans WHERE vlan_id = ?1", params![vid])?;
                    }
                }
            }

            // 3. Restore switches and their per-port configurations
            for sw in &backup.switches {
                let mac = normalize_mac(&sw.mac);
                let spec = if !sw.platform.trim().is_empty() {
                    normalize_model(&sw.platform)
                } else {
                    normalize_model(&sw.model)
                };
                let model = if sw.model.trim().is_empty() {
                    spec.code.clone()
                } else {
                    sw.model.trim().to_string()
                };
                let platform = if sw.platform.trim().is_empty() {
                    spec.platform.clone()
                } else {
                    sw.platform.trim().to_string()
                };
                let display_model = if sw.display_model.trim().is_empty() {
                    spec.display_name.clone()
                } else {
                    sw.display_model.trim().to_string()
                };
                let name = if sw.name.trim().is_empty() {
                    format!("{} ({})", spec.short_name, mac.chars().take(8).collect::<String>())
                } else {
                    sw.name.trim().to_string()
                };
                let expected_cfg = random_hex(8);
                let initial_state = if !sw.auth_key.trim().is_empty() {
                    "offline"
                } else {
                    "discovered"
                };
                let adopted_at: Option<&str> = if !sw.auth_key.trim().is_empty() {
                    Some(now_str.as_str())
                } else {
                    None
                };
                let stp_ver = if sw.stp_version.trim().is_empty() {
                    "rstp"
                } else {
                    sw.stp_version.trim()
                };
                let combo = if sw.combo_prefer.trim().is_empty() {
                    "auto"
                } else {
                    sw.combo_prefer.trim()
                };
                let ip_mode = if sw.ip_mode.trim().is_empty() {
                    "dhcp"
                } else {
                    sw.ip_mode.trim()
                };
                let netmask = if sw.static_netmask.trim().is_empty() {
                    "255.255.255.0"
                } else {
                    sw.static_netmask.trim()
                };
                let mgmt_vlan = if sw.management_vlan < 1 || sw.management_vlan > 4094 {
                    1
                } else {
                    sw.management_vlan
                };
                let mtu = if sw.mtu < 576 { 1500 } else { sw.mtu };

                tx.execute(
                    "
                    -- Upsert switch configuration from backup while preserving live telemetry
                    INSERT INTO devices(
                        mac, name, model, platform, display_model, ip, state, auth_key,
                        expected_cfg_version, inform_url, led_enabled,
                        management_vlan, jumbo_frames, mtu, stp_status, stp_version, stp_priority, combo_prefer,
                        ip_mode, static_ip, static_netmask, static_gateway, static_dns1,
                        last_seen, adopted_at, created_at
                    ) VALUES (
                        ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
                        ?9, ?10, ?11,
                        ?12, ?13, ?14, ?15, ?16, ?17, ?18,
                        ?19, ?20, ?21, ?22, ?23,
                        ?24, ?25, ?24
                    )
                    ON CONFLICT(mac) DO UPDATE SET
                        name = excluded.name,
                        model = COALESCE(NULLIF(excluded.model, ''), devices.model),
                        platform = COALESCE(NULLIF(excluded.platform, ''), devices.platform),
                        display_model = COALESCE(NULLIF(excluded.display_model, ''), devices.display_model),
                        auth_key = CASE WHEN excluded.auth_key != '' THEN excluded.auth_key ELSE devices.auth_key END,
                        expected_cfg_version = excluded.expected_cfg_version,
                        inform_url = COALESCE(NULLIF(excluded.inform_url, ''), devices.inform_url),
                        led_enabled = excluded.led_enabled,
                        management_vlan = excluded.management_vlan,
                        jumbo_frames = excluded.jumbo_frames,
                        mtu = excluded.mtu,
                        stp_status = excluded.stp_status,
                        stp_version = excluded.stp_version,
                        stp_priority = excluded.stp_priority,
                        combo_prefer = excluded.combo_prefer,
                        ip_mode = excluded.ip_mode,
                        static_ip = excluded.static_ip,
                        static_netmask = excluded.static_netmask,
                        static_gateway = excluded.static_gateway,
                        static_dns1 = excluded.static_dns1
                    ",
                    params![
                        mac,
                        name,
                        model,
                        platform,
                        display_model,
                        sw.ip,
                        initial_state,
                        sw.auth_key.trim(),
                        expected_cfg,
                        sw.inform_url,
                        bool_int(sw.led_enabled),
                        mgmt_vlan,
                        bool_int(sw.jumbo_frames),
                        mtu,
                        bool_int(sw.stp_status),
                        stp_ver,
                        sw.stp_priority,
                        combo,
                        ip_mode,
                        sw.static_ip,
                        netmask,
                        sw.static_gateway,
                        sw.static_dns1,
                        now_str,
                        adopted_at,
                    ],
                )?;
                summary.switches_restored += 1;

                // Ensure default physical ports exist for the switch model
                for idx in 1..=spec.port_count {
                    let media = if spec.has_combo_sfp && idx == spec.sfp_port_idx {
                        "10G SFP+"
                    } else if spec.has_uplink_10g && idx == spec.uplink_port_idx {
                        "10GbE"
                    } else {
                        "2.5GbE"
                    };
                    let default_poe = if spec.has_poe_out && idx <= 8 {
                        "auto"
                    } else {
                        "none"
                    };
                    tx.execute(
                        "
                        INSERT OR IGNORE INTO ports(device_mac, port_idx, name, media, poe_mode)
                        VALUES (?1, ?2, ?3, ?4, ?5)
                        ",
                        params![mac, idx, format!("Port {idx}"), media, default_poe],
                    )?;
                }

                // Restore per-port configurations while preserving live telemetry
                for p in &sw.ports {
                    let op_mode = if p.op_mode.trim().is_empty() {
                        "switch"
                    } else {
                        p.op_mode.trim()
                    };
                    let tagged_mode = if p.tagged_vlan_mode.trim().is_empty() {
                        "all"
                    } else {
                        p.tagged_vlan_mode.trim()
                    };
                    let speed_mode = if p.speed_mode.trim().is_empty() {
                        "auto"
                    } else {
                        p.speed_mode.trim()
                    };
                    let poe_mode = if p.poe_mode.trim().is_empty() {
                        "none"
                    } else {
                        p.poe_mode.trim()
                    };
                    let stp_edge = match p.stp_edge_mode.trim() {
                        "enabled" | "disabled" | "auto" => p.stp_edge_mode.trim(),
                        _ => "auto",
                    };
                    let native_vid = if p.native_vlan_id < 1 || p.native_vlan_id > 4094 {
                        1
                    } else {
                        p.native_vlan_id
                    };
                    let media = if p.media.trim().is_empty() {
                        "2.5GbE"
                    } else {
                        p.media.trim()
                    };
                    tx.execute(
                        "
                        -- Upsert port configuration from backup while preserving live telemetry
                        INSERT INTO ports(
                            device_mac, port_idx, name, media, enabled, op_mode, mirror_src_port,
                            native_vlan_id, tagged_vlan_mode, tagged_vlans, excluded_vlans,
                            speed_mode, poe_mode, port_isolation, flow_ctrl, stp_port_mode,
                            stp_edge_mode, stp_bpdu_guard, loop_protect,
                            egress_limit_kbps, storm_ctrl, storm_bcast, storm_mcast, storm_ucast, lldp_med
                        ) VALUES (
                            ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                            ?8, ?9, ?10, ?11,
                            ?12, ?13, ?14, ?15, ?16,
                            ?17, ?18, ?19,
                            ?20, ?21, ?22, ?23, ?24, ?25
                        )
                        ON CONFLICT(device_mac, port_idx) DO UPDATE SET
                            name = excluded.name,
                            media = COALESCE(NULLIF(excluded.media, ''), ports.media),
                            enabled = excluded.enabled,
                            op_mode = excluded.op_mode,
                            mirror_src_port = excluded.mirror_src_port,
                            native_vlan_id = excluded.native_vlan_id,
                            tagged_vlan_mode = excluded.tagged_vlan_mode,
                            tagged_vlans = excluded.tagged_vlans,
                            excluded_vlans = excluded.excluded_vlans,
                            speed_mode = excluded.speed_mode,
                            poe_mode = excluded.poe_mode,
                            port_isolation = excluded.port_isolation,
                            flow_ctrl = excluded.flow_ctrl,
                            stp_port_mode = excluded.stp_port_mode,
                            stp_edge_mode = excluded.stp_edge_mode,
                            stp_bpdu_guard = excluded.stp_bpdu_guard,
                            loop_protect = excluded.loop_protect,
                            egress_limit_kbps = excluded.egress_limit_kbps,
                            storm_ctrl = excluded.storm_ctrl,
                            storm_bcast = excluded.storm_bcast,
                            storm_mcast = excluded.storm_mcast,
                            storm_ucast = excluded.storm_ucast,
                            lldp_med = excluded.lldp_med
                        ",
                        params![
                            mac,
                            p.port_idx,
                            p.name,
                            media,
                            bool_int(p.enabled),
                            op_mode,
                            p.mirror_src_port,
                            native_vid,
                            tagged_mode,
                            p.tagged_vlans,
                            p.excluded_vlans,
                            speed_mode,
                            poe_mode,
                            bool_int(p.port_isolation),
                            bool_int(p.flow_ctrl),
                            bool_int(p.stp_port_mode),
                            stp_edge,
                            bool_int(p.stp_bpdu_guard),
                            bool_int(p.loop_protect),
                            p.egress_limit_kbps,
                            bool_int(p.storm_ctrl),
                            p.storm_bcast,
                            p.storm_mcast,
                            p.storm_ucast,
                            bool_int(p.lldp_med),
                        ],
                    )?;
                    summary.ports_restored += 1;
                }
            }

            tx.commit()?;
        }

        self.add_event(
            "info",
            "config",
            "",
            &format!(
                "Configuration backup restored: {} VLAN(s), {} switch(es), {} port(s)",
                summary.vlans_restored, summary.switches_restored, summary.ports_restored
            ),
        );

        Ok(summary)
    }
}

// --- SQLite Row Mappers ---

fn scan_device(r: &Row<'_>) -> rusqlite::Result<Device> {
    let led: i32 = r.get(19)?;
    let loc: i32 = r.get(20)?;
    let jumbo: i32 = r.get(22)?;
    let stp: i32 = r.get(24)?;
    Ok(Device {
        mac: r.get(0)?,
        name: r.get(1)?,
        model: r.get(2)?,
        platform: r.get(3)?,
        display_model: r.get(4)?,
        ip: r.get(5)?,
        version: r.get(6)?,
        state: r.get(7)?,
        auth_key: r.get(8)?,
        cfg_version: r.get(9)?,
        expected_cfg_version: r.get(10)?,
        inform_url: r.get(11)?,
        uptime: r.get(12)?,
        cpu_pct: r.get(13)?,
        mem_pct: r.get(14)?,
        temperature_c: r.get(15)?,
        power_input: r.get(16)?,
        poe_budget_w: r.get(17)?,
        poe_draw_w: r.get(18)?,
        led_enabled: led == 1,
        locating: loc == 1,
        management_vlan: r.get(21)?,
        jumbo_frames: jumbo == 1,
        mtu: r.get(23)?,
        stp_status: stp == 1,
        stp_version: r.get(25)?,
        stp_priority: r.get(26)?,
        combo_prefer: r.get(27)?,
        ip_mode: r.get(28)?,
        static_ip: r.get(29)?,
        static_netmask: r.get(30)?,
        static_gateway: r.get(31)?,
        static_dns1: r.get(32)?,
        latest_version: r.get(33)?,
        firmware_url: r.get(34)?,
        firmware_md5: r.get(35)?,
        last_seen: read_ts(r, 36)?,
        adopted_at: read_opt_ts(r, 37)?,
        created_at: read_ts(r, 38)?,
        ports: Vec::new(),
    })
}

fn scan_port(r: &Row<'_>) -> rusqlite::Result<Port> {
    let enabled: i32 = r.get(4)?;
    let iso: i32 = r.get(13)?;
    let flow: i32 = r.get(14)?;
    let stp_p: i32 = r.get(15)?;
    let storm: i32 = r.get(17)?;
    let lldp: i32 = r.get(21)?;
    let up: i32 = r.get(22)?;
    let duplex: i32 = r.get(24)?;
    let uplink: i32 = r.get(25)?;
    let poe_act: i32 = r.get(37)?;
    let sfp: i32 = r.get(40)?;
    let bpdu_guard: i32 = r.get(45)?;
    let loop_prot: i32 = r.get(46)?;
    Ok(Port {
        device_mac: r.get(0)?,
        port_idx: r.get(1)?,
        name: r.get(2)?,
        media: r.get(3)?,
        enabled: enabled == 1,
        op_mode: r.get(5)?,
        mirror_src_port: r.get(6)?,
        native_vlan_id: r.get(7)?,
        tagged_vlan_mode: r.get(8)?,
        tagged_vlans: r.get(9)?,
        excluded_vlans: r.get(10)?,
        speed_mode: r.get(11)?,
        poe_mode: r.get(12)?,
        port_isolation: iso == 1,
        flow_ctrl: flow == 1,
        stp_port_mode: stp_p == 1,
        stp_edge_mode: r.get(44)?,
        stp_bpdu_guard: bpdu_guard == 1,
        loop_protect: loop_prot == 1,
        egress_limit_kbps: r.get(16)?,
        storm_ctrl: storm == 1,
        storm_bcast: r.get(18)?,
        storm_mcast: r.get(19)?,
        storm_ucast: r.get(20)?,
        lldp_med: lldp == 1,
        link_up: up == 1,
        link_speed_mbps: r.get(23)?,
        full_duplex: duplex == 1,
        is_uplink: uplink == 1,
        stp_state: r.get(26)?,
        rx_bytes: r.get(27)?,
        tx_bytes: r.get(28)?,
        rx_packets: r.get(29)?,
        tx_packets: r.get(30)?,
        rx_rate_bps: r.get(31)?,
        tx_rate_bps: r.get(32)?,
        rx_errors: r.get(33)?,
        tx_errors: r.get(34)?,
        rx_dropped: r.get(35)?,
        tx_dropped: r.get(36)?,
        poe_active: poe_act == 1,
        poe_power_w: r.get(38)?,
        poe_voltage_v: r.get(39)?,
        sfp_found: sfp == 1,
        sfp_vendor: r.get(41)?,
        peer_label: r.get(42)?,
        last_connected_mac: r.get(43)?,
    })
}

fn scan_lan_host(r: &Row<'_>) -> rusqlite::Result<LANHost> {
    let online: i32 = r.get(8)?;
    let gw: i32 = r.get(9)?;
    let loc: i32 = r.get(10)?;
    Ok(LANHost {
        mac: r.get(0)?,
        ip: r.get(1)?,
        hostname: r.get(2)?,
        custom_name: r.get(3)?,
        vendor: r.get(4)?,
        device_type: r.get(5)?,
        open_ports: r.get(6)?,
        latency_ms: r.get(7)?,
        online: online == 1,
        is_gateway: gw == 1,
        is_local_host: loc == 1,
        switch_mac: r.get(11)?,
        switch_port: r.get(12)?,
        parent_mac: r.get(13)?,
        vlan_id: r.get(14)?,
        sources: r.get(15)?,
        notes: r.get(16)?,
        first_seen: read_ts(r, 17)?,
        last_seen: read_ts(r, 18)?,
    })
}

fn scan_capture(r: &Row<'_>) -> rusqlite::Result<InformCapture> {
    let flags: i64 = r.get(6)?;
    let ok: i32 = r.get(9)?;
    Ok(InformCapture {
        id: r.get(0)?,
        timestamp: read_ts(r, 1)?,
        mac: r.get(2)?,
        source_ip: r.get(3)?,
        direction: r.get(4)?,
        mode: r.get(5)?,
        flags: flags as u16,
        encryption: r.get(7)?,
        compression: r.get(8)?,
        decrypted_ok: ok == 1,
        raw_hex_header: r.get(10)?,
        payload_json: r.get(11)?,
        error_msg: r.get(12)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Datelike;
    use tempfile::tempdir;

    #[test]
    fn test_parse_timestamp_formats() {
        let cases = [
            "2026-12-20T08:02:12Z",
            "2026-12-20T08:02:12.123456789+00:00",
            "2026-12-20 08:02:12.123 +0000 UTC",
            "2026-12-20 08:02:12.970732635 +0000 UTC",
            "2026-12-20 08:02:12 +0000 UTC",
            "2026-12-20 08:02:12.123 +0000 UTC m=+15.23",
            "2026-12-20 08:02:12",
            "2026-12-20 08:02:12.456789",
        ];
        for raw in cases {
            let dt = parse_timestamp(raw).unwrap_or_else(|| panic!("parsing failed for: {raw}"));
            assert_eq!(dt.year(), 2026, "wrong year for {raw}");
            assert_eq!(dt.month(), 12, "wrong month for {raw}");
            assert_eq!(dt.day(), 20, "wrong day for {raw}");
        }
        assert!(parse_timestamp("").is_none());
    }

    #[test]
    fn test_store_lifecycle() {
        let s = Store::open(":memory:").expect("open in-memory sqlite");

        // Default VLAN 1
        let vlans = s.list_vlans().expect("list_vlans");
        assert_eq!(vlans.len(), 1);
        assert_eq!(vlans[0].vlan_id, 1);

        // Add VLAN 20 and block deletion of VLAN 1
        s.upsert_vlan(&NetworkVLAN {
            id: 0,
            vlan_id: 20,
            name: "IoT".into(),
            subnet: "10.0.20.0/24".into(),
            color: "#10B981".into(),
            is_default: false,
            description: "IoT Network".into(),
        })
        .expect("upsert_vlan");
        assert!(s.delete_vlan(1).is_err());

        // Flex 2.5G 8 PoE (USWED37) -> 10 ports (1-8 2.5G PoE auto + 9 10GbE + 10 SFP+)
        let mac = "74:ac:b9:25:08:01";
        s.upsert_device(&Device {
            mac: mac.into(),
            name: "Lab Switch".into(),
            model: "USWED37".into(),
            ip: "192.168.0.42".into(),
            state: "pending".into(),
            ..Default::default()
        })
        .expect("upsert_device USWED37");

        let dev = s.get_device(mac).expect("get_device").expect("device present");
        assert_eq!(dev.ports.len(), 10);
        assert_eq!(dev.ports[8].media, "10GbE");
        assert_eq!(dev.ports[9].media, "SFP+");
        assert_eq!(dev.ports[0].poe_mode, "auto");

        // Platform change clears stale firmware metadata
        s.update_device_firmware_info(mac, "2.1.9", "http://fw.test/bin", "deadbeef")
            .expect("update_device_firmware_info");
        s.upsert_device(&Device {
            mac: mac.into(),
            model: "USWED36".into(),
            platform: "USWED36".into(),
            state: "connected".into(),
            ..Default::default()
        })
        .expect("upsert_device platform change");
        let dev_changed = s.get_device(mac).unwrap().unwrap();
        assert_eq!(dev_changed.platform, "USWED36");
        assert!(dev_changed.latest_version.is_empty());
        assert!(dev_changed.firmware_url.is_empty());
        assert!(dev_changed.firmware_md5.is_empty());

        // Flex 2.5G 5 (USM25G5 / USWED35) -> 5 2.5GbE ports
        let mini_mac = "74:ac:b9:25:05:01";
        s.upsert_device(&Device {
            mac: mini_mac.into(),
            name: "Mini Switch".into(),
            model: "USM25G5".into(),
            ip: "192.168.0.66".into(),
            state: "pending".into(),
            ..Default::default()
        })
        .expect("upsert_device USM25G5");
        let mini = s.get_device(mini_mac).unwrap().unwrap();
        assert_eq!(mini.model, "USW-Flex-2.5G-5");
        assert_eq!(mini.platform, "USWED35");
        assert_eq!(mini.ports.len(), 5);

        // Device adoption
        let adopted = s.adopt_device(mac).expect("adopt_device");
        assert_eq!(adopted.state, "adopting");
        assert_eq!(adopted.auth_key.len(), 32);
        assert!(adopted.adopted_at.is_some());

        // Inform telemetry batch + uplink clear + host FDB link
        s.upsert_lan_host(&LANHost {
            mac: "aa:bb:cc:dd:ee:01".into(),
            ip: "192.168.0.1".into(),
            hostname: "router.lan".into(),
            vendor: "MikroTik".into(),
            device_type: "gateway".into(),
            online: true,
            is_gateway: true,
            switch_mac: mac.into(),
            switch_port: 9,
            vlan_id: 1,
            ..Default::default()
        })
        .expect("upsert_lan_host gateway");

        let mut p1 = dev.ports[0].clone();
        p1.link_up = true;
        p1.link_speed_mbps = 2500;
        p1.rx_bytes = 12345;
        s.apply_inform_port_batch(
            mac,
            &[p1],
            &[UplinkClear {
                port_idx: 9,
                keep_gateway_mac: "aa:bb:cc:dd:ee:01".into(),
            }],
            &[HostPortLink {
                host_mac: "aa:bb:cc:dd:ee:02".into(),
                port_idx: 1,
                only_if_unset: false,
                vlan_id: 1,
            }],
        )
        .expect("apply_inform_port_batch");

        let p1_after = s.get_port(mac, 1).unwrap().unwrap();
        assert!(p1_after.link_up);
        assert_eq!(p1_after.rx_bytes, 12345);
        let hosts = s.list_lan_hosts().expect("list_lan_hosts");
        assert_eq!(hosts.len(), 2);
        assert!(hosts[0].is_gateway);
        let (gw_mac, gw_sw, _) = s.get_gateway_and_local_macs();
        assert_eq!(gw_mac, "aa:bb:cc:dd:ee:01");
        assert_eq!(gw_sw, mac);

        // Queued commands
        s.enqueue_command(mac, "restart", "").expect("enqueue_command");
        let cmd = s.pop_next_command(mac).expect("pop_next_command").unwrap();
        assert_eq!(cmd.cmd, "restart");
        assert_eq!(cmd.args_json, "{}");
        assert!(s.pop_next_command(mac).unwrap().is_none());

        // Cap captures (250) and events (300)
        for i in 0..260 {
            s.add_capture(&InformCapture {
                id: 0,
                timestamp: Utc::now(),
                mac: mac.into(),
                source_ip: "192.168.0.42".into(),
                direction: "in".into(),
                mode: "controller".into(),
                flags: 1,
                encryption: "aes-cbc".into(),
                compression: "zlib".into(),
                decrypted_ok: true,
                raw_hex_header: format!("{i:04x}"),
                payload_json: "{}".into(),
                error_msg: String::new(),
            })
            .expect("add_capture");
        }
        {
            let conn = s.lock().unwrap();
            let cap_count: usize = conn
                .query_row("SELECT COUNT(*) FROM inform_captures", [], |r| r.get(0))
                .unwrap();
            assert!(cap_count <= MAX_CAPTURES);
        }

        // Users and session cap (20)
        let u = s
            .create_user("admin", "hashed-pw", "admin")
            .expect("create_user");
        let tok = s
            .create_session(u.id, Duration::hours(1))
            .expect("create_session");
        let sess = s.get_session(&tok).expect("get_session").expect("valid session");
        assert_eq!(sess.username, "admin");

        for _ in 0..25 {
            s.create_session(u.id, Duration::days(365))
                .expect("create_session cap");
        }
        {
            let conn = s.lock().unwrap();
            let sess_count: usize = conn
                .query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))
                .unwrap();
            assert!(sess_count <= MAX_SESSIONS);
        }
    }

    #[test]
    fn test_legacy_sessions_migration() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("legacy.db");
        let db_str = db_path.to_str().unwrap();

        {
            let raw = Connection::open(db_str).expect("open raw legacy db");
            raw.execute_batch(
                "
                CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'admin', created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP);
                CREATE TABLE sessions (token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires_at DATETIME NOT NULL);
                INSERT INTO users (id, username, password_hash) VALUES (1, 'admin', 'hash');
                INSERT INTO sessions (token, user_id, expires_at) VALUES ('oldtok', 1, '2099-01-01 00:00:00');
                INSERT INTO sessions (token, user_id, expires_at) VALUES ('gotok', 1, '2099-01-01 12:34:56.789 +0000 UTC');
                ",
            )
            .expect("seed legacy db");
        }

        let s = Store::open(db_str).expect("open migrated store");
        let tok = s
            .create_session(1, Duration::hours(1))
            .expect("create_session after migration");
        assert!(s.get_session(&tok).expect("get new session").is_some());
        assert!(s.get_session("oldtok").expect("get legacy session").is_some());
        assert!(s.get_session("gotok").expect("get go-ts session").is_some());
    }

    #[test]
    fn test_port_7_4_flags_persistence_and_ota_progress_lifecycle() {
        let s = Store::open(":memory:").expect("in-memory store");
        let mac = "8c:ed:e1:12:94:bd";
        let dev = Device {
            mac: mac.into(),
            name: "USW-Flex-2.5G-8".into(),
            model: "USW-Flex-2.5G-8".into(),
            platform: "USWED36".into(),
            ip: "192.168.0.3".into(),
            version: "2.1.8.971".into(),
            state: "connected".into(),
            last_seen: Utc::now(),
            ..Default::default()
        };
        s.upsert_device(&dev).expect("upsert device");

        // Verify defaults of new 7.4+ flags on newly created port
        let mut p1 = s.get_port(mac, 1).unwrap().unwrap();
        assert_eq!(p1.stp_edge_mode, "auto");
        assert!(!p1.stp_bpdu_guard);
        assert!(!p1.loop_protect);

        // Round-trip persistence
        p1.stp_edge_mode = "enabled".into();
        p1.stp_bpdu_guard = true;
        p1.loop_protect = true;
        s.update_port_config(&p1).expect("update port config");

        let p1_saved = s.get_port(mac, 1).unwrap().unwrap();
        assert_eq!(p1_saved.stp_edge_mode, "enabled");
        assert!(p1_saved.stp_bpdu_guard);
        assert!(p1_saved.loop_protect);

        // Normalize invalid value -> "auto"
        let mut p2 = s.get_port(mac, 2).unwrap().unwrap();
        p2.stp_edge_mode = "invalid-value".into();
        s.update_port_config(&p2).expect("update port 2");
        assert_eq!(s.get_port(mac, 2).unwrap().unwrap().stp_edge_mode, "auto");

        // Full OTA progress lifecycle: queued -> downloading -> local download -> rebooting -> completed
        assert!(s.get_upgrade_progress(&dev).is_none());
        assert!(!s.has_active_upgrade(mac));

        s.set_upgrade_queued(mac, "2.1.8.971", "7.4.12.1073", 110);
        assert!(s.has_active_upgrade(mac));
        let prog_q = s.get_upgrade_progress(&dev).unwrap();
        assert_eq!(prog_q.stage, "queued");
        assert!(prog_q.active);
        assert!(prog_q.percent >= 5 && prog_q.percent <= 11);

        s.set_upgrade_delivering(mac, "2.1.8.971", "7.4.12.1073", Some(110));
        let prog_d = s.get_upgrade_progress(&dev).unwrap();
        assert_eq!(prog_d.stage, "downloading");
        assert_eq!(prog_d.estimated_secs, 110);
        assert!(prog_d.percent >= 12);

        s.mark_upgrade_local_download_by_ip("192.168.0.3");
        let prog_dl = s.get_upgrade_progress(&dev).unwrap();
        assert!(prog_dl.local_downloaded);
        assert!(prog_dl.percent >= 45);

        // Simulate rebooting stage: delivering_at 40s ago and last_seen 25s ago
        {
            let mut map = s.upgrades.lock().unwrap();
            if let Some(rec) = map.get_mut(mac) {
                rec.delivering_at = Some(Utc::now() - Duration::seconds(40));
            }
        }
        let mut dev_rebooting = dev.clone();
        dev_rebooting.last_seen = Utc::now() - Duration::seconds(25);
        let prog_r = s.get_upgrade_progress(&dev_rebooting).unwrap();
        assert_eq!(prog_r.stage, "rebooting");
        assert!(prog_r.percent >= 68 && prog_r.percent <= 96);

        // Monotonicity: if an inform arrives before state change, progress must NEVER regress
        let mut dev_seen_again = dev_rebooting.clone();
        dev_seen_again.state = "upgrading".into();
        dev_seen_again.last_seen = Utc::now();
        let prog_mono = s.get_upgrade_progress(&dev_seen_again).unwrap();
        assert_eq!(prog_mono.stage, "rebooting");
        assert!(prog_mono.percent >= prog_r.percent);

        // Auto-completion if reported version changed and switch is back connected
        let mut dev_auto_done = dev.clone();
        dev_auto_done.state = "connected".into();
        dev_auto_done.version = "7.4.12.1073".into();
        let prog_c = s.get_upgrade_progress(&dev_auto_done).unwrap();
        assert_eq!(prog_c.stage, "completed");
        assert_eq!(prog_c.percent, 100);
        assert!(!prog_c.active);
        assert!(!s.has_active_upgrade(mac));
    }

    #[test]
    fn test_config_backup_export_and_restore_roundtrip() {
        let s1 = Store::open(":memory:").unwrap();

        // Configure global settings
        let mut st = s1.get_settings().unwrap();
        st.site_name = "Studio Lab".into();
        st.controller_inform_url = "http://controller.lan:8080/inform".into();
        st.scan_cidr = "192.168.10.0/24,192.168.20.0/24".into();
        st.capture_enabled = true;
        st.default_led_enabled = false;
        s1.save_settings(&st).unwrap();

        // Configure custom VLANs
        s1.upsert_vlan(&NetworkVLAN {
            id: 0,
            vlan_id: 20,
            name: "IoT".into(),
            subnet: "192.168.20.0/24".into(),
            color: "#10B981".into(),
            is_default: false,
            description: "Isolated IoT".into(),
        })
        .unwrap();

        // Configure a switch and custom port settings
        let mac = "8c:ed:e1:11:22:33";
        s1.upsert_device(&Device {
            mac: mac.into(),
            name: "Core Flex 8".into(),
            model: "USW-Flex-2.5G-8".into(),
            platform: "USWED36".into(),
            display_model: "USW Flex 2.5G 8".into(),
            ip: "192.168.10.5".into(),
            state: "connected".into(),
            auth_key: "deadbeef00112233445566778899aabb".into(),
            led_enabled: false,
            management_vlan: 1,
            jumbo_frames: true,
            mtu: 9000,
            stp_status: true,
            stp_version: "rstp".into(),
            stp_priority: 4096,
            combo_prefer: "sfp".into(),
            ip_mode: "static".into(),
            static_ip: "192.168.10.5".into(),
            static_netmask: "255.255.255.0".into(),
            static_gateway: "192.168.10.1".into(),
            static_dns1: "1.1.1.1".into(),
            ..Default::default()
        })
        .unwrap();

        let mut p2 = s1.get_port(mac, 2).unwrap().unwrap();
        p2.name = "NAS 2.5G".into();
        p2.native_vlan_id = 20;
        p2.tagged_vlan_mode = "block_all".into();
        p2.stp_edge_mode = "enabled".into();
        p2.stp_bpdu_guard = true;
        p2.loop_protect = true;
        p2.port_isolation = true;
        s1.update_port_config(&p2).unwrap();

        // Export backup and serialize/deserialize through JSON
        let exported = s1.export_config_backup().unwrap();
        let json = serde_json::to_string_pretty(&exported).unwrap();
        let parsed: ConfigBackup = serde_json::from_str(&json).unwrap();

        // Restore into a fresh Store that has an unrelated LAN host (topology) and an extra VLAN
        let s2 = Store::open(":memory:").unwrap();
        s2.upsert_vlan(&NetworkVLAN {
            id: 0,
            vlan_id: 99,
            name: "Temporary".into(),
            subnet: String::new(),
            color: "#EF4444".into(),
            is_default: false,
            description: String::new(),
        })
        .unwrap();
        s2.upsert_lan_host(&LANHost {
            mac: "aa:bb:cc:dd:ee:01".into(),
            ip: "192.168.10.99".into(),
            hostname: "keep-topology-host".into(),
            online: true,
            ..Default::default()
        })
        .unwrap();

        let summary = s2.restore_config_backup(&parsed).unwrap();
        assert_eq!(summary.vlans_restored, 2);
        assert_eq!(summary.switches_restored, 1);
        assert_eq!(summary.ports_restored, 10);

        // Verify restored settings
        let st2 = s2.get_settings().unwrap();
        assert_eq!(st2.site_name, "Studio Lab");
        assert_eq!(st2.controller_inform_url, "http://controller.lan:8080/inform");
        assert_eq!(st2.scan_cidr, "192.168.10.0/24,192.168.20.0/24");
        assert!(st2.capture_enabled);
        assert!(!st2.default_led_enabled);

        // Verify VLANs (VLAN 99 removed, VLAN 1 & 20 present)
        let vlans2 = s2.list_vlans().unwrap();
        assert_eq!(vlans2.len(), 2);
        assert!(vlans2.iter().any(|v| v.vlan_id == 20 && v.name == "IoT"));
        assert!(!vlans2.iter().any(|v| v.vlan_id == 99));

        // Verify switch & AuthKey & port configuration
        let dev2 = s2.get_device(mac).unwrap().unwrap();
        assert_eq!(dev2.name, "Core Flex 8");
        assert_eq!(dev2.auth_key, "deadbeef00112233445566778899aabb");
        assert_eq!(dev2.stp_priority, 4096);
        assert_eq!(dev2.combo_prefer, "sfp");
        assert!(dev2.jumbo_frames);
        assert_eq!(dev2.mtu, 9000);
        assert_eq!(dev2.ip_mode, "static");
        assert!(!dev2.expected_cfg_version.is_empty());

        let restored_p2 = s2.get_port(mac, 2).unwrap().unwrap();
        assert_eq!(restored_p2.name, "NAS 2.5G");
        assert_eq!(restored_p2.native_vlan_id, 20);
        assert_eq!(restored_p2.tagged_vlan_mode, "block_all");
        assert_eq!(restored_p2.stp_edge_mode, "enabled");
        assert!(restored_p2.stp_bpdu_guard);
        assert!(restored_p2.loop_protect);
        assert!(restored_p2.port_isolation);

        // Verify topology LAN hosts were preserved untouched
        let hosts2 = s2.list_lan_hosts().unwrap();
        assert_eq!(hosts2.len(), 1);
        assert_eq!(hosts2[0].hostname, "keep-topology-host");

        // Reject invalid backup format
        let mut bad = parsed;
        bad.format = "wrong-format".into();
        assert!(s2.restore_config_backup(&bad).is_err());
    }
}
