//! Runtime configuration for SwitchLite (environment variables, CLI flags, and cross-platform DB paths).

use std::env;
use std::path::{Path, PathBuf};

/// Startup parameters for the SwitchLite controller (CLI and Tauri desktop app).
#[derive(Debug, Clone)]
pub struct Config {
    /// HTTP address for the local Web UI (e.g., `127.0.0.1:8443` or `0.0.0.0:8443`).
    pub web_addr: String,
    /// HTTP address for the `/inform` endpoint and LAN firmware server (e.g., `0.0.0.0:8080`).
    pub inform_addr: String,
    /// Path to the SQLite database file (or `:memory:` for tests).
    pub db_path: String,
    /// Enables the UDP :10001 listener for Ubiquiti L2 discovery.
    pub enable_discover: bool,
    /// Enables verbose logging for each `/inform` packet.
    pub debug: bool,
    /// Prints the version and exits immediately (CLI only).
    pub show_version: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            // Default to loopback (127.0.0.1) for security; use -web :8443 to expose on the LAN.
            web_addr: env_or_legacy("SWITCHLITE_WEB_ADDR", "LITE_UOS_WEB_ADDR", "127.0.0.1:8443"),
            inform_addr: env_or_legacy(
                "SWITCHLITE_INFORM_ADDR",
                "LITE_UOS_INFORM_ADDR",
                "0.0.0.0:8080",
            ),
            db_path: env_or_legacy("SWITCHLITE_DB_PATH", "LITE_UOS_DB_PATH", &default_db_path()),
            enable_discover: env_or_legacy("SWITCHLITE_DISCOVERY", "LITE_UOS_DISCOVERY", "true")
                == "true",
            debug: env_or_legacy("SWITCHLITE_DEBUG", "LITE_UOS_DEBUG", "false") == "true",
            show_version: false,
        }
    }
}

impl Config {
    /// Reads configuration from environment variables with CLI argument overrides.
    pub fn from_env_and_args() -> Self {
        let mut cfg = Self::default();
        let args: Vec<String> = env::args().skip(1).collect();
        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "-web" | "--web" => {
                    if let Some(v) = args.get(i + 1) {
                        cfg.web_addr = normalize_bind_addr(v);
                        i += 1;
                    }
                }
                "-inform" | "--inform" => {
                    if let Some(v) = args.get(i + 1) {
                        cfg.inform_addr = normalize_bind_addr(v);
                        i += 1;
                    }
                }
                "-db" | "--db" => {
                    if let Some(v) = args.get(i + 1) {
                        cfg.db_path = v.clone();
                        i += 1;
                    }
                }
                "-discovery" | "--discovery" => {
                    if let Some(v) = args.get(i + 1) {
                        cfg.enable_discover = v == "true" || v == "1";
                        i += 1;
                    }
                }
                "-no-discovery" | "--no-discovery" => cfg.enable_discover = false,
                "-debug" | "--debug" => cfg.debug = true,
                "-version" | "--version" | "-V" => cfg.show_version = true,
                _ => {}
            }
            i += 1;
        }
        cfg.web_addr = normalize_bind_addr(&cfg.web_addr);
        cfg.inform_addr = normalize_bind_addr(&cfg.inform_addr);
        cfg
    }

    /// Returns the local firmware directory adjacent to the SQLite database.
    pub fn firmware_dir(&self) -> PathBuf {
        if self.db_path == ":memory:" {
            return PathBuf::from("./data/firmware");
        }
        PathBuf::from(&self.db_path)
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("firmware")
    }
}

/// Normalizes Go-style bind addresses (e.g., `:8443` → `0.0.0.0:8443`).
pub fn normalize_bind_addr(addr: &str) -> String {
    let trimmed = addr.trim();
    if let Some(port) = trimmed.strip_prefix(':') {
        format!("0.0.0.0:{port}")
    } else {
        trimmed.to_string()
    }
}

/// Returns the base data directory for the current operating system.
fn os_data_root() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = env::var("HOME") {
            if !home.is_empty() {
                return Some(
                    PathBuf::from(home)
                        .join("Library")
                        .join("Application Support"),
                );
            }
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        if let Ok(xdg) = env::var("XDG_DATA_HOME") {
            if !xdg.is_empty() {
                return Some(PathBuf::from(xdg));
            }
        }
        if let Ok(home) = env::var("HOME") {
            if !home.is_empty() {
                return Some(PathBuf::from(home).join(".local").join("share"));
            }
        }
    }

    None
}

/// Returns the default database path for the current operating system:
/// - macOS: `~/Library/Application Support/switchlite/switchlite.db`
/// - Linux: `$XDG_DATA_HOME/switchlite/switchlite.db` or `~/.local/share/switchlite/switchlite.db`
pub fn default_db_path() -> String {
    if let Some(root) = os_data_root() {
        return root
            .join("switchlite")
            .join("switchlite.db")
            .to_string_lossy()
            .into_owned();
    }
    "./data/switchlite.db".to_string()
}

fn env_or_legacy(key: &str, legacy_key: &str, fallback: &str) -> String {
    env::var(key)
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| env::var(legacy_key).ok().filter(|v| !v.is_empty()))
        .unwrap_or_else(|| fallback.to_string())
}
