//! Version and build metadata injected at compile time.

/// Current SwitchLite version (from `Cargo.toml` / `VERSION`).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// UTC build timestamp (optional via the `SWITCHLITE_BUILD_TIME` environment variable).
pub const BUILD_TIME: &str = match option_env!("SWITCHLITE_BUILD_TIME") {
    Some(t) => t,
    None => "dev",
};

/// Returns a human-readable string with the version and build timestamp.
pub fn full() -> String {
    if BUILD_TIME == "dev" {
        format!("switchlite v{VERSION} (dev)")
    } else {
        format!("switchlite v{VERSION} (built {BUILD_TIME})")
    }
}
