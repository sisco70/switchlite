//! Build script for `switchlite-core`: ensures `SWITCHLITE_BUILD_TIME` is always populated.

use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=SWITCHLITE_BUILD_TIME");
    println!("cargo:rerun-if-env-changed=LITE_UOS_BUILD_TIME");
    for var in ["SWITCHLITE_BUILD_TIME", "LITE_UOS_BUILD_TIME"] {
        if let Ok(v) = std::env::var(var) {
            if !v.trim().is_empty() {
                println!("cargo:rustc-env=SWITCHLITE_BUILD_TIME={}", v.trim());
                return;
            }
        }
    }
    if let Ok(out) = Command::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
    {
        if out.status.success() {
            let ts = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !ts.is_empty() {
                println!("cargo:rustc-env=SWITCHLITE_BUILD_TIME={ts}");
            }
        }
    }
}
