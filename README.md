![SwitchLite](docs/icons/switchlite-banner.svg)

[![Version](https://img.shields.io/github/v/tag/sisco70/switchlite?label=version&color=006FFF)](https://github.com/sisco70/switchlite/releases)
[![Rust](https://img.shields.io/badge/Rust-2024_Edition-orange?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Tauri v2](https://img.shields.io/badge/Tauri-v2_Native_WebView-24C8DB?logo=tauri&logoColor=white)](https://v2.tauri.app/)
[![Platforms](https://img.shields.io/badge/Platforms-Linux_%7C_macOS-slate)](#building-from-source)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Support on Ko-fi](https://img.shields.io/badge/Support%20on-Ko--fi-FF5E5B?logo=ko-fi&logoColor=white)](https://ko-fi.com/sisco70)

Lightweight, standalone desktop and headless CLI controller written in **Rust** and **Tauri v2**, designed to manage **Ubiquiti UniFi Flex 2.5G** managed switches locally — without Java, MongoDB, Docker, Electron, or a permanently running cloud/background service.

- **Truly lightweight (~5 MB package)**: pure Rust (`axum` + `tokio` + bundled `SQLite`) and Tauri v2 using the OS native WebView (WebKitGTK / WKWebView — no Chromium/Electron, no Node.js runtime).
- **On-demand operation**: open SwitchLite only when you need to inspect or configure your switches; closing the window shuts down all listeners cleanly while switches keep their configuration in NVS/flash and reconnect automatically within ~10–15 seconds on next launch.
- **Secure by default**: the Web UI binds exclusively to `127.0.0.1:8443` (loopback-only), while only the encrypted AES-128-GCM `/inform` endpoint (`:8080`) and optional L2 discovery (`UDP :10001`) listen on the LAN.
- **Full VLAN, STP & OTA control**: IEEE 802.1Q VLAN matrix, RSTP/BPDU Guard/Loop Protection (`v7.4+`), local/official OTA firmware upgrades with live progress, multi-VLAN topology map, and portable JSON configuration backup & restore.
- **Self-contained local database**: everything lives in a single SQLite file with zero external database servers.

> [!CAUTION]
> **Disclaimer of Liability — Use at Your Own Risk:** SwitchLite is provided **"AS IS"**, without warranty of any kind (see [LICENSE](LICENSE) Sections 7–8 and [NOTICE](NOTICE)). Configuring switches, VLANs, STP/Loop Protection, PoE, or flashing firmware carries inherent risks; the author (`sisco70`) disclaims any liability for hardware damage, bricked devices, outages, or data loss. Always maintain physical/recovery access to your hardware.

> [!NOTE]
> **Trademark & Non-Affiliation Notice:** SwitchLite is an independent open-source project and is **not affiliated with, endorsed by, or supported by Ubiquiti Inc.** *"Ubiquiti"*, *"UniFi"*, *"UniFi OS"*, and *"Flex"* are trademarks of Ubiquiti Inc., used strictly for descriptive and interoperability purposes. SwitchLite does not include or redistribute any proprietary Ubiquiti firmware or software.

---

## Overview

![SwitchLite Switch Management](docs/switch-management.png)

1. **Discovery / Adoption**: point your switch's `set-inform` URL to `http://<your-host-ip>:8080/inform` (via SSH or DHCP Option 43), or click **Adopt** directly in SwitchLite after L2 discovery (`UDP :10001`).
2. **Provisioning**: any change to VLANs, port settings, STP, or switch metadata generates a verified `system_cfg` / `mgmt_cfg` payload delivered on the next `/inform` heartbeat (~10s).
3. **Inspection**: preview the exact `setparam` payload sent to your switch at any time under **Device Detail → Provisioning Preview (`system_cfg`)**.

---

## Supported Hardware

| Model | Platform ID | Ports | Verified Firmware |
| :--- | :--- | :--- | :--- |
| **USW-Flex-2.5G-5** | `USWED35` | 5 × 2.5GbE | `v2.1.8.971`, `v7.4.12.1073+` |
| **USW-Flex-2.5G-8** | `USWED36` | 8 × 2.5GbE + Combo 10G RJ45 / SFP+ | `v2.1.8.971`, `v7.4.12.1073+` |
| **USW-Flex-2.5G-8-PoE** | `USWED37` | 8 × 2.5GbE PoE++ + Combo 10G RJ45 / SFP+ | `v2.1.8.971`, `v7.4.12.1073+` |

> Compatibility with firmware `v2.1.8` and `v7.4.12+` is handled automatically: firmware `7.4+` keys (`stp.edge`, `stp.bpdu_guard`, `keepalive`) are emitted only on switches running `>= 7.0.0` (or when explicitly customized), keeping `v2.1.8` provisioning 100% backward compatible.

---

## Key Features

- **Interactive Hardware Faceplate & Live Telemetry**: real-time link speed badges (`10G`, `2.5G`, `1G`, `100M`, `10M`), live RX/TX throughput, error/drop counters, CPU/RAM/uptime, PoE draw, SFP+ detection, Locate LED toggle (`set-locate` / `unset-locate`), chassis LED control, and safe soft reboot.
- **Intuitive IEEE 802.1Q VLAN Manager**: unified Member + PVID matrix per port (Access, Trunk, Hybrid) with instant one-click presets (`Trunk (All)` / `Access (PVID only)`) and live `system_cfg` provisioning preview.
- **Full Switch & Per-Port Controls (with built-in `?` help popovers)**:
  - **Global**: Management VLAN, RSTP/STP version & bridge priority, Jumbo Frames (MTU 9216), 10G Combo port preference (RJ45 vs SFP+), DHCP / Static IP.
  - **Per-port**: Port Mirroring, Port Isolation, Flow Control (802.3x), RSTP/STP, LLDP-MED, Egress Rate Limit, Storm Control (Bcast/Mcast/Ucast), plus **`v7.4+` STP Edge Port (PortFast), BPDU Guard, and Loop Protection (`keepalive`)**.
- **OTA Firmware Management with Live Progress**:
  - Checks the official Ubiquiti release feed (`fw-update.ubnt.com`) per exact platform (`USWED35` / `USWED36` / `USWED37`).
  - Upload and serve local `.bin` images directly over LAN (`/dl/firmware/<file>`) with MD5/SHA-256 verification and platform mismatch protection.
  - Live per-switch OTA progress bar (`queued → downloading → flashing/rebooting → completed`) with conditional 3s HTMX polling.
- **Vendor-Agnostic Multi-VLAN Network Topology**: interactive zoom/pan SVG map (`Router → UniFi & Third-Party Switches → Access Points → Wired & Wi-Fi Clients`) combining switch FDB/LLDP tables with ARP/L3 subnet discovery, multi-VLAN filtering, OUI vendor classification, and manual host overrides.
- **Configuration Backup & Restore (`.json`)**: save and restore all controller settings, VLANs, switches (including `x_authkey`), and per-port configurations via a portable JSON file (with native Save-As dialog on desktop).
- **Protocol Inspector & Proxy Mode**: inspect encrypted AES-128-GCM / AES-128-CBC `/inform` packets in real time or passively proxy traffic to an upstream controller.
- **Optional Headless CLI (`switchlite-cli`)**: run SwitchLite as a lightweight daemon/service on a Linux server, Raspberry Pi, or VM without any desktop GUI dependencies.

---

## Building from Source

No Node.js or npm is required: the `Makefile` uses Rust/Cargo, Tauri CLI v2, and the standalone Tailwind CSS v4 binary.

### Linux *(Debian 12+ / Ubuntu 24.04 & 26.04 LTS+)*

1. Install system dependencies for Tauri v2 (WebKitGTK 4.1, GTK 3, `.deb`/`.AppImage` bundling):

```shell
sudo apt update && sudo apt install -y \
  build-essential curl wget file pkg-config \
  libssl-dev libgtk-3-dev libwebkit2gtk-4.1-dev \
  libayatana-appindicator3-dev librsvg2-dev libxdo-dev patchelf
```

*(Optional: install `libfuse2t64` only if you want to run `.AppImage` bundles; `.deb` packages do not need it.)*

2. Install Rust via [`rustup`](https://rustup.rs/) and Tauri CLI v2:

```shell
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
cargo install tauri-cli --version "^2" --locked
```

> **Linux Wayland / NVIDIA note:** SwitchLite automatically sets `WEBKIT_DISABLE_DMABUF_RENDERER=1` on Linux to avoid WebKitGTK GPU crashes on certain Wayland/NVIDIA drivers. You can override this via environment variables if desired.

### macOS *(Apple Silicon / macOS 15+ & macOS 26+)*

```shell
xcode-select --install
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
cargo install tauri-cli --version "^2" --locked
```

> **macOS permissions:** on first launch, allow Local Network access so SwitchLite can receive switch `/inform` connections (`:8080`), listen for L2 discovery (`UDP :10001`), and scan the local subnet for topology mapping. All ports are `> 1024`, so administrator privileges are not required.

---

## Building and Testing

The single source of truth for the release version is [`VERSION`](VERSION) (Semantic Versioning: `MAJOR.MINOR.PATCH`).

```shell
make help          # List all available targets
make version       # Print current semantic version from VERSION
make bump-patch    # Increment patch version (X.Y.Z -> X.Y.Z+1) and sync manifests
make bump-minor    # Increment minor version (X.Y.Z -> X.Y+1.0) and sync manifests
make bump-major    # Increment major version (X.Y.Z -> X+1.0.0) and sync manifests
make sync-version  # Sync VERSION into Cargo.toml and src-tauri/tauri.conf.json
make tag           # Create annotated git tag v<version>
make css           # Build minified Tailwind CSS v4 (auto-downloads standalone CLI if missing)
make test          # Run the full Rust unit & HTTP integration test suite
make dev           # Run the Tauri v2 desktop app in development mode
make build         # Compile optimized release desktop & headless CLI binaries
make deb           # Build Linux .deb package (auto-cleans previous bundles & staging dirs)
make bundle        # Build native installable packages (.deb/.AppImage on Linux, .app/.dmg on macOS)
make install       # Install locally into ~/bin (Linux) or /Applications (macOS)
```

### Installing the generated `.deb` package *(Debian / Ubuntu)*

```shell
sudo apt install ./target/release/bundle/deb/switchlite_*_amd64.deb
```

### Default Database Locations

- **Linux**: `~/.local/share/switchlite/switchlite.db`
- **macOS**: `~/Library/Application Support/switchlite/switchlite.db`

Override at runtime with `-db /path/to/switchlite.db` or environment variables (`SWITCHLITE_DB_PATH`, `SWITCHLITE_WEB_ADDR`, `SWITCHLITE_INFORM_ADDR`).

---

## Support

If you find SwitchLite useful and would like to support its development, you can buy me a coffee on Ko-fi:

[![Buy me a coffee on Ko-fi](https://img.shields.io/badge/Buy%20me%20a%20coffee-Ko--fi-FF5E5B?style=for-the-badge&logo=ko-fi&logoColor=white)](https://ko-fi.com/sisco70)

*(Donations are voluntary contributions supporting independent open-source maintenance and do not constitute commercial licensing, warranty, or official hardware support.)*

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE) — see [NOTICE](NOTICE) for trademark/liability notices and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for open-source attributions.
