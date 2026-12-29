//! Standalone SwitchLite Desktop App (Rust + Tauri v2, on-demand start/stop).
//! Starts the local controller engine (Inform :8080, Web UI :8443, Discovery UDP :10001)
//! and opens a native WebView window; closing the window cleanly shuts down the app.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::net::SocketAddr;
use std::time::Duration;

use switchlite_core::auth::AuthManager;
use switchlite_core::config::Config;
use switchlite_core::discovery::DiscoveryListener;
use switchlite_core::firmware::FirmwareManager;
use switchlite_core::inform::server::InformServer;
use switchlite_core::netscan::scanner::NetScanner;
use switchlite_core::store::Store;
use switchlite_core::version;
use switchlite_core::web::WebServer;
use tauri::{Manager, Url, WindowEvent};
use tokio::net::TcpListener;
use tokio::sync::watch;

fn main() {
    #[cfg(target_os = "linux")]
    {
        // Avoid WebKitGTK segfault (SkiaGPUWorker / libnvidia-eglcore) with DMABUF/EGL on Linux/Wayland
        if std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none() {
            // SAFETY: called at the start of main() before any other threads are spawned.
            unsafe { std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1") };
        }
    }

    let cfg = Config::from_env_and_args();
    if cfg.show_version {
        println!("{}", version::full());
        return;
    }

    let filter = if cfg.debug {
        "switchlite=debug,info"
    } else {
        "switchlite=info,warn"
    };
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    tracing::info!("[switchlite] Starting desktop app {}", version::full());

    // Start the Tokio async runtime for controller services (Inform, Web UI, Discovery, Firmware)
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to initialize Tokio runtime");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let local_ui_url = rt.block_on(async {
        let store = Store::open(&cfg.db_path).expect("failed to open SQLite database");
        tracing::info!("[switchlite] SQLite database: {}", cfg.db_path);

        let fw_dir = cfg.firmware_dir();
        let auth = AuthManager::new(store.clone());
        let discovery = DiscoveryListener::new(store.clone());
        let firmware = FirmwareManager::new(store.clone(), fw_dir.clone());
        let scanner = NetScanner::new(store.clone());
        let inform_srv = InformServer::new(store.clone(), fw_dir, cfg.debug);

        // In desktop app mode, enable transparent loopback auto-login if admin is already configured
        let web_srv = WebServer::new(
            cfg.clone(),
            store.clone(),
            auth,
            Some(discovery.clone()),
            Some(firmware.clone()),
            Some(scanner),
        )
        .expect("failed to initialize Web server")
        .with_desktop_auto_login(true);

        // Start L2 UDP :10001 discovery if enabled
        if cfg.enable_discover {
            if let Err(err) = discovery.start(shutdown_rx.clone()) {
                tracing::warn!("[discovery] Failed to start UDP :10001 listener: {err}");
            }
        }

        // Non-blocking initial check of the Ubiquiti firmware feed
        let fw_bg = firmware.clone();
        tokio::spawn(async move {
            let _ =
                tokio::time::timeout(Duration::from_secs(10), fw_bg.check_official_updates()).await;
        });

        // HTTP /inform and LAN firmware endpoint (e.g. 0.0.0.0:8080)
        let inform_addr = cfg.inform_addr.clone();
        let inform_router = inform_srv.router();
        let mut inform_rx = shutdown_rx.clone();
        tokio::spawn(async move {
            match TcpListener::bind(&inform_addr).await {
                Ok(listener) => {
                    tracing::info!(
                        "[switchlite] Inform & Firmware endpoint listening on http://{inform_addr}/inform"
                    );
                    let _ = axum::serve(
                        listener,
                        inform_router.into_make_service_with_connect_info::<SocketAddr>(),
                    )
                    .with_graceful_shutdown(async move {
                        let _ = inform_rx.changed().await;
                    })
                    .await;
                }
                Err(err) => {
                    tracing::error!(
                        "[inform] Port {inform_addr} unavailable (use -inform :8088 if already in use): {err}"
                    );
                }
            }
        });

        // Local Web UI server: if the default port is already in use, fall back to an ephemeral loopback port
        let web_listener = match TcpListener::bind(&cfg.web_addr).await {
            Ok(l) => l,
            Err(err) => {
                tracing::warn!(
                    "[web] Port {} in use ({err}), falling back to automatic loopback port",
                    cfg.web_addr
                );
                TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("failed to bind loopback port for Web UI")
            }
        };
        let bound_port = web_listener.local_addr().map(|a| a.port()).unwrap_or(8443);
        let ui_url = format!("http://127.0.0.1:{bound_port}/");
        tracing::info!("[switchlite] Web UI ready at {ui_url}");

        let web_router = web_srv.router();
        let mut web_rx = shutdown_rx.clone();
        tokio::spawn(async move {
            let _ = axum::serve(
                web_listener,
                web_router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = web_rx.changed().await;
            })
            .await;
        });

        ui_url
    });

    let ui_url_for_setup = local_ui_url.clone();
    let shutdown_tx_close = shutdown_tx.clone();

    // Build and run the Tauri v2 desktop app (on-demand usage: closing window = full shutdown)
    let app = tauri::Builder::default()
        .setup(move |app| {
            // Point the main window to the local Axum server already listening
            if let Some(win) = app.get_webview_window("main") {
                if let Ok(parsed) = Url::parse(&ui_url_for_setup) {
                    let _ = win.navigate(parsed);
                }
            }
            Ok(())
        })
        .on_window_event(move |_window, event| {
            if let WindowEvent::Destroyed = event {
                let _ = shutdown_tx_close.send(true);
            }
        })
        .build(tauri::generate_context!())
        .expect("error initializing Tauri");

    app.run(move |_app_handle, event| {
        if let tauri::RunEvent::ExitRequested { .. } = event {
            let _ = shutdown_tx.send(true);
        }
    });

    // Cleanly shut down the Tokio runtime, immediately releasing ports :8080 and :8443
    rt.shutdown_timeout(Duration::from_secs(2));
}
