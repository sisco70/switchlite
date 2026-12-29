//! Headless CLI binary for SwitchLite (ideal for Linux/macOS servers or terminal testing).

use std::sync::Arc;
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
use tokio::net::TcpListener;
use tokio::sync::watch;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cfg = Config::from_env_and_args();
    if cfg.show_version {
        println!("{}", version::full());
        return Ok(());
    }

    // Initialize concise logging (verbose with -debug)
    let filter = if cfg.debug {
        "switchlite=debug,info"
    } else {
        "switchlite=info,warn"
    };
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    tracing::info!("[switchlite] Starting {}", version::full());

    let store = Store::open(&cfg.db_path)?;
    tracing::info!("[switchlite] SQLite database: {}", cfg.db_path);

    let fw_dir = cfg.firmware_dir();
    let auth = AuthManager::new(store.clone());
    let discovery = DiscoveryListener::new(store.clone());
    let firmware = FirmwareManager::new(store.clone(), fw_dir.clone());
    let scanner = NetScanner::new(store.clone());
    let inform_srv = InformServer::new(store.clone(), fw_dir, cfg.debug);
    let web_srv = WebServer::new(
        cfg.clone(),
        store.clone(),
        auth,
        Some(discovery.clone()),
        Some(firmware.clone()),
        Some(scanner),
    )?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Start L2 UDP :10001 discovery if enabled
    if cfg.enable_discover {
        if let Err(err) = discovery.start(shutdown_rx.clone()) {
            tracing::warn!("[discovery] Failed to start UDP :10001 listener: {err}");
        }
    }

    // Non-blocking initial check of the official Ubiquiti firmware feed
    let fw_bg = firmware.clone();
    tokio::spawn(async move {
        let _ = tokio::time::timeout(Duration::from_secs(10), fw_bg.check_official_updates()).await;
    });

    // HTTP /inform and LAN firmware download server
    let inform_addr = cfg.inform_addr.clone();
    let inform_router = inform_srv.router();
    let mut inform_rx = shutdown_rx.clone();
    let inform_handle = tokio::spawn(async move {
        match TcpListener::bind(&inform_addr).await {
            Ok(listener) => {
                tracing::info!(
                    "[switchlite] Inform & Firmware endpoint listening on http://{inform_addr}/inform"
                );
                let _ = axum::serve(
                    listener,
                    inform_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
                )
                .with_graceful_shutdown(async move {
                    let _ = inform_rx.changed().await;
                })
                .await;
            }
            Err(err) => {
                tracing::error!(
                    "[inform] Unable to bind {inform_addr} (tip: use -inform :8088 if already in use): {err}"
                );
            }
        }
    });

    // HTTP Web UI server
    let web_listener = TcpListener::bind(&cfg.web_addr).await?;
    tracing::info!("[switchlite] Web UI listening on http://{}", cfg.web_addr);

    let web_router = web_srv.router();
    let shutdown_tx = Arc::new(shutdown_tx);
    let tx_sig = Arc::clone(&shutdown_tx);
    let mut web_rx = shutdown_rx.clone();

    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        tracing::info!("[switchlite] Graceful shutdown in progress...");
        let _ = tx_sig.send(true);
    });

    axum::serve(
        web_listener,
        web_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let _ = web_rx.changed().await;
    })
    .await?;

    let _ = inform_handle.await;
    Ok(())
}
