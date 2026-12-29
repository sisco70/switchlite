//! Official Ubiquiti firmware feed management, local `.bin` archive, and upgrade queueing.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use md5::{Digest as _, Md5};
use serde::Deserialize;
use sha2::Sha256;
use tokio::task::JoinSet;
use url::Url;

use crate::models::{normalize_model, FirmwareRelease};
use crate::store::Store;

/// Public Ubiquiti endpoint for the latest stable firmware releases.
pub const UBIQUITI_FEED_BASE: &str = "https://fw-update.ubnt.com/api/firmware-latest";

/// UniFi Flex 2.5G platforms monitored by default.
pub const DEFAULT_FLEX_PLATFORMS: [&str; 3] = ["USWED35", "USWED36", "USWED37"];

const MIN_LOCAL_FIRMWARE_BYTES: usize = 512 * 1024;
const MAX_LOCAL_FIRMWARE_BYTES: usize = 64 * 1024 * 1024;
const MAX_FEED_BODY_BYTES: usize = 2 * 1024 * 1024;

#[derive(Default)]
struct OfficialCache {
    releases: HashMap<String, FirmwareRelease>,
    last_sync: Option<DateTime<Utc>>,
}

/// Coordinates official release caching, local `.bin` uploads, and upgrade queueing.
#[derive(Clone)]
pub struct FirmwareManager {
    store: Store,
    dir: PathBuf,
    http_client: reqwest::Client,
    cache: Arc<RwLock<OfficialCache>>,
}

impl fmt::Debug for FirmwareManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirmwareManager")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct UbntFeedResp {
    #[serde(rename = "_embedded", default)]
    embedded: UbntFeedEmbedded,
}

#[derive(Default, Deserialize)]
struct UbntFeedEmbedded {
    #[serde(default)]
    firmware: Vec<UbntFeedItem>,
}

#[derive(Deserialize)]
struct UbntFeedItem {
    #[serde(default)]
    id: String,
    #[serde(default)]
    platform: String,
    #[serde(default)]
    channel: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    md5: String,
    #[serde(rename = "sha256_checksum", default)]
    sha256: String,
    #[serde(default)]
    file_size: i64,
    #[serde(default)]
    updated: String,
    #[serde(rename = "_links", default)]
    links: UbntFeedLinks,
}

#[derive(Default, Deserialize)]
struct UbntFeedLinks {
    #[serde(default)]
    data: UbntFeedHref,
}

#[derive(Default, Deserialize)]
struct UbntFeedHref {
    #[serde(default)]
    href: String,
}

impl FirmwareManager {
    /// Initializes the firmware manager, creating the local directory if missing.
    pub fn new(store: Store, firmware_dir: impl Into<PathBuf>) -> Self {
        let dir = firmware_dir.into();
        let _ = fs::create_dir_all(&dir);

        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(12))
            .user_agent("switchlite/2.3")
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Self {
            store,
            dir,
            http_client,
            cache: Arc::new(RwLock::new(OfficialCache::default())),
        }
    }

    /// Returns the local directory where firmware files are stored.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Queries the Ubiquiti API in parallel for all Flex 2.5G platforms
    /// and updates firmware metadata on matching devices in SQLite.
    pub async fn check_official_updates(&self) -> Result<Vec<FirmwareRelease>> {
        let mut platforms: Vec<String> = DEFAULT_FLEX_PLATFORMS
            .iter()
            .map(|p| (*p).to_string())
            .collect();
        let mut seen: HashSet<String> = platforms.iter().cloned().collect();

        let devices = self.store.list_devices().unwrap_or_default();
        for d in &devices {
            let plat = d.spec().platform;
            if !plat.is_empty() && seen.insert(plat.clone()) {
                platforms.push(plat);
            }
        }

        let mut tasks = JoinSet::new();
        for plat in platforms {
            let client = self.http_client.clone();
            tasks.spawn(async move {
                let res = fetch_platform_release(&client, &plat).await;
                (plat, res)
            });
        }

        let mut results = Vec::new();
        let mut last_err = None;
        let now = Utc::now();

        while let Some(joined) = tasks.join_next().await {
            let Ok((plat, res)) = joined else {
                continue;
            };
            match res {
                Err(err) => last_err = Some(err),
                Ok(rel) => {
                    if let Ok(mut guard) = self.cache.write() {
                        guard.releases.insert(plat.clone(), rel.clone());
                        guard.last_sync = Some(now);
                    }
                    for d in &devices {
                        if d.spec().platform.eq_ignore_ascii_case(&plat) {
                            let _ = self.store.update_device_firmware_info(
                                &d.mac,
                                &rel.version,
                                &rel.url,
                                &rel.md5,
                            );
                        }
                    }
                    results.push(rel);
                }
            }
        }

        if results.is_empty() {
            if let Some(err) = last_err {
                return Err(err);
            }
        }
        Ok(results)
    }

    /// Returns cached official releases (Flex platforms first) and the timestamp of the last sync.
    pub fn cached_official_releases(&self) -> (Vec<FirmwareRelease>, Option<DateTime<Utc>>) {
        let Ok(guard) = self.cache.read() else {
            return (Vec::new(), None);
        };
        let mut out = Vec::with_capacity(guard.releases.len());
        let mut defaults: HashSet<&str> = HashSet::with_capacity(DEFAULT_FLEX_PLATFORMS.len());

        for plat in DEFAULT_FLEX_PLATFORMS {
            defaults.insert(plat);
            if let Some(rel) = guard.releases.get(plat) {
                out.push(rel.clone());
            }
        }
        for (plat, rel) in &guard.releases {
            if !defaults.contains(plat.as_str()) {
                out.push(rel.clone());
            }
        }
        (out, guard.last_sync)
    }

    /// Saves a local `.bin` firmware image (min 512 KB), computes MD5/SHA256, and records it in SQLite.
    pub fn save_local_firmware(
        &self,
        platform: &str,
        version: &str,
        orig_name: &str,
        bytes: &[u8],
    ) -> Result<FirmwareRelease> {
        fs::create_dir_all(&self.dir)?;

        if bytes.len() > MAX_LOCAL_FIRMWARE_BYTES {
            bail!(
                "file too large ({} bytes): maximum limit is 64 MB",
                bytes.len()
            );
        }
        if bytes.len() < MIN_LOCAL_FIRMWARE_BYTES {
            bail!(
                "file too small ({} bytes): verify that it is a valid Ubiquiti .bin firmware",
                bytes.len()
            );
        }

        let mut clean_name = sanitize_filename(orig_name);
        if clean_name.is_empty() {
            clean_name = sanitize_filename(&format!("{platform}-{version}.bin"));
        }
        if clean_name.is_empty() {
            clean_name = format!("firmware-{}.bin", Store::random_hex(4));
        }

        let dst_path = self.dir.join(&clean_name);
        fs::write(&dst_path, bytes)
            .with_context(|| format!("failed to save firmware to {}", dst_path.display()))?;

        let md5_hex = hex::encode(Md5::digest(bytes));
        let sha256_hex = hex::encode(Sha256::digest(bytes));

        let rel = FirmwareRelease {
            id: Store::random_hex(8),
            platform: platform.trim().to_uppercase(),
            model_name: normalize_model(platform).display_name,
            version: version.trim().to_string(),
            channel: "local".into(),
            url: String::new(),
            md5: md5_hex,
            sha256: sha256_hex,
            file_size: bytes.len() as i64,
            filename: clean_name,
            is_local: true,
            published_at: Utc::now(),
        };

        if let Err(err) = self.store.add_local_firmware(&rel) {
            let _ = fs::remove_file(&dst_path);
            return Err(err.into());
        }
        Ok(rel)
    }

    /// Deletes a local firmware image from disk and the SQLite database.
    pub fn delete_local_firmware(&self, filename: &str) -> Result<()> {
        let clean = Path::new(filename)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if !clean.is_empty() {
            let _ = fs::remove_file(self.dir.join(clean));
        }
        self.store.delete_local_firmware(clean)?;
        Ok(())
    }

    /// Derives the LAN HTTP URL served by the controller from `controller_inform_url`.
    pub fn build_local_download_url(controller_inform_url: &str, filename: &str) -> String {
        build_local_download_url(controller_inform_url, filename)
    }

    /// Enqueues an Inform `upgrade` command for the specified switch.
    pub fn queue_device_upgrade(
        &self,
        mac: &str,
        fw_url: &str,
        version: &str,
        md5sum: &str,
    ) -> Result<()> {
        if !fw_url.starts_with("http://") && !fw_url.starts_with("https://") {
            bail!("invalid firmware URL: must start with http:// or https://");
        }
        let payload = serde_json::json!({
            "url": fw_url,
            "version": version,
            "md5sum": md5sum,
        })
        .to_string();

        let old_ver = self
            .store
            .get_device(mac)
            .ok()
            .flatten()
            .map(|d| d.version)
            .unwrap_or_default();

        self.store.enqueue_command(mac, "upgrade", &payload)?;
        self.store.set_upgrade_queued(mac, &old_ver, version, 110);
        self.store.add_event(
            "warn",
            "firmware",
            mac,
            &format!("Firmware upgrade v{version} queued ({fw_url})"),
        );
        Ok(())
    }
}

/// Derives the LAN HTTP URL served by the Inform server from `controller_inform_url`.
pub fn build_local_download_url(controller_inform_url: &str, filename: &str) -> String {
    let mut base = Url::parse(controller_inform_url)
        .ok()
        .filter(|u| u.has_host())
        .and_then(|u| {
            let host = u.host_str()?;
            let origin = match u.port() {
                Some(port) => format!("{}://{host}:{port}", u.scheme()),
                None => format!("{}://{host}", u.scheme()),
            };
            Url::parse(&origin).ok()
        })
        .unwrap_or_else(|| Url::parse("http://127.0.0.1:8080").expect("valid fallback URL"));

    if let Ok(mut segs) = base.path_segments_mut() {
        segs.clear().push("dl").push("firmware").push(filename);
    }
    base.into()
}

/// Fetches the latest stable release from the Ubiquiti feed for a single platform.
async fn fetch_platform_release(
    client: &reqwest::Client,
    platform: &str,
) -> Result<FirmwareRelease> {
    let mut endpoint = Url::parse(UBIQUITI_FEED_BASE)?;
    endpoint
        .query_pairs_mut()
        .append_pair("filter", "eq~~product~~unifi-firmware")
        .append_pair("filter", "eq~~channel~~release")
        .append_pair("filter", &format!("eq~~platform~~{platform}"));

    let mut resp = client
        .get(endpoint)
        .header("User-Agent", "switchlite/2.3")
        .send()
        .await?;

    if resp.status() != reqwest::StatusCode::OK {
        bail!(
            "ubiquiti api status {} for {}",
            resp.status().as_u16(),
            platform
        );
    }

    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if body.len() + chunk.len() > MAX_FEED_BODY_BYTES {
            bail!("Ubiquiti feed response exceeded 2 MB limit for {platform}");
        }
        body.extend_from_slice(&chunk);
    }

    let parsed: UbntFeedResp = serde_json::from_slice(&body)?;
    let Some(f) = parsed.embedded.firmware.into_iter().next() else {
        bail!("no release found for platform {platform}");
    };

    let pub_time = DateTime::parse_from_rfc3339(&f.updated)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or(DateTime::<Utc>::UNIX_EPOCH);

    let normalized_ver = f.version.replace('+', ".");
    let version = normalized_ver
        .strip_prefix('v')
        .unwrap_or(&normalized_ver)
        .to_string();

    Ok(FirmwareRelease {
        id: f.id,
        model_name: normalize_model(&f.platform).display_name,
        platform: f.platform,
        version,
        channel: f.channel,
        url: f.links.data.href,
        md5: f.md5,
        sha256: f.sha256,
        file_size: f.file_size,
        filename: String::new(),
        is_local: false,
        published_at: pub_time,
    })
}

/// Sanitizes a filename, keeping only safe ASCII characters.
fn sanitize_filename(name: &str) -> String {
    let base = name
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("");
    let cleaned: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    if cleaned == "." || cleaned == ".." {
        String::new()
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Device;
    use tempfile::tempdir;

    #[test]
    fn build_local_download_url_handles_valid_urls_and_fallback() {
        assert_eq!(
            build_local_download_url("http://192.168.0.10:8080/inform", "USWED35-2.1.8.bin"),
            "http://192.168.0.10:8080/dl/firmware/USWED35-2.1.8.bin"
        );
        assert_eq!(
            build_local_download_url("not-valid", "fw test.bin"),
            "http://127.0.0.1:8080/dl/firmware/fw%20test.bin"
        );
    }

    #[test]
    fn save_delete_and_queue_local_firmware() {
        let dir = tempdir().expect("tempdir");
        let store = Store::open(":memory:").expect("store");
        let mgr = FirmwareManager::new(store.clone(), dir.path());

        // Below 512 KB must fail
        assert!(mgr
            .save_local_firmware("USWED35", "2.1.8", "tiny.bin", &[0u8; 1024])
            .is_err());

        // Valid 512 KB upload
        let payload = vec![0xABu8; MIN_LOCAL_FIRMWARE_BYTES];
        let rel = mgr
            .save_local_firmware("uswed35", "2.1.8", "../dir/my fw!.bin", &payload)
            .expect("save_local_firmware");
        assert_eq!(rel.platform, "USWED35");
        assert_eq!(rel.filename, "myfw.bin");
        assert_eq!(rel.file_size, MIN_LOCAL_FIRMWARE_BYTES as i64);
        assert_eq!(rel.md5.len(), 32);
        assert_eq!(rel.sha256.len(), 64);
        assert!(dir.path().join(&rel.filename).exists());

        // Valid and invalid upgrade queueing
        let mac = "74:ac:b9:25:05:01";
        store
            .upsert_device(&Device {
                mac: mac.into(),
                model: "USWED35".into(),
                ..Default::default()
            })
            .unwrap();
        assert!(mgr
            .queue_device_upgrade(mac, "ftp://bad/fw.bin", "2.1.8", &rel.md5)
            .is_err());
        mgr.queue_device_upgrade(mac, "http://192.168.0.10:8080/dl/firmware/myfw.bin", "2.1.8", &rel.md5)
            .expect("queue_device_upgrade");
        let cmd = store.pop_next_command(mac).unwrap().unwrap();
        assert_eq!(cmd.cmd, "upgrade");

        // Deletion from disk and SQLite
        mgr.delete_local_firmware(&rel.filename)
            .expect("delete_local_firmware");
        assert!(!dir.path().join(&rel.filename).exists());
        assert!(store.get_local_firmware(&rel.filename).unwrap().is_none());
    }
}
