use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

use sha2::{Digest, Sha256};

const API_LIMIT: usize = 2 * 1024 * 1024;
const RULE_LIMIT: usize = 16 * 1024 * 1024;
const DATA_LIMIT: usize = 64 * 1024 * 1024;

async fn download(client: &reqwest::Client, url: &str, limit: usize) -> Result<Vec<u8>, String> {
    let mut response = client
        .get(url)
        .send()
        .await
        .map_err(|e| e.to_string())?
        .error_for_status()
        .map_err(|e| e.to_string())?;
    if response.content_length().is_some_and(|size| size > limit as u64) {
        return Err("Geodata response is too large".into());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
        if bytes.len().saturating_add(chunk.len()) > limit {
            return Err("Geodata response is too large".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.is_empty() {
        return Err("Geodata response is empty".into());
    }
    Ok(bytes)
}

fn cached(directory: &Path, name: &str) -> bool {
    let file = directory.join(name);
    let metadata = directory.join(format!("{name}.sha256"));
    if std::fs::metadata(&file).map_or(true, |m| m.len() > DATA_LIMIT as u64)
        || std::fs::metadata(&metadata).map_or(true, |m| m.len() > 4096)
    {
        return false;
    }
    let Ok(data) = std::fs::read(file) else {
        return false;
    };
    let Ok(stored) = std::fs::read_to_string(metadata) else {
        return false;
    };
    !data.is_empty()
        && stored.lines().next() == Some(format!("{:x}", Sha256::digest(&data)).as_str())
}

fn save(directory: &Path, name: &str, data: &[u8], source: &str) -> Result<(), String> {
    let target = directory.join(name);
    let metadata = directory.join(format!("{name}.sha256"));
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?.as_nanos();
    let suffix = format!("{}-{nonce}", std::process::id());
    let temporary = directory.join(format!("{name}.{suffix}.tmp"));
    let meta_temporary = directory.join(format!("{name}.{suffix}.sha256.tmp"));
    let info = format!("{:x}\n{}\n", Sha256::digest(data), source);
    let mut temporary_file = std::fs::OpenOptions::new().write(true).create_new(true)
        .open(&temporary).map_err(|e| e.to_string())?;
    temporary_file.write_all(data).map_err(|e| e.to_string())?;
    temporary_file.sync_all().map_err(|e| e.to_string())?;
    drop(temporary_file);
    let mut metadata_file = std::fs::OpenOptions::new().write(true).create_new(true)
        .open(&meta_temporary).map_err(|e| e.to_string())?;
    metadata_file.write_all(info.as_bytes()).map_err(|e| e.to_string())?;
    metadata_file.sync_all().map_err(|e| e.to_string())?;
    drop(metadata_file);
    if metadata.exists() {
        std::fs::remove_file(&metadata).map_err(|e| e.to_string())?;
    }
    if target.exists() {
        std::fs::remove_file(&target).map_err(|e| e.to_string())?;
    }
    std::fs::rename(temporary, target).map_err(|e| e.to_string())?;
    std::fs::rename(meta_temporary, metadata).map_err(|e| e.to_string())?;
    Ok(())
}

pub async fn prepare(
    data_dir: &Path,
    entries: &[String],
    singbox: bool,
    xray: bool,
    refresh: bool,
) -> Result<(), String> {
    let routes: BTreeSet<(String, String)> = entries
        .iter()
        .filter_map(|entry| crate::vpn::parse_geo_route(entry))
        .collect();
    if routes.len() > 32 {
        return Err("A maximum of 32 geodata rules is supported".into());
    }
    if routes.is_empty() {
        return Ok(());
    }
    let directory = data_dir.join("geodata");
    std::fs::create_dir_all(&directory).map_err(|e| e.to_string())?;
    let client = reqwest::Client::builder()
        .https_only(true)
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::limited(3))
        .user_agent(concat!("E13VPN+/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| e.to_string())?;

    if singbox {
        for kind in ["geoip", "geosite"] {
            let missing: Vec<_> = routes
                .iter()
                .filter(|(k, slug)| {
                    k == kind && (refresh || !cached(&directory, &format!("{kind}-{slug}.srs")))
                })
                .collect();
            if missing.is_empty() {
                continue;
            }
            let repo = if kind == "geoip" {
                "sing-geoip"
            } else {
                "sing-geosite"
            };
            let api = format!("https://api.github.com/repos/SagerNet/{repo}/git/ref/heads/rule-set");
            let response = download(&client, &api, API_LIMIT).await?;
            let details: serde_json::Value = serde_json::from_slice(&response)
                .map_err(|e| e.to_string())?;
            let sha = details["object"]["sha"]
                .as_str()
                .filter(|s| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or("Invalid geodata revision")?;
            for (_, slug) in missing {
                let name = format!("{kind}-{slug}.srs");
                let url = format!("https://raw.githubusercontent.com/SagerNet/{repo}/{sha}/{name}");
                let data = download(&client, &url, RULE_LIMIT).await?;
                if !data.starts_with(b"SRS") {
                    return Err("Invalid sing-box rule-set format".into());
                }
                save(&directory, &name, &data, &url)?;
            }
        }
    }
    if xray {
        for (kind, repo, asset, name) in [
            ("geoip", "geoip", "geoip.dat", "geoip.dat"),
            ("geosite", "domain-list-community", "dlc.dat", "geosite.dat"),
        ] {
            if !routes.iter().any(|(k, _)| k == kind) || (!refresh && cached(&directory, name)) {
                continue;
            }
            let api = format!("https://api.github.com/repos/v2fly/{repo}/releases/latest");
            let response = download(&client, &api, API_LIMIT).await?;
            let details: serde_json::Value = serde_json::from_slice(&response)
                .map_err(|e| e.to_string())?;
            let item = details["assets"]
                .as_array()
                .and_then(|assets| assets.iter().find(|item| item["name"] == asset))
                .ok_or("Geodata release asset is missing")?;
            let url = item["browser_download_url"]
                .as_str()
                .ok_or("Geodata URL is missing")?;
            let prefix = format!("https://github.com/v2fly/{repo}/releases/download/");
            if !url.starts_with(&prefix) {
                return Err("Unexpected geodata release URL".into());
            }
            let expected = item["digest"]
                .as_str()
                .and_then(|s| s.strip_prefix("sha256:"))
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or("Geodata checksum is missing")?;
            let data = download(&client, url, DATA_LIMIT).await?;
            if !format!("{:x}", Sha256::digest(&data)).eq_ignore_ascii_case(expected) {
                return Err("Geodata checksum mismatch".into());
            }
            save(&directory, name, &data, url)?;
        }
    }
    Ok(())
}
