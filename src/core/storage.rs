use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use super::types::AppStoreData;

pub fn get_app_data_dir() -> PathBuf {
    let base = dirs::config_dir().unwrap_or_else(|| PathBuf::from("."));
    base.join("wbear-vpn")
}

pub fn get_store_path() -> PathBuf {
    get_app_data_dir().join("wbear-store.json")
}

/// Ensure directory exists with private permissions (0700 on Unix)
pub fn ensure_private_dir(dir: &Path) {
    let _ = fs::create_dir_all(dir);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
}

/// Atomically write sensitive data to `path` via a sibling `.tmp` file with mode 0600 (Unix).
pub fn atomic_write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent);
    }
    let tmp_path = path.with_extension("tmp");
    let mut file = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp_path)?
        }
        #[cfg(not(unix))]
        {
            fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)?
        }
    };
    file.write_all(data)?;
    file.sync_all()?;
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }

    fs::rename(&tmp_path, path)
}

pub fn load_store() -> AppStoreData {
    let path = get_store_path();
    if let Ok(raw) = fs::read_to_string(&path) {
        if let Ok(data) = serde_json::from_str::<AppStoreData>(&raw) {
            return data;
        }
    }
    AppStoreData::default()
}

pub fn save_store(data: &AppStoreData) {
    let path = get_store_path();
    if let Ok(json) = serde_json::to_string_pretty(data) {
        let _ = atomic_write_private(&path, json.as_bytes());
    }
}
