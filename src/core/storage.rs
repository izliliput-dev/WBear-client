use std::fs;
use std::path::PathBuf;

use super::types::AppStoreData;

pub fn get_app_data_dir() -> PathBuf {
    let base = dirs::config_dir().unwrap_or_else(|| PathBuf::from("."));
    base.join("wbear-vpn")
}

pub fn get_store_path() -> PathBuf {
    get_app_data_dir().join("wbear-store.json")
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
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(data) {
        let _ = fs::write(path, json);
    }
}
