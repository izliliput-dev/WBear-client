use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use chrono::{Duration, Local, NaiveDateTime, Timelike};
use serde::{Deserialize, Serialize};

use super::storage::{atomic_write_private, get_app_data_dir};
use super::types::TrafficBreakdownItem;

const MAX_RETENTION_DAYS: i64 = 90;
const MAX_DOMAINS_PER_BUCKET: usize = 200;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StatsBucket {
    pub proxy_bytes: u64,
    pub direct_bytes: u64,
    #[serde(default)]
    pub apps: HashMap<String, (u64, bool)>,
    #[serde(default)]
    pub domains: HashMap<String, (u64, bool)>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StatsStore {
    /// Keyed by "YYYY-MM-DD HH" (local time hourly bucket)
    #[serde(default)]
    pub buckets: HashMap<String, StatsBucket>,
}

#[derive(Debug, Clone, Default)]
pub struct AggregatedStats {
    pub proxy_total: u64,
    pub direct_total: u64,
    pub bars: Vec<(String, u64, u64)>, // (label, proxy, direct)
    pub top_apps: Vec<TrafficBreakdownItem>,
    pub top_domains: Vec<TrafficBreakdownItem>,
}

pub fn get_stats_path() -> PathBuf {
    get_app_data_dir().join("wbear-stats.json")
}

pub fn load_stats() -> StatsStore {
    let path = get_stats_path();
    if let Ok(raw) = fs::read_to_string(&path) {
        if let Ok(data) = serde_json::from_str::<StatsStore>(&raw) {
            return data;
        }
    }
    StatsStore::default()
}

pub fn save_stats(store: &StatsStore) {
    let path = get_stats_path();
    if let Ok(json) = serde_json::to_string(store) {
        let _ = atomic_write_private(&path, json.as_bytes());
    }
}

fn current_hour_key() -> String {
    Local::now().format("%Y-%m-%d %H").to_string()
}

fn parse_hour_key(key: &str) -> Option<NaiveDateTime> {
    NaiveDateTime::parse_from_str(&format!("{key}:00:00"), "%Y-%m-%d %H:%M:%S").ok()
}

impl StatsStore {
    pub fn record_delta(
        &mut self,
        proxy_delta: u64,
        direct_delta: u64,
        app_deltas: &[(String, u64, bool)],
        domain_deltas: &[(String, u64, bool)],
    ) {
        if proxy_delta == 0 && direct_delta == 0 && app_deltas.is_empty() && domain_deltas.is_empty() {
            return;
        }
        let key = current_hour_key();
        let bucket = self.buckets.entry(key).or_default();
        bucket.proxy_bytes += proxy_delta;
        bucket.direct_bytes += direct_delta;

        for (name, bytes, is_proxy) in app_deltas {
            let entry = bucket.apps.entry(name.clone()).or_insert((0, *is_proxy));
            entry.0 += *bytes;
            entry.1 = *is_proxy;
        }
        for (name, bytes, is_proxy) in domain_deltas {
            let entry = bucket.domains.entry(name.clone()).or_insert((0, *is_proxy));
            entry.0 += *bytes;
            entry.1 = *is_proxy;
        }
    }

    /// Prune buckets older than 90 days and cap per-bucket domains so disk usage stays bounded.
    pub fn prune(&mut self) {
        let cutoff = Local::now().naive_local() - Duration::days(MAX_RETENTION_DAYS);
        self.buckets.retain(|key, _| {
            parse_hour_key(key).map(|dt| dt >= cutoff).unwrap_or(true)
        });
        for bucket in self.buckets.values_mut() {
            if bucket.domains.len() > MAX_DOMAINS_PER_BUCKET {
                let mut entries: Vec<(String, (u64, bool))> = bucket.domains.drain().collect();
                entries.sort_by(|a, b| b.1 .0.cmp(&a.1 .0));
                entries.truncate(MAX_DOMAINS_PER_BUCKET);
                bucket.domains = entries.into_iter().collect();
            }
        }
    }

    /// range: 0 = 24 hours, 1 = 30 days (month), 2 = all time
    pub fn aggregate(&self, range: i32) -> AggregatedStats {
        let now = Local::now().naive_local();
        // Align cutoff to the start of the oldest hour/day so the boundary bucket is never dropped
        let cutoff = match range {
            0 => {
                let h = now - Duration::hours(23);
                h.date().and_hms_opt(h.hour(), 0, 0)
            }
            1 => {
                let d = now - Duration::days(29);
                d.date().and_hms_opt(0, 0, 0)
            }
            _ => None,
        };

        let mut proxy_total = 0u64;
        let mut direct_total = 0u64;
        let mut apps_map: HashMap<String, (u64, bool)> = HashMap::new();
        let mut domains_map: HashMap<String, (u64, bool)> = HashMap::new();

        // Group into bars based on selected range
        let mut bar_map: HashMap<String, (u64, u64)> = HashMap::new();

        for (key, bucket) in &self.buckets {
            if let Some(min_dt) = cutoff {
                if let Some(dt) = parse_hour_key(key) {
                    if dt < min_dt {
                        continue;
                    }
                }
            }
            proxy_total += bucket.proxy_bytes;
            direct_total += bucket.direct_bytes;

            let bar_key = match range {
                0 => key.clone(), // hourly bars (YYYY-MM-DD HH)
                _ => key.get(0..10).unwrap_or(key).to_string(), // daily bars (YYYY-MM-DD)
            };
            let b = bar_map.entry(bar_key).or_insert((0, 0));
            b.0 += bucket.proxy_bytes;
            b.1 += bucket.direct_bytes;

            for (name, (bytes, is_proxy)) in &bucket.apps {
                let entry = apps_map.entry(name.clone()).or_insert((0, *is_proxy));
                entry.0 += *bytes;
                entry.1 = *is_proxy;
            }
            for (name, (bytes, is_proxy)) in &bucket.domains {
                let entry = domains_map.entry(name.clone()).or_insert((0, *is_proxy));
                entry.0 += *bytes;
                entry.1 = *is_proxy;
            }
        }

        let bars: Vec<(String, u64, u64)> = match range {
            0 => {
                // Exactly 24 hourly bars with hour labels
                let mut v = Vec::with_capacity(24);
                for h in (0..24).rev() {
                    let dt = now - Duration::hours(h);
                    let k = dt.format("%Y-%m-%d %H").to_string();
                    let label = if h % 3 == 0 || h == 0 {
                        dt.format("%H").to_string()
                    } else {
                        String::new()
                    };
                    let (p, d) = bar_map.get(&k).copied().unwrap_or((0, 0));
                    v.push((label, p, d));
                }
                v
            }
            1 => {
                // 30 daily bars with day labels
                let mut v = Vec::with_capacity(30);
                for d_off in (0..30).rev() {
                    let dt = now - Duration::days(d_off);
                    let k = dt.format("%Y-%m-%d").to_string();
                    let label = if d_off % 5 == 0 || d_off == 0 {
                        dt.format("%d").to_string()
                    } else {
                        String::new()
                    };
                    let (p, d) = bar_map.get(&k).copied().unwrap_or((0, 0));
                    v.push((label, p, d));
                }
                v
            }
            _ => {
                let mut keys: Vec<String> = bar_map.keys().cloned().collect();
                keys.sort();
                if keys.len() > 24 {
                    keys = keys[keys.len() - 24..].to_vec();
                }
                let mut v = Vec::with_capacity(24);
                for _ in keys.len()..24 {
                    v.push((String::new(), 0, 0));
                }
                let total_keys = keys.len();
                for (i, k) in keys.into_iter().enumerate() {
                    let label = if total_keys <= 7 || i == 0 || i == total_keys - 1 || i % 4 == 0 {
                        k.get(5..10).unwrap_or(&k).to_string()
                    } else {
                        String::new()
                    };
                    let (p, d) = bar_map.get(&k).copied().unwrap_or((0, 0));
                    v.push((label, p, d));
                }
                v
            }
        };

        let mut top_apps: Vec<TrafficBreakdownItem> = apps_map
            .into_iter()
            .map(|(name, (bytes, is_proxy))| TrafficBreakdownItem {
                name,
                bytes,
                is_proxy,
            })
            .collect();
        top_apps.sort_by(|a, b| b.bytes.cmp(&a.bytes));
        top_apps.truncate(10);

        let mut top_domains: Vec<TrafficBreakdownItem> = domains_map
            .into_iter()
            .map(|(name, (bytes, is_proxy))| TrafficBreakdownItem {
                name,
                bytes,
                is_proxy,
            })
            .collect();
        top_domains.sort_by(|a, b| b.bytes.cmp(&a.bytes));
        top_domains.truncate(10);

        AggregatedStats {
            proxy_total,
            direct_total,
            bars,
            top_apps,
            top_domains,
        }
    }
}
