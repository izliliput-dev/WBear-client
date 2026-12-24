use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use super::types::InstalledApp;

pub fn scan_applications() -> Vec<InstalledApp> {
    #[cfg(target_os = "linux")]
    return scan_linux();

    #[cfg(target_os = "macos")]
    return scan_macos();

    #[cfg(target_os = "windows")]
    return scan_windows();

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    Vec::new()
}

#[cfg(target_os = "linux")]
fn scan_linux() -> Vec<InstalledApp> {
    let mut seen = HashSet::new();
    let mut results = Vec::new();
    let ignored: HashSet<&str> = [
        "systemd", "kthreadd", "kworker", "ksoftirqd", "migration", "rcu_sched",
        "bash", "sh", "ps", "dbus-daemon", "NetworkManager", "sshd",
    ]
    .into_iter()
    .collect();

    if let Ok(out) = Command::new("ps").args(["-e", "-o", "comm="]).output() {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let comm = line.trim();
            if comm.is_empty() || ignored.contains(comm) || comm.starts_with("kworker/") {
                continue;
            }
            let key = comm.to_lowercase();
            if seen.insert(key) {
                results.push(InstalledApp {
                    name: comm.to_string(),
                    process_name: comm.to_string(),
                    source: "running",
                });
            }
        }
    }

    let mut dirs = vec![
        "/usr/local/share/applications".to_string(),
        "/usr/share/applications".to_string(),
    ];
    if let Some(home) = dirs::home_dir() {
        dirs.insert(0, home.join(".local/share/applications").to_string_lossy().to_string());
    }

    for dir in dirs {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            let Ok(content) = fs::read_to_string(&path) else {
                continue;
            };
            if content.lines().any(|l| l.trim() == "NoDisplay=true") {
                continue;
            }
            let name = content
                .lines()
                .find_map(|l| l.strip_prefix("Name="))
                .map(str::trim);
            let exec = content
                .lines()
                .find_map(|l| l.strip_prefix("Exec="))
                .map(str::trim);
            let Some(exec_line) = exec else {
                continue;
            };
            let first = exec_line
                .split_whitespace()
                .find(|tok| !tok.contains('=') && *tok != "env")
                .unwrap_or("")
                .trim_matches('"');
            let proc_name = Path::new(first)
                .file_name()
                .and_then(|f| f.to_str())
                .unwrap_or("");
            if proc_name.is_empty() || proc_name.starts_with('%') {
                continue;
            }
            let key = proc_name.to_lowercase();
            if seen.insert(key) {
                results.push(InstalledApp {
                    name: name.unwrap_or(proc_name).to_string(),
                    process_name: proc_name.to_string(),
                    source: "installed",
                });
            }
        }
    }

    results.sort_by(|a, b| a.process_name.to_lowercase().cmp(&b.process_name.to_lowercase()));
    results
}

#[cfg(target_os = "macos")]
fn scan_macos() -> Vec<InstalledApp> {
    let mut results = Vec::new();
    let mut seen = HashSet::new();
    if let Ok(entries) = fs::read_dir("/Applications") {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("app") {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    let key = stem.to_lowercase();
                    if seen.insert(key) {
                        results.push(InstalledApp {
                            name: stem.to_string(),
                            process_name: stem.to_string(),
                            source: "installed",
                        });
                    }
                }
            }
        }
    }
    results.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    results
}

#[cfg(target_os = "windows")]
fn scan_windows() -> Vec<InstalledApp> {
    let mut results = Vec::new();
    let mut seen = HashSet::new();
    if let Ok(out) = Command::new("tasklist").args(["/FO", "CSV", "/NH"]).output() {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if let Some(first) = line.split(',').next() {
                let proc_name = first.trim_matches('"').trim();
                if proc_name.is_empty() {
                    continue;
                }
                let key = proc_name.to_lowercase();
                if seen.insert(key) {
                    results.push(InstalledApp {
                        name: proc_name.trim_end_matches(".exe").to_string(),
                        process_name: proc_name.to_string(),
                        source: "running",
                    });
                }
            }
        }
    }
    results.sort_by(|a, b| a.process_name.to_lowercase().cmp(&b.process_name.to_lowercase()));
    results
}
