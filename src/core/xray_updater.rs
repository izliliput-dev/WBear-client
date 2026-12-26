use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use serde_json::Value;

use super::storage::{atomic_write_private, get_app_data_dir};

pub const DEFAULT_CORE_VERSION: &str = "v0.12.0";
pub const XRAY_REPO_URL: &str = "https://github.com/aimalygin/xray-rust.git";
const GITHUB_LATEST_API: &str = "https://api.github.com/repos/aimalygin/xray-rust/releases/latest";

#[derive(Debug, Clone)]
pub struct XrayReleaseInfo {
    pub tag: String,
    pub published_date: String,
}

pub fn get_version_file_path() -> PathBuf {
    get_app_data_dir().join("xray-core-version.txt")
}

pub fn read_current_core_version() -> String {
    fs::read_to_string(get_version_file_path())
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_CORE_VERSION.to_string())
}

pub fn write_current_core_version(tag: &str) {
    let path = get_version_file_path();
    let _ = atomic_write_private(&path, tag.trim().as_bytes());
}

fn parse_semver(tag: &str) -> Option<(u64, u64, u64)> {
    let cleaned = tag.trim().trim_start_matches('v').trim_start_matches('V');
    let core = cleaned.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(c), Some(l)) => l > c,
        _ => current.trim() != latest.trim() && !latest.trim().is_empty(),
    }
}

pub fn check_latest_xray_release() -> Result<XrayReleaseInfo, String> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout_read(Duration::from_secs(6))
        .timeout(Duration::from_secs(8))
        .build();

    let resp = agent
        .get(GITHUB_LATEST_API)
        .set("User-Agent", "wbear-vpn-xray-rs")
        .set("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| format!("Ошибка запроса к GitHub API: {e}"))?;

    let text = resp
        .into_string()
        .map_err(|e| format!("Ошибка чтения ответа GitHub: {e}"))?;
    let json: Value =
        serde_json::from_str(&text).map_err(|e| format!("Некорректный JSON GitHub: {e}"))?;

    let tag = json
        .get("tag_name")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "В ответе GitHub отсутствует tag_name".to_string())?;

    let published_date = json
        .get("published_at")
        .and_then(|v| v.as_str())
        .and_then(|s| s.split('T').next())
        .unwrap_or("")
        .to_string();

    Ok(XrayReleaseInfo {
        tag,
        published_date,
    })
}

fn find_lib_destination() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let rel = dir.join("../../resources/bin/libxray_ffi.so");
            if rel.parent().map(|p| p.exists()).unwrap_or(false) {
                return rel;
            }
            let local = dir.join("resources/bin/libxray_ffi.so");
            if local.parent().map(|p| p.exists()).unwrap_or(false) {
                return local;
            }
        }
    }
    PathBuf::from("resources/bin/libxray_ffi.so")
}

fn find_patch_script() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for candidate in [
                dir.join("../../scripts/patch_xray_rust.py"),
                dir.join("scripts/patch_xray_rust.py"),
            ] {
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    let fallback = PathBuf::from("scripts/patch_xray_rust.py");
    if fallback.is_file() {
        Some(fallback)
    } else {
        None
    }
}

/// Clones/updates `aimalygin/xray-rust` at `tag`, applies the version-independent
/// per-process routing patch, builds `libxray_ffi.so` in release mode,
/// and replaces the project's `resources/bin/libxray_ffi.so`.
pub fn build_and_install_xray_core<F>(tag: &str, mut on_progress: F) -> Result<String, String>
where
    F: FnMut(String),
{
    let cache_dir = dirs::cache_dir()
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join("wbear-vpn")
        .join("xray-rust-src");

    if let Some(parent) = cache_dir.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Не удалось создать кэш-папку: {e}"))?;
    }

    if cache_dir.join(".git").exists() {
        on_progress(format!("Получение тега {tag} с GitHub..."));
        let fetch = Command::new("git")
            .args(["-C"])
            .arg(&cache_dir)
            .args(["fetch", "--depth", "1", "origin", "tag", tag])
            .output()
            .map_err(|e| format!("Не удалось запустить git fetch: {e}"))?;
        if !fetch.status.success() {
            let err = String::from_utf8_lossy(&fetch.stderr);
            return Err(format!("git fetch failed: {}", err.trim()));
        }
        let checkout = Command::new("git")
            .args(["-C"])
            .arg(&cache_dir)
            .args(["checkout", "--force", tag])
            .output()
            .map_err(|e| format!("Не удалось запустить git checkout: {e}"))?;
        if !checkout.status.success() {
            let err = String::from_utf8_lossy(&checkout.stderr);
            return Err(format!("git checkout failed: {}", err.trim()));
        }
    } else {
        on_progress(format!("Клонирование aimalygin/xray-rust ({tag})..."));
        let _ = fs::remove_dir_all(&cache_dir);
        let clone = Command::new("git")
            .args([
                "clone",
                "--depth",
                "1",
                "--branch",
                tag,
                XRAY_REPO_URL,
            ])
            .arg(&cache_dir)
            .output()
            .map_err(|e| format!("Не удалось запустить git clone: {e}"))?;
        if !clone.status.success() {
            let err = String::from_utf8_lossy(&clone.stderr);
            return Err(format!("git clone failed: {}", err.trim()));
        }
    }

    if let Some(script) = find_patch_script() {
        on_progress(format!("Применение патча process_name к ядру {tag}..."));
        let patch = Command::new("python3")
            .arg(&script)
            .arg(&cache_dir)
            .output()
            .map_err(|e| format!("Не удалось запустить python3 для патча ядра: {e}"))?;
        if !patch.status.success() {
            let stderr = String::from_utf8_lossy(&patch.stderr);
            let stdout = String::from_utf8_lossy(&patch.stdout);
            return Err(format!(
                "Ошибка патча ядра: {} {}",
                stdout.trim(),
                stderr.trim()
            ));
        }
    } else {
        on_progress("Скрипт scripts/patch_xray_rust.py не найден — сборка без патча process_name.".to_string());
    }

    on_progress(format!("Сборка libxray_ffi.so ({tag})... Это займёт 3–5 минут."));
    let manifest = cache_dir.join("Cargo.toml");
    let build = Command::new("cargo")
        .args(["build", "--release", "--locked", "-p", "xray-ffi", "--manifest-path"])
        .arg(&manifest)
        .output()
        .map_err(|e| format!("Не удалось запустить cargo build: {e}"))?;
    if !build.status.success() {
        let stderr = String::from_utf8_lossy(&build.stderr);
        let tail: String = stderr
            .lines()
            .rev()
            .take(5)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join(" | ");
        return Err(format!("Ошибка сборки xray-ffi: {tail}"));
    }

    let built_so = cache_dir.join("target/release/libxray_ffi.so");
    if !built_so.exists() {
        return Err(format!("Не найден собранный файл {}", built_so.display()));
    }

    let dest = find_lib_destination();
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let tmp = dest.with_extension("so.tmp");
    fs::copy(&built_so, &tmp).map_err(|e| format!("Ошибка копирования .so: {e}"))?;
    fs::rename(&tmp, &dest).map_err(|e| format!("Ошибка замены .so: {e}"))?;
    write_current_core_version(tag);

    let sys_so = PathBuf::from("/usr/local/lib/libxray_ffi.so");
    let msg = if sys_so.exists() {
        format!(
            "Ядро {tag} собрано в {}. Чтобы обновить системную копию (для TUN/setcap): sudo cp \"{}\" /usr/local/lib/libxray_ffi.so && sudo ldconfig и перезапустите клиент.",
            dest.display(),
            dest.display()
        )
    } else {
        format!(
            "Ядро {tag} установлено в {}. Перезапустите клиент для применения.",
            dest.display()
        )
    };
    Ok(msg)
}
