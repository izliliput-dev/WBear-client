use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command as TokioCommand};
use tokio::sync::Mutex;

use super::storage::{atomic_write_private, get_app_data_dir};
use super::types::ConnectionStatus;

#[allow(dead_code)]
pub fn get_xray_binary_path() -> PathBuf {
    let bin_name = if cfg!(target_os = "windows") {
        "xray-rust.exe"
    } else {
        "xray-rust"
    };

    let candidates = [
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("bin").join(bin_name))),
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("resources/bin").join(bin_name))),
        Some(PathBuf::from("resources/bin").join(bin_name)),
        Some(PathBuf::from("../resources/bin").join(bin_name)),
    ];

    for c in candidates.into_iter().flatten() {
        if c.exists() {
            return c;
        }
    }

    PathBuf::from(bin_name)
}

#[allow(dead_code)]
pub fn get_xray_config_path() -> PathBuf {
    get_app_data_dir().join("xray-config.json")
}

#[allow(dead_code)]
pub struct XrayRunner {
    child: Arc<Mutex<Option<Child>>>,
    monitor_abort: Arc<Mutex<Option<tokio::task::AbortHandle>>>,
}

#[allow(dead_code)]
impl XrayRunner {
    pub fn new() -> Self {
        Self {
            child: Arc::new(Mutex::new(None)),
            monitor_abort: Arc::new(Mutex::new(None)),
        }
    }

    pub async fn stop(&self) {
        if let Some(handle) = self.monitor_abort.lock().await.take() {
            handle.abort();
        }
        if let Some(mut proc) = self.child.lock().await.take() {
            let _ = proc.kill().await;
            let _ = proc.wait().await;
        }
    }

    pub async fn start<FStatus, FLog>(
        &self,
        config: &Value,
        on_status: FStatus,
        on_log: FLog,
    ) -> Result<(), String>
    where
        FStatus: Fn(ConnectionStatus, Option<String>) + Send + Sync + 'static,
        FLog: Fn(&'static str, String) + Send + Sync + 'static,
    {
        self.stop().await;

        let bin = get_xray_binary_path();
        if !bin.exists() {
            return Err(format!("Не найден бинарник xray-rust: {}", bin.display()));
        }

        let cfg_path = get_xray_config_path();
        let cfg_str = serde_json::to_string_pretty(config)
            .map_err(|e| format!("Ошибка сериализации конфига xray-rust: {e}"))?;
        atomic_write_private(&cfg_path, cfg_str.as_bytes())
            .map_err(|e| format!("Ошибка записи конфига xray-rust: {e}"))?;

        let check = TokioCommand::new(&bin)
            .args(["config", "check", "--config"])
            .arg(&cfg_path)
            .arg("--json")
            .output()
            .await
            .map_err(|e| format!("Не удалось запустить xray-rust config check: {e}"))?;
        if !check.status.success() {
            let stdout = String::from_utf8_lossy(&check.stdout);
            let stderr = String::from_utf8_lossy(&check.stderr);
            let detail = if !stdout.trim().is_empty() {
                stdout.trim()
            } else {
                stderr.trim()
            };
            return Err(format!("Ошибка конфига xray-rust: {detail}"));
        }

        on_status(ConnectionStatus::Connecting, None);

        let mut cmd = TokioCommand::new(&bin);
        cmd.args(["run", "-config"])
            .arg(&cfg_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Не удалось запустить xray-rust: {e}"))?;

        let on_status = Arc::new(on_status);
        let on_log = Arc::new(on_log);

        if let Some(stderr) = child.stderr.take() {
            let log_cb = on_log.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let lower = line.to_lowercase();
                    let level = if lower.contains("error") || lower.contains("fatal") {
                        "error"
                    } else if lower.contains("warn") {
                        "warn"
                    } else {
                        "info"
                    };
                    log_cb(level, line);
                }
            });
        }

        if let Some(stdout) = child.stdout.take() {
            let log_cb = on_log.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    log_cb("info", line);
                }
            });
        }

        *self.child.lock().await = Some(child);

        tokio::time::sleep(Duration::from_millis(500)).await;
        {
            let mut guard = self.child.lock().await;
            if let Some(ref mut c) = *guard {
                if let Ok(Some(exit)) = c.try_wait() {
                    let code = exit.code().unwrap_or(-1);
                    guard.take();
                    let msg = format!("xray-rust завершился с кодом {code}");
                    on_status(ConnectionStatus::Error, Some(msg.clone()));
                    return Err(msg);
                }
            }
        }

        on_status(ConnectionStatus::Connected, None);

        let child_ref = self.child.clone();
        let status_cb = on_status.clone();
        let join = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let mut guard = child_ref.lock().await;
                if let Some(ref mut c) = *guard {
                    if let Ok(Some(exit)) = c.try_wait() {
                        guard.take();
                        if !exit.success() {
                            let code = exit.code().unwrap_or(-1);
                            status_cb(
                                ConnectionStatus::Error,
                                Some(format!("xray-rust завершился с кодом {code}")),
                            );
                        } else {
                            status_cb(ConnectionStatus::Disconnected, None);
                        }
                        break;
                    }
                } else {
                    break;
                }
            }
        });

        *self.monitor_abort.lock().await = Some(join.abort_handle());
        Ok(())
    }
}

pub async fn measure_tcp_latency(host: &str, port: u16) -> Option<u64> {
    use std::time::Instant;
    use tokio::net::TcpStream;

    let start = Instant::now();
    let addr = format!("{host}:{port}");
    match tokio::time::timeout(Duration::from_millis(2500), TcpStream::connect(addr)).await {
        Ok(Ok(_stream)) => Some((start.elapsed().as_millis() as u64).max(1)),
        _ => None,
    }
}

/// Pre-resolve a server hostname to IPv4 on the host side so xray-rust dials the IP directly
/// while keeping the original domain in `serverName` and `grpcSettings.authority`.
pub async fn resolve_server_ipv4(host: &str, port: u16) -> Option<String> {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let target = format!("{trimmed}:{port}");
    let addrs = tokio::time::timeout(
        Duration::from_millis(3000),
        tokio::net::lookup_host(target),
    )
    .await
    .ok()?
    .ok()?;
    for addr in addrs {
        if addr.is_ipv4() {
            return Some(addr.ip().to_string());
        }
    }
    None
}

/// Real end-to-end health check through the local xray-rust HTTP proxy.
pub fn probe_http_proxy(listen: &str, port: u16) -> Result<(String, u64), String> {
    use std::time::Instant;

    let host = match listen.trim() {
        "" | "0.0.0.0" | "::" => "127.0.0.1",
        other => other,
    };
    let proxy_url = format!("http://{host}:{port}");
    let proxy = ureq::Proxy::new(&proxy_url).map_err(|e| format!("proxy url: {e}"))?;
    let agent = ureq::AgentBuilder::new()
        .proxy(proxy)
        .timeout_connect(Duration::from_secs(4))
        .timeout_read(Duration::from_secs(5))
        .timeout(Duration::from_secs(7))
        .build();

    let start = Instant::now();
    let resp = agent
        .get("https://api.ipify.org")
        .call()
        .map_err(|e| e.to_string())?;
    let body = resp
        .into_string()
        .map_err(|e| format!("read body: {e}"))?
        .trim()
        .to_string();
    let rtt_ms = (start.elapsed().as_millis() as u64).max(1);
    if body.is_empty() {
        return Err("пустой ответ от api.ipify.org".to_string());
    }
    Ok((body, rtt_ms))
}
