use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command as TokioCommand};
use tokio::sync::Mutex;

use super::storage::{atomic_write_private, get_app_data_dir};
use super::types::{ConnectionStatus, TrafficStats};

pub fn get_singbox_binary_path() -> PathBuf {
    let bin_name = if cfg!(target_os = "windows") {
        "sing-box.exe"
    } else {
        "sing-box"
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

pub fn get_config_path() -> PathBuf {
    get_app_data_dir().join("singbox-config.json")
}

pub fn check_can_run_tun() -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(uid) = Command::new("id").arg("-u").output() {
            if String::from_utf8_lossy(&uid.stdout).trim() == "0" {
                return true;
            }
        }
        let bin = get_singbox_binary_path();
        if bin.exists() {
            for getcap in ["getcap", "/sbin/getcap", "/usr/sbin/getcap"] {
                if let Ok(out) = Command::new(getcap).arg(&bin).output() {
                    let text = String::from_utf8_lossy(&out.stdout).to_lowercase();
                    // Require cap_net_admin in the effective+permitted (=ep / =eip) capability set
                    if let Some((_, caps)) = text.split_once("cap_net_admin") {
                        if let Some(flags) = caps.split([' ', ',']).next() {
                            if flags.contains('=') && flags.contains('e') && flags.contains('p') {
                                return true;
                            }
                        }
                    }
                    // Fallback for multi-capability syntax like "cap_net_bind_service,cap_net_admin=ep"
                    if let Some((_, rhs)) = text.split_once('=') {
                        let lhs = text.split('=').next().unwrap_or("");
                        if lhs.contains("cap_net_admin") && rhs.contains('e') && rhs.contains('p') {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

pub struct SingboxRunner {
    child: Arc<Mutex<Option<Child>>>,
    polling_abort: Arc<Mutex<Option<tokio::task::AbortHandle>>>,
}

impl SingboxRunner {
    pub fn new() -> Self {
        Self {
            child: Arc::new(Mutex::new(None)),
            polling_abort: Arc::new(Mutex::new(None)),
        }
    }

    pub async fn stop(&self) {
        if let Some(handle) = self.polling_abort.lock().await.take() {
            handle.abort();
        }
        if let Some(mut proc) = self.child.lock().await.take() {
            let _ = proc.kill().await;
            let _ = proc.wait().await;
        }
    }

    pub async fn start<FStatus, FLog, FTraffic>(
        &self,
        config: &Value,
        clash_api_port: u16,
        clash_api_secret: String,
        stats_enabled: Arc<AtomicBool>,
        window_visible: Arc<AtomicBool>,
        on_status: FStatus,
        on_log: FLog,
        on_traffic: FTraffic,
    ) -> Result<(), String>
    where
        FStatus: Fn(ConnectionStatus, Option<String>) + Send + Sync + 'static,
        FLog: Fn(&'static str, String) + Send + Sync + 'static,
        FTraffic: Fn(TrafficStats) + Send + Sync + 'static,
    {
        self.stop().await;

        let bin = get_singbox_binary_path();
        if !bin.exists() {
            return Err(format!("Не найден бинарник sing-box: {}", bin.display()));
        }

        let cfg_path = get_config_path();
        let cfg_str = serde_json::to_string_pretty(config)
            .map_err(|e| format!("Ошибка сериализации конфига: {e}"))?;
        atomic_write_private(&cfg_path, cfg_str.as_bytes())
            .map_err(|e| format!("Ошибка записи конфига: {e}"))?;

        let check = TokioCommand::new(&bin)
            .args(["check", "-c"])
            .arg(&cfg_path)
            .output()
            .await
            .map_err(|e| format!("Не удалось запустить sing-box check: {e}"))?;
        if !check.status.success() {
            let stderr = String::from_utf8_lossy(&check.stderr);
            return Err(format!("Ошибка конфига sing-box: {}", stderr.trim()));
        }

        on_status(ConnectionStatus::Connecting, None);

        let mut cmd = TokioCommand::new(&bin);
        cmd.args(["run", "-c"])
            .arg(&cfg_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Не удалось запустить sing-box: {e}"))?;

        let on_status = Arc::new(on_status);
        let on_log = Arc::new(on_log);
        let on_traffic = Arc::new(on_traffic);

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

        // Give sing-box a moment to bind ports; detect early failure
        tokio::time::sleep(Duration::from_millis(650)).await;
        {
            let mut guard = self.child.lock().await;
            if let Some(ref mut c) = *guard {
                if let Ok(Some(exit)) = c.try_wait() {
                    let code = exit.code().unwrap_or(-1);
                    guard.take();
                    let msg = format!("sing-box завершился с кодом {code}");
                    on_status(ConnectionStatus::Error, Some(msg.clone()));
                    return Err(msg);
                }
            }
        }

        on_status(ConnectionStatus::Connected, None);

        // Start lightweight raw-TCP Clash API traffic polling (zero reqwest overhead)
        let traffic_cb = on_traffic.clone();
        let child_ref = self.child.clone();
        let status_cb = on_status.clone();
        let join = tokio::spawn(async move {
            let mut last_up = 0u64;
            let mut last_down = 0u64;
            let mut conn_seen: std::collections::HashMap<String, (u64, u64)> =
                std::collections::HashMap::new();
            // Use HTTP/1.0 so sing-box's Clash API never sends Transfer-Encoding: chunked
            // (which breaks serde_json parsing when many connections are active).
            let req = format!(
                "GET /connections HTTP/1.0\r\nHost: 127.0.0.1:{clash_api_port}\r\nAuthorization: Bearer {clash_api_secret}\r\n\r\n"
            );
            let mut read_buf = Vec::with_capacity(16384);

            let mut last_poll = Instant::now();
            loop {
                let interval = if window_visible.load(Ordering::Relaxed) {
                    Duration::from_secs(1)
                } else {
                    Duration::from_secs(3)
                };
                tokio::time::sleep(interval).await;

                // Monitor child exit
                {
                    let mut guard = child_ref.lock().await;
                    if let Some(ref mut c) = *guard {
                        if let Ok(Some(exit)) = c.try_wait() {
                            guard.take();
                            if !exit.success() {
                                let code = exit.code().unwrap_or(-1);
                                status_cb(
                                    ConnectionStatus::Error,
                                    Some(format!("sing-box завершился с кодом {code}")),
                                );
                            } else {
                                status_cb(ConnectionStatus::Disconnected, None);
                            }
                            traffic_cb(TrafficStats::default());
                            break;
                        }
                    } else {
                        break;
                    }
                }

                // When statistics collection is disabled in settings, skip Clash API polling completely
                if !stats_enabled.load(Ordering::Relaxed) {
                    continue;
                }

                // Always poll Clash API so statistics stay accurate even while minimized in tray
                // (UI redraws are skipped in main.rs when window_visible is false).
                if let Some(data) = fetch_clash_json(clash_api_port, &req, &mut read_buf).await {
                    let up_total = data.get("uploadTotal").and_then(|v| v.as_u64()).unwrap_or(0);
                    let down_total = data.get("downloadTotal").and_then(|v| v.as_u64()).unwrap_or(0);
                    let mut proxy_delta = 0u64;
                    let mut direct_delta = 0u64;
                    let mut app_deltas: Vec<(String, u64, bool)> = Vec::new();
                    let mut domain_deltas: Vec<(String, u64, bool)> = Vec::new();
                    let mut active_ids = std::collections::HashSet::new();
                    let mut active_count = 0usize;

                    if let Some(conns) = data.get("connections").and_then(|v| v.as_array()) {
                        active_count = conns.len();
                        for conn in conns {
                            let Some(id) = conn.get("id").and_then(|v| v.as_str()) else {
                                continue;
                            };
                            active_ids.insert(id.to_string());
                            let up = conn.get("upload").and_then(|v| v.as_u64()).unwrap_or(0);
                            let down = conn.get("download").and_then(|v| v.as_u64()).unwrap_or(0);
                            let (prev_up, prev_down) = conn_seen.get(id).copied().unwrap_or((0, 0));
                            let delta = up.saturating_sub(prev_up) + down.saturating_sub(prev_down);
                            conn_seen.insert(id.to_string(), (up, down));

                            if delta == 0 {
                                continue;
                            }

                            let is_proxy = conn
                                .get("chains")
                                .and_then(|v| v.as_array())
                                .map(|arr| {
                                    let chains: Vec<&str> =
                                        arr.iter().filter_map(|x| x.as_str()).collect();
                                    if chains.iter().any(|c| c.eq_ignore_ascii_case("direct")) {
                                        false
                                    } else {
                                        chains.iter().any(|c| c.eq_ignore_ascii_case("proxy"))
                                            || !chains.is_empty()
                                    }
                                })
                                .unwrap_or(true);

                            if is_proxy {
                                proxy_delta += delta;
                            } else {
                                direct_delta += delta;
                            }

                            let meta = conn.get("metadata");
                            let raw_proc = meta
                                .and_then(|m| {
                                    m.get("processPath")
                                        .or_else(|| m.get("process"))
                                        .and_then(|v| v.as_str())
                                })
                                .unwrap_or("");
                            let proc_name = if raw_proc.is_empty() {
                                "Системный трафик".to_string()
                            } else {
                                std::path::Path::new(raw_proc)
                                    .file_name()
                                    .and_then(|f| f.to_str())
                                    .unwrap_or(raw_proc)
                                    .to_string()
                            };
                            app_deltas.push((proc_name, delta, is_proxy));

                            let host = meta
                                .and_then(|m| {
                                    m.get("host")
                                        .and_then(|v| v.as_str())
                                        .filter(|s| !s.is_empty())
                                        .or_else(|| {
                                            m.get("destinationIP")
                                                .and_then(|v| v.as_str())
                                                .filter(|s| !s.is_empty())
                                        })
                                })
                                .unwrap_or("unknown")
                                .to_string();
                            domain_deltas.push((host, delta, is_proxy));
                        }
                    }

                    // Prune closed connections so memory stays bounded
                    conn_seen.retain(|id, _| active_ids.contains(id));

                    // Normalize per-second speed by actual elapsed poll interval (1s visible / 3s in tray)
                    let elapsed_secs = last_poll.elapsed().as_secs_f64().max(1.0);
                    last_poll = Instant::now();
                    let up_delta = up_total.saturating_sub(last_up);
                    let down_delta = down_total.saturating_sub(last_down);
                    let up_speed = (up_delta as f64 / elapsed_secs) as u64;
                    let down_speed = (down_delta as f64 / elapsed_secs) as u64;
                    let total_delta = up_delta + down_delta;
                    let counted_delta = proxy_delta + direct_delta;
                    if total_delta > counted_delta {
                        let missed = total_delta - counted_delta;
                        let is_proxy = proxy_delta >= direct_delta;
                        if is_proxy {
                            proxy_delta += missed;
                        } else {
                            direct_delta += missed;
                        }
                        app_deltas.push(("Короткие соединения".to_string(), missed, is_proxy));
                    }

                    let stats = TrafficStats {
                        up_speed,
                        down_speed,
                        up_total,
                        down_total,
                        proxy_speed: proxy_delta,
                        direct_speed: direct_delta,
                        active_connections: active_count,
                        proxy_app_deltas: app_deltas,
                        domain_deltas,
                    };
                    last_up = up_total;
                    last_down = down_total;
                    traffic_cb(stats);
                }
            }
        });

        *self.polling_abort.lock().await = Some(join.abort_handle());
        Ok(())
    }
}

async fn fetch_clash_json(port: u16, req: &str, buf: &mut Vec<u8>) -> Option<Value> {
    let addr = format!("127.0.0.1:{port}");
    let mut stream = tokio::time::timeout(Duration::from_millis(1200), TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    stream.write_all(req.as_bytes()).await.ok()?;
    buf.clear();
    tokio::time::timeout(Duration::from_millis(1500), stream.read_to_end(buf))
        .await
        .ok()?
        .ok()?;
    let text = std::str::from_utf8(buf).ok()?;
    let body = text.split_once("\r\n\r\n")?.1;
    let json_start = body.find('{')?;
    let json_end = body.rfind('}')?;
    serde_json::from_str(&body[json_start..=json_end]).ok()
}

pub async fn measure_tcp_latency(host: &str, port: u16) -> Option<u64> {
    let start = Instant::now();
    let addr = format!("{host}:{port}");
    match tokio::time::timeout(Duration::from_millis(2500), TcpStream::connect(addr)).await {
        Ok(Ok(_stream)) => Some((start.elapsed().as_millis() as u64).max(1)),
        _ => None,
    }
}
