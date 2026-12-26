use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::sync::Mutex;

use super::linux_tun::LinuxTunGuard;
use super::types::{ConnectionStatus, TrafficStats};

#[repr(C)]
struct XrayCoreHandle {
    _private: [u8; 0],
}

#[repr(C)]
struct XrayError {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Default)]
struct XrayTcpOpenErrorEvent {
    reserved: u64,
}

type XraySocketProtectCallback =
    Option<unsafe extern "C" fn(fd: c_int, user_data: *mut c_void) -> c_int>;

type ProcessRouteCallback = Option<
    unsafe extern "C" fn(
        is_udp: c_int,
        src_ip: *const c_char,
        src_port: u16,
        user_data: *mut c_void,
    ) -> c_int,
>;

extern "C" {
    #[cfg(unix)]
    fn geteuid() -> u32;
    fn xray_ffi_version_major() -> u32;
    fn xray_ffi_version_minor() -> u32;
    fn xray_core_set_process_route_callback(
        callback: ProcessRouteCallback,
        user_data: *mut c_void,
    );
    fn xray_core_new(error: *mut *mut XrayError) -> *mut XrayCoreHandle;
    fn xray_core_set_file_logging(
        handle: *mut XrayCoreHandle,
        log_dir: *const c_char,
        enabled: c_int,
        error: *mut *mut XrayError,
    ) -> i32;
    fn xray_tun_poll_tcp_open_error_event(
        handle: *mut XrayCoreHandle,
        event: *mut XrayTcpOpenErrorEvent,
        target_buffer: *mut c_char,
        target_buffer_len: usize,
        target_written: *mut usize,
        outbound_tag_buffer: *mut c_char,
        outbound_tag_buffer_len: usize,
        outbound_tag_written: *mut usize,
        error_message_buffer: *mut c_char,
        error_message_buffer_len: usize,
        error_message_written: *mut usize,
        error: *mut *mut XrayError,
    ) -> i32;
    fn xray_core_set_socket_protect_callback(
        handle: *mut XrayCoreHandle,
        callback: XraySocketProtectCallback,
        user_data: *mut c_void,
        error: *mut *mut XrayError,
    ) -> i32;
    fn xray_core_load_config_json(
        handle: *mut XrayCoreHandle,
        json: *const c_char,
        error: *mut *mut XrayError,
    ) -> i32;
    fn xray_core_set_tun_mtu(
        handle: *mut XrayCoreHandle,
        mtu: u16,
        error: *mut *mut XrayError,
    ) -> i32;
    fn xray_core_set_tun_fd(
        handle: *mut XrayCoreHandle,
        fd: c_int,
        packet_format: c_int,
        close_policy: c_int,
        error: *mut *mut XrayError,
    ) -> i32;
    fn xray_core_start(handle: *mut XrayCoreHandle, error: *mut *mut XrayError) -> i32;
    fn xray_core_stop(handle: *mut XrayCoreHandle, error: *mut *mut XrayError) -> i32;
    fn xray_core_free(handle: *mut XrayCoreHandle);
    fn xray_core_outbound_accounting_snapshot_json(
        handle: *const XrayCoreHandle,
        buffer: *mut c_char,
        buffer_len: usize,
        written: *mut usize,
        error: *mut *mut XrayError,
    ) -> i32;
    fn xray_core_connection_snapshot_json(
        handle: *const XrayCoreHandle,
        buffer: *mut c_char,
        buffer_len: usize,
        written: *mut usize,
        error: *mut *mut XrayError,
    ) -> i32;
    fn xray_core_probe_outbound_url(
        handle: *mut XrayCoreHandle,
        url: *const c_char,
        timeout_ms: u64,
        outbound_tag: *const c_char,
        delay_ms: *mut u64,
        failure_kind: *mut i32,
        http_status: *mut u16,
        error: *mut *mut XrayError,
    ) -> i32;
    fn xray_error_message(error: *const XrayError) -> *const c_char;
    fn xray_error_free(error: *mut XrayError);
}

unsafe fn take_error(err: *mut XrayError, status: i32) -> String {
    if !err.is_null() {
        let msg_ptr = xray_error_message(err);
        let msg = if !msg_ptr.is_null() {
            CStr::from_ptr(msg_ptr).to_string_lossy().into_owned()
        } else {
            format!("xray-ffi error code {status}")
        };
        xray_error_free(err);
        msg
    } else {
        format!("xray-ffi error code {status}")
    }
}

unsafe extern "C" fn process_route_cb(
    is_udp: c_int,
    src_ip: *const c_char,
    src_port: u16,
    _user_data: *mut c_void,
) -> c_int {
    if src_ip.is_null() {
        return 0;
    }
    let Ok(ip_str) = CStr::from_ptr(src_ip).to_str() else {
        return 0;
    };
    let Ok(ip) = ip_str.parse::<std::net::IpAddr>() else {
        return 0;
    };
    match super::process_resolver::match_process_action(is_udp != 0, ip, src_port) {
        Some("proxy") => 1,
        Some("direct") => 2,
        Some("block") => 3,
        _ => 0,
    }
}

static PROTECT_OK: AtomicU64 = AtomicU64::new(0);
static PROTECT_ERR: AtomicU64 = AtomicU64::new(0);
static PROTECT_LAST_ERRNO: AtomicI32 = AtomicI32::new(0);

#[cfg(target_os = "linux")]
unsafe extern "C" fn protect_socket_fwmark(fd: c_int, _user_data: *mut c_void) -> c_int {
    const SOL_SOCKET: i32 = 1;
    const SO_MARK: i32 = 36;
    let mark: u32 = super::linux_tun::XRAY_FWMARK;
    let rc = super::linux_tun::setsockopt_c(
        fd,
        SOL_SOCKET,
        SO_MARK,
        &mark as *const u32 as *const c_void,
        std::mem::size_of::<u32>() as u32,
    );
    if rc == 0 {
        PROTECT_OK.fetch_add(1, Ordering::Relaxed);
        // xray-ffi expects non-zero (true) on success, 0 (false) on failure (Android VpnService.protect convention)
        1
    } else {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
        PROTECT_ERR.fetch_add(1, Ordering::Relaxed);
        PROTECT_LAST_ERRNO.store(errno, Ordering::Relaxed);
        eprintln!("[wbear0] protect_socket_fwmark(fd={fd}) FAILED errno={errno}");
        0
    }
}

fn read_tun_stat(name: &str) -> u64 {
    let path = format!("/sys/class/net/wbear0/statistics/{name}");
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

struct HandlePtr(*mut XrayCoreHandle);
unsafe impl Send for HandlePtr {}
unsafe impl Sync for HandlePtr {}

struct ActiveCore {
    handle: HandlePtr,
    tun_guard: Option<LinuxTunGuard>,
}

impl ActiveCore {
    fn shutdown(mut self) {
        unsafe {
            let mut err: *mut XrayError = ptr::null_mut();
            let _ = xray_core_stop(self.handle.0, &mut err);
            if !err.is_null() {
                xray_error_free(err);
            }
            xray_core_free(self.handle.0);
        }
        if let Some(ref mut guard) = self.tun_guard {
            guard.cleanup();
        }
    }
}

pub fn ffi_version_string() -> String {
    unsafe {
        format!(
            "ABI {}.{}",
            xray_ffi_version_major(),
            xray_ffi_version_minor()
        )
    }
}

fn poll_tcp_open_errors(handle: *mut XrayCoreHandle, limit: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut target = [0u8; 256];
    let mut outbound = [0u8; 64];
    let mut errmsg = [0u8; 512];
    for _ in 0..limit {
        let mut ev = XrayTcpOpenErrorEvent::default();
        let (mut tw, mut ow, mut ew) = (0usize, 0usize, 0usize);
        let mut err: *mut XrayError = ptr::null_mut();
        let rc = unsafe {
            xray_tun_poll_tcp_open_error_event(
                handle,
                &mut ev,
                target.as_mut_ptr() as *mut c_char,
                target.len(),
                &mut tw,
                outbound.as_mut_ptr() as *mut c_char,
                outbound.len(),
                &mut ow,
                errmsg.as_mut_ptr() as *mut c_char,
                errmsg.len(),
                &mut ew,
                &mut err,
            )
        };
        if !err.is_null() {
            unsafe { xray_error_free(err) };
        }
        if rc != 0 {
            break;
        }
        let t = String::from_utf8_lossy(&target[..tw.min(target.len())]);
        let o = String::from_utf8_lossy(&outbound[..ow.min(outbound.len())]);
        let m = String::from_utf8_lossy(&errmsg[..ew.min(errmsg.len())]);
        out.push(format!("[tcpOpenError] {t} via {o}: {m}"));
    }
    out
}

fn read_connections_json(handle: *const XrayCoreHandle) -> Option<Value> {
    let mut buf = vec![0u8; 65536];
    let mut written: usize = 0;
    let mut err: *mut XrayError = ptr::null_mut();
    let rc = unsafe {
        xray_core_connection_snapshot_json(
            handle,
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
            &mut written,
            &mut err,
        )
    };
    if !err.is_null() {
        unsafe { xray_error_free(err) };
    }
    if rc == 7 && written > buf.len() {
        // BufferTooSmall: resize once and retry
        buf.resize(written + 1024, 0);
        let mut err2: *mut XrayError = ptr::null_mut();
        let rc2 = unsafe {
            xray_core_connection_snapshot_json(
                handle,
                buf.as_mut_ptr() as *mut c_char,
                buf.len(),
                &mut written,
                &mut err2,
            )
        };
        if !err2.is_null() {
            unsafe { xray_error_free(err2) };
        }
        if rc2 != 0 || written == 0 || written > buf.len() {
            return None;
        }
    } else if rc != 0 || written == 0 || written > buf.len() {
        return None;
    }
    serde_json::from_slice(&buf[..written]).ok()
}

fn read_accounting_json(handle: *const XrayCoreHandle) -> Option<Value> {
    let mut buf = vec![0u8; 8192];
    let mut written: usize = 0;
    let mut err: *mut XrayError = ptr::null_mut();
    let rc = unsafe {
        xray_core_outbound_accounting_snapshot_json(
            handle,
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
            &mut written,
            &mut err,
        )
    };
    if !err.is_null() {
        unsafe { xray_error_free(err) };
    }
    if rc != 0 || written == 0 || written > buf.len() {
        return None;
    }
    serde_json::from_slice(&buf[..written]).ok()
}

pub struct XrayEmbeddedRunner {
    active: Arc<Mutex<Option<ActiveCore>>>,
    polling_abort: Arc<Mutex<Option<tokio::task::AbortHandle>>>,
}

impl XrayEmbeddedRunner {
    pub fn new() -> Self {
        Self {
            active: Arc::new(Mutex::new(None)),
            polling_abort: Arc::new(Mutex::new(None)),
        }
    }

    pub async fn stop(&self) {
        if let Some(h) = self.polling_abort.lock().await.take() {
            h.abort();
        }
        if let Some(core) = self.active.lock().await.take() {
            tokio::task::spawn_blocking(move || core.shutdown())
                .await
                .ok();
        }
    }

    pub async fn start<FStatus, FLog, FTraffic>(
        &self,
        config: &Value,
        enable_tun: bool,
        bypass_ip: Option<String>,
        mtu: u16,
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
        on_status(ConnectionStatus::Connecting, None);

        let cfg_str = serde_json::to_string(config)
            .map_err(|e| format!("Ошибка сериализации конфига xray-core-rs: {e}"))?;
        let cfg_cstr = CString::new(cfg_str)
            .map_err(|_| "Конфиг xray-core-rs содержит нулевой байт".to_string())?;

        PROTECT_OK.store(0, Ordering::Relaxed);
        PROTECT_ERR.store(0, Ordering::Relaxed);
        PROTECT_LAST_ERRNO.store(0, Ordering::Relaxed);

        let started = tokio::task::spawn_blocking(move || -> Result<(ActiveCore, String), String> {
            let mut err: *mut XrayError = ptr::null_mut();
            let handle = unsafe { xray_core_new(&mut err) };
            if handle.is_null() {
                return Err(unsafe { take_error(err, -1) });
            }

            // Enable xray-core-rs internal file logging in a per-user directory so
            // root (TUN) and unprivileged (Proxy) runs don't collide on permissions.
            let log_dir = {
                #[cfg(unix)]
                {
                    let uid = unsafe { geteuid() };
                    format!("/tmp/wbear-xray-logs-{uid}")
                }
                #[cfg(not(unix))]
                {
                    std::env::temp_dir()
                        .join("wbear-xray-logs")
                        .to_string_lossy()
                        .into_owned()
                }
            };
            let _ = std::fs::create_dir_all(&log_dir);
            if let Ok(log_cstr) = CString::new(log_dir.as_str()) {
                let rc_log =
                    unsafe { xray_core_set_file_logging(handle, log_cstr.as_ptr(), 1, &mut err) };
                if rc_log != 0 {
                    let msg = unsafe { take_error(err, rc_log) };
                    eprintln!("[xray-core] set_file_logging failed: {msg}");
                    err = ptr::null_mut();
                } else {
                    eprintln!("[xray-core] file logging -> {log_dir}");
                }
            }

            // Register host per-process routing callback (Linux /proc + Windows iphlpapi)
            unsafe {
                xray_core_set_process_route_callback(Some(process_route_cb), ptr::null_mut());
            }

            // Register SO_MARK socket protector before config load when TUN is enabled
            #[cfg(target_os = "linux")]
            if enable_tun {
                let rc = unsafe {
                    xray_core_set_socket_protect_callback(
                        handle,
                        Some(protect_socket_fwmark),
                        ptr::null_mut(),
                        &mut err,
                    )
                };
                if rc != 0 {
                    let msg = unsafe { take_error(err, rc) };
                    unsafe { xray_core_free(handle) };
                    return Err(format!("set_socket_protect_callback: {msg}"));
                }
            }

            let mut tun_guard = None;
            if enable_tun {
                let safe_mtu = mtu.clamp(1280, 1500);
                let (fd, mut guard) =
                    match LinuxTunGuard::open_and_configure(safe_mtu, bypass_ip.as_deref()) {
                    Ok(pair) => pair,
                    Err(e) => {
                        unsafe { xray_core_free(handle) };
                        return Err(e);
                    }
                };
                let rc_mtu = unsafe { xray_core_set_tun_mtu(handle, safe_mtu, &mut err) };
                if rc_mtu != 0 {
                    let _ = unsafe { take_error(err, rc_mtu) };
                    err = ptr::null_mut();
                }
                // `xray_core_set_tun_fd` MUST be called before `xray_core_load_config_json`.
                // RawIp = 0, Owned = 1 (xray-core-rs owns and closes the fd on stop).
                let rc_fd = unsafe { xray_core_set_tun_fd(handle, fd, 0, 1, &mut err) };
                if rc_fd != 0 {
                    let msg = unsafe { take_error(err, rc_fd) };
                    guard.cleanup();
                    unsafe { xray_core_free(handle) };
                    return Err(format!("set_tun_fd: {msg}"));
                }
                tun_guard = Some(guard);
            }

            let rc = unsafe { xray_core_load_config_json(handle, cfg_cstr.as_ptr(), &mut err) };
            if rc != 0 {
                let msg = unsafe { take_error(err, rc) };
                if let Some(mut guard) = tun_guard {
                    guard.cleanup();
                }
                unsafe { xray_core_free(handle) };
                return Err(format!("Ошибка конфига xray-core-rs: {msg}"));
            }

            let rc = unsafe { xray_core_start(handle, &mut err) };
            if rc != 0 {
                let msg = unsafe { take_error(err, rc) };
                if let Some(mut guard) = tun_guard {
                    guard.cleanup();
                }
                unsafe { xray_core_free(handle) };
                return Err(format!("xray_core_start: {msg}"));
            }

            Ok((
                ActiveCore {
                    handle: HandlePtr(handle),
                    tun_guard,
                },
                log_dir,
            ))
        })
        .await
        .map_err(|e| format!("join error: {e}"))??;

        let (started, log_dir) = started;
        let handle_ptr = started.handle.0 as usize;
        *self.active.lock().await = Some(started);

        let log_cb = Arc::new(on_log);
        log_cb(
            "info",
            format!(
                "Встроенное ядро xray-core-rs ({}) запущено{} | логи: {log_dir}",
                ffi_version_string(),
                if enable_tun { " [TUN wbear0]" } else { "" }
            ),
        );
        on_status(ConnectionStatus::Connected, None);

        // Live accounting polling directly from in-process xray-core-rs (zero HTTP/JSON overhead)
        let active_ref = self.active.clone();
        let traffic_cb = Arc::new(on_traffic);
        let log_cb_poll = log_cb.clone();
        let join = tokio::spawn(async move {
            let mut last_up = 0u64;
            let mut last_down = 0u64;
            let mut last_proxy = 0u64;
            let mut last_direct = 0u64;
            let mut last_poll = std::time::Instant::now();
            let mut diag_tick = 0u32;
            let mut conn_seen: std::collections::HashMap<u64, u64> =
                std::collections::HashMap::new();

            loop {
                let interval = if window_visible.load(Ordering::Relaxed) {
                    Duration::from_secs(1)
                } else {
                    Duration::from_secs(3)
                };
                tokio::time::sleep(interval).await;

                if active_ref.lock().await.is_none() {
                    break;
                }
                if !stats_enabled.load(Ordering::Relaxed) {
                    continue;
                }

                let (json, conns_json, open_errors) = {
                    let guard = active_ref.lock().await;
                    if guard.is_some() {
                        let errs = if enable_tun {
                            poll_tcp_open_errors(handle_ptr as *mut XrayCoreHandle, 5)
                        } else {
                            Vec::new()
                        };
                        (
                            read_accounting_json(handle_ptr as *const XrayCoreHandle),
                            read_connections_json(handle_ptr as *const XrayCoreHandle),
                            errs,
                        )
                    } else {
                        break;
                    }
                };
                for msg in open_errors {
                    eprintln!("{msg}");
                    log_cb_poll("error", msg);
                }

                if let Some(data) = json {
                    let mut up_total = 0u64;
                    let mut down_total = 0u64;
                    let mut proxy_total = 0u64;
                    let mut direct_total = 0u64;
                    let mut active_conns = 0usize;

                    if let Some(outbounds) = data.get("outbounds").and_then(|v| v.as_array()) {
                        for ob in outbounds {
                            let tag = ob
                                .get("outboundTag")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let up = ob.get("uplinkBytes").and_then(|v| v.as_u64()).unwrap_or(0)
                                + ob.get("activeUplinkBytes")
                                    .and_then(|v| v.as_u64())
                                    .unwrap_or(0);
                            let down = ob
                                .get("downlinkBytes")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(0)
                                + ob.get("activeDownlinkBytes")
                                    .and_then(|v| v.as_u64())
                                    .unwrap_or(0);
                            let opened = ob
                                .get("openedConnections")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(0);
                            let done = ob
                                .get("completedConnections")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(0)
                                + ob.get("hostClosedConnections")
                                    .and_then(|v| v.as_u64())
                                    .unwrap_or(0);
                            active_conns += opened.saturating_sub(done) as usize;
                            up_total += up;
                            down_total += down;
                            if tag.eq_ignore_ascii_case("direct") {
                                direct_total += up + down;
                            } else if tag.eq_ignore_ascii_case("proxy") {
                                proxy_total += up + down;
                            } else if !tag.is_empty() {
                                eprintln!("[diag] unmatched outboundTag={tag:?} bytes={}", up + down);
                            }
                        }
                    }

                    let elapsed = last_poll.elapsed().as_secs_f64().max(1.0);
                    last_poll = std::time::Instant::now();
                    let up_speed = (up_total.saturating_sub(last_up) as f64 / elapsed) as u64;
                    let down_speed = (down_total.saturating_sub(last_down) as f64 / elapsed) as u64;
                    let proxy_delta = proxy_total.saturating_sub(last_proxy);
                    let direct_delta = direct_total.saturating_sub(last_direct);
                    last_up = up_total;
                    last_down = down_total;
                    last_proxy = proxy_total;
                    last_direct = direct_total;

                    diag_tick += 1;
                    if diag_tick == 1 || diag_tick % 3 == 0 {
                        let p_ok = PROTECT_OK.load(Ordering::Relaxed);
                        let p_err = PROTECT_ERR.load(Ordering::Relaxed);
                        let p_errno = PROTECT_LAST_ERRNO.load(Ordering::Relaxed);
                        let rx = if enable_tun { read_tun_stat("rx_packets") } else { 0 };
                        let tx = if enable_tun { read_tun_stat("tx_packets") } else { 0 };
                        let diag = format!(
                            "[diag] tun rx/tx={rx}/{tx} pkts | fwmark ok/err={p_ok}/{p_err} (errno={p_errno}) | proxy={proxy_total}B direct={direct_total}B conns={active_conns}"
                        );
                        eprintln!("{diag}");
                        log_cb_poll("info", diag);
                    }

                    let mut domain_deltas: Vec<(String, u64, bool)> = Vec::new();
                    let mut app_deltas: Vec<(String, u64, bool)> = Vec::new();
                    let mut counted_domain_bytes = 0u64;
                    if let Some(cdata) = conns_json {
                        let mut active_ids = std::collections::HashSet::new();
                        if let Some(conns) = cdata.get("connections").and_then(|v| v.as_array()) {
                            for conn in conns {
                                let Some(id) = conn.get("id").and_then(|v| v.as_u64()) else {
                                    continue;
                                };
                                active_ids.insert(id);
                                let up = conn
                                    .get("uplinkBytes")
                                    .and_then(|v| v.as_u64())
                                    .unwrap_or(0);
                                let down = conn
                                    .get("downlinkBytes")
                                    .and_then(|v| v.as_u64())
                                    .unwrap_or(0);
                                let total = up + down;
                                let prev = conn_seen.get(&id).copied().unwrap_or(0);
                                conn_seen.insert(id, total);
                                let delta = total.saturating_sub(prev);
                                if delta == 0 {
                                    continue;
                                }
                                let is_proxy = !conn
                                    .get("outboundTag")
                                    .and_then(|v| v.as_str())
                                    .map(|t| t.eq_ignore_ascii_case("direct"))
                                    .unwrap_or(false);
                                let addr = conn
                                    .get("address")
                                    .and_then(|v| v.as_str())
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or("unknown")
                                    .to_string();
                                counted_domain_bytes += delta;
                                domain_deltas.push((addr, delta, is_proxy));
                            }
                        }
                        conn_seen.retain(|id, _| active_ids.contains(id));
                    }

                    let total_delta = proxy_delta + direct_delta;
                    if total_delta > counted_domain_bytes {
                        let missed = total_delta - counted_domain_bytes;
                        let is_proxy = proxy_delta >= direct_delta;
                        app_deltas.push(("Короткие соединения".to_string(), missed, is_proxy));
                    }

                    traffic_cb(TrafficStats {
                        up_speed,
                        down_speed,
                        up_total,
                        down_total,
                        proxy_speed: proxy_delta,
                        direct_speed: direct_delta,
                        active_connections: active_conns,
                        proxy_app_deltas: app_deltas,
                        domain_deltas,
                    });
                }
            }
        });

        *self.polling_abort.lock().await = Some(join.abort_handle());
        Ok(())
    }
}

/// Real end-to-end HTTPS latency probe through `xray-core-rs` (`inbounds: []`, no TUN,
/// no temporary ports or files). Probing all servers in parallel against
/// `https://cp.cloudflare.com/generate_204` (`4000 ms` timeout), with TCP ping fallback.
pub async fn measure_profiles_http_latency(
    profiles: Vec<super::types::ServerProfile>,
) -> Vec<(String, Option<u64>)> {
    if profiles.is_empty() {
        return Vec::new();
    }

    // Pre-resolve server domains in parallel on the host side while keeping SNI/authority intact
    let mut resolve_tasks = Vec::with_capacity(profiles.len());
    for p in profiles {
        resolve_tasks.push(tokio::spawn(async move {
            let ip = super::xray_runner::resolve_server_ipv4(&p.server, p.port).await;
            (p, ip)
        }));
    }
    let mut resolved_targets = Vec::with_capacity(resolve_tasks.len());
    for t in resolve_tasks {
        if let Ok(pair) = t.await {
            resolved_targets.push(pair);
        }
    }

    let ping_cfg = super::xray_config::generate_ping_config(&resolved_targets);
    let ids: Vec<(String, String, u16)> = resolved_targets
        .iter()
        .map(|(p, _)| (p.id.clone(), p.server.clone(), p.port))
        .collect();

    let cfg_str = match serde_json::to_string(&ping_cfg) {
        Ok(s) => s,
        Err(_) => return tcp_fallback_all(ids).await,
    };
    let Ok(cfg_cstr) = CString::new(cfg_str) else {
        return tcp_fallback_all(ids).await;
    };

    let probe_result = tokio::task::spawn_blocking(move || -> Result<Vec<(String, Option<u64>)>, String> {
        let mut err: *mut XrayError = ptr::null_mut();
        let handle = unsafe { xray_core_new(&mut err) };
        if handle.is_null() {
            return Err(unsafe { take_error(err, -1) });
        }

        // If we have CAP_NET_ADMIN, mark probe sockets so they bypass active wbear0 TUN
        #[cfg(target_os = "linux")]
        if super::linux_tun::check_can_run_tun() {
            let rc = unsafe {
                xray_core_set_socket_protect_callback(
                    handle,
                    Some(protect_socket_fwmark),
                    ptr::null_mut(),
                    &mut err,
                )
            };
            if rc != 0 && !err.is_null() {
                unsafe { xray_error_free(err) };
                err = ptr::null_mut();
            }
        }

        let rc = unsafe { xray_core_load_config_json(handle, cfg_cstr.as_ptr(), &mut err) };
        if rc != 0 {
            let msg = unsafe { take_error(err, rc) };
            unsafe { xray_core_free(handle) };
            return Err(format!("ping load_config: {msg}"));
        }

        let rc = unsafe { xray_core_start(handle, &mut err) };
        if rc != 0 {
            let msg = unsafe { take_error(err, rc) };
            unsafe { xray_core_free(handle) };
            return Err(format!("ping start: {msg}"));
        }

        let url_cstr = CString::new("https://cp.cloudflare.com/generate_204").unwrap();
        let h_addr = handle as usize;
        let mut threads = Vec::with_capacity(ids.len());

        for (idx, (id, _host, _port)) in ids.iter().enumerate() {
            let id_c = id.clone();
            let tag_cstr = CString::new(format!("p_{idx}")).unwrap();
            let url_c = url_cstr.clone();
            threads.push(std::thread::spawn(move || {
                let mut delay_ms: u64 = 0;
                let mut failure_kind: i32 = 0;
                let mut http_status: u16 = 0;
                let mut perr: *mut XrayError = ptr::null_mut();
                let rc = unsafe {
                    xray_core_probe_outbound_url(
                        h_addr as *mut XrayCoreHandle,
                        url_c.as_ptr(),
                        4000,
                        tag_cstr.as_ptr(),
                        &mut delay_ms,
                        &mut failure_kind,
                        &mut http_status,
                        &mut perr,
                    )
                };
                if !perr.is_null() {
                    unsafe { xray_error_free(perr) };
                }
                if rc == 0 && failure_kind == 0 && delay_ms > 0 {
                    (id_c, Some(delay_ms))
                } else if rc == 0 && failure_kind == 0 {
                    (id_c, Some(1))
                } else {
                    (id_c, None)
                }
            }));
        }

        let mut results = Vec::with_capacity(threads.len());
        for th in threads {
            if let Ok(r) = th.join() {
                results.push(r);
            }
        }

        unsafe {
            let mut serr: *mut XrayError = ptr::null_mut();
            let _ = xray_core_stop(handle, &mut serr);
            if !serr.is_null() {
                xray_error_free(serr);
            }
            xray_core_free(handle);
        }

        Ok(results)
    })
    .await;

    match probe_result {
        Ok(Ok(results)) => results,
        Ok(Err(e)) => {
            eprintln!("[ping] HTTP probe failed ({e}), falling back to TCP");
            let fallback_ids: Vec<(String, String, u16)> = resolved_targets
                .into_iter()
                .map(|(p, _)| (p.id, p.server, p.port))
                .collect();
            tcp_fallback_all(fallback_ids).await
        }
        Err(e) => {
            eprintln!("[ping] HTTP probe task failed ({e}), falling back to TCP");
            let fallback_ids: Vec<(String, String, u16)> = resolved_targets
                .into_iter()
                .map(|(p, _)| (p.id, p.server, p.port))
                .collect();
            tcp_fallback_all(fallback_ids).await
        }
    }
}

async fn tcp_fallback_all(targets: Vec<(String, String, u16)>) -> Vec<(String, Option<u64>)> {
    let mut tasks = Vec::with_capacity(targets.len());
    for (id, host, port) in targets {
        tasks.push(tokio::spawn(async move {
            let ms = super::xray_runner::measure_tcp_latency(&host, port).await;
            (id, ms)
        }));
    }
    let mut results = Vec::with_capacity(tasks.len());
    for t in tasks {
        if let Ok(r) = t.await {
            results.push(r);
        }
    }
    results
}
