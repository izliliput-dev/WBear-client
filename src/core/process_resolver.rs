use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use super::types::{AppRule, RuleAction};

const CACHE_TTL: Duration = Duration::from_secs(3);
const CACHE_MAX_ENTRIES: usize = 512;

static APP_RULES: OnceLock<RwLock<Vec<(String, &'static str)>>> = OnceLock::new();
static PROC_CACHE: OnceLock<Mutex<HashMap<(bool, u16), (String, Instant)>>> = OnceLock::new();

fn rules_lock() -> &'static RwLock<Vec<(String, &'static str)>> {
    APP_RULES.get_or_init(|| RwLock::new(Vec::new()))
}

fn cache_lock() -> &'static Mutex<HashMap<(bool, u16), (String, Instant)>> {
    PROC_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Update active per-application routing rules used by the embedded `xray-core-rs`
/// process route callback (`proxy` / `direct` / `block`).
pub fn set_app_rules(rules: &[AppRule]) {
    let compiled: Vec<(String, &'static str)> = rules
        .iter()
        .filter(|r| r.enabled)
        .map(|r| {
            let name = r.process_name.trim().to_lowercase();
            let tag = match r.action {
                RuleAction::Proxy => "proxy",
                RuleAction::Direct => "direct",
                RuleAction::Block => "block",
            };
            (name, tag)
        })
        .filter(|(n, _)| !n.is_empty())
        .collect();
    if let Ok(mut guard) = rules_lock().write() {
        *guard = compiled;
    }
    if let Ok(mut cache) = cache_lock().lock() {
        cache.clear();
    }
}

/// Fast rule match for `(is_udp, src_ip, src_port)`.
/// Returns `Some("proxy" | "direct" | "block")` if an enabled app rule matches,
/// or `None` to fall back to normal domain/IP routing rules.
pub fn match_process_action(is_udp: bool, src_ip: IpAddr, src_port: u16) -> Option<&'static str> {
    if src_port == 0 {
        return None;
    }
    let has_rules = rules_lock()
        .read()
        .map(|g| !g.is_empty())
        .unwrap_or(false);
    if !has_rules {
        return None;
    }

    let proc_name = resolve_process_name_cached(is_udp, src_ip, src_port)?;
    let lower = proc_name.to_lowercase();

    let guard = rules_lock().read().ok()?;
    for (rule_name, tag) in guard.iter() {
        if lower == *rule_name {
            return Some(*tag);
        }
        // Match basename without `.exe` on Windows or full binary name variants
        if let Some(stripped) = lower.strip_suffix(".exe") {
            if stripped == *rule_name {
                return Some(*tag);
            }
        }
    }
    None
}

fn resolve_process_name_cached(is_udp: bool, src_ip: IpAddr, src_port: u16) -> Option<String> {
    let key = (is_udp, src_port);
    let now = Instant::now();
    if let Ok(cache) = cache_lock().lock() {
        if let Some((name, ts)) = cache.get(&key) {
            if now.duration_since(*ts) < CACHE_TTL {
                return Some(name.clone());
            }
        }
    }

    let resolved = resolve_process_name(is_udp, src_ip, src_port)?;
    if let Ok(mut cache) = cache_lock().lock() {
        if cache.len() >= CACHE_MAX_ENTRIES {
            cache.retain(|_, (_, ts)| now.duration_since(*ts) < CACHE_TTL);
            if cache.len() >= CACHE_MAX_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(key, (resolved.clone(), now));
    }
    Some(resolved)
}

#[cfg(target_os = "linux")]
pub fn resolve_process_name(is_udp: bool, src_ip: IpAddr, src_port: u16) -> Option<String> {
    let inode = find_linux_socket_inode(is_udp, src_ip, src_port)?;
    let pid = find_pid_by_inode(inode)?;
    read_linux_process_name(pid)
}

#[cfg(target_os = "linux")]
fn find_linux_socket_inode(is_udp: bool, src_ip: IpAddr, src_port: u16) -> Option<u64> {
    let tables: &[&str] = if is_udp {
        &["/proc/net/udp", "/proc/net/udp6"]
    } else {
        &["/proc/net/tcp", "/proc/net/tcp6"]
    };
    let port_hex = format!("{src_port:04X}");
    let target_v4 = match src_ip {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    };

    for path in tables {
        let Ok(content) = std::fs::read_to_string(path) else {
            continue;
        };
        let is_v6 = path.ends_with('6');
        let mut fallback_inode = None;
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            let Some((ip_hex, p_hex)) = cols[1].split_once(':') else {
                continue;
            };
            if p_hex != port_hex {
                continue;
            }
            let Ok(inode) = cols[9].parse::<u64>() else {
                continue;
            };
            if inode == 0 {
                continue;
            }
            if addr_hex_matches(ip_hex, src_ip, target_v4, is_v6) {
                return Some(inode);
            }
            if is_any_addr_hex(ip_hex) && fallback_inode.is_none() {
                fallback_inode = Some(inode);
            }
        }
        if fallback_inode.is_some() {
            return fallback_inode;
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn is_any_addr_hex(ip_hex: &str) -> bool {
    ip_hex.chars().all(|c| c == '0')
}

#[cfg(target_os = "linux")]
fn addr_hex_matches(ip_hex: &str, src_ip: IpAddr, target_v4: Option<Ipv4Addr>, is_v6: bool) -> bool {
    if !is_v6 && ip_hex.len() == 8 {
        if let (Some(v4), Ok(raw)) = (target_v4, u32::from_str_radix(ip_hex, 16)) {
            let octets = raw.to_ne_bytes();
            return Ipv4Addr::from(octets) == v4;
        }
    } else if is_v6 && ip_hex.len() == 32 {
        // Check IPv4-mapped IPv6 (::ffff:a.b.c.d)
        if ip_hex.starts_with("0000000000000000FFFF0000") {
            if let (Some(v4), Ok(raw)) = (target_v4, u32::from_str_radix(&ip_hex[24..32], 16)) {
                return Ipv4Addr::from(raw.to_ne_bytes()) == v4;
            }
        }
        if let IpAddr::V6(v6) = src_ip {
            let mut bytes = [0u8; 16];
            for chunk in 0..4 {
                let start = chunk * 8;
                if let Ok(word) = u32::from_str_radix(&ip_hex[start..start + 8], 16) {
                    bytes[chunk * 4..chunk * 4 + 4].copy_from_slice(&word.to_ne_bytes());
                } else {
                    return false;
                }
            }
            return Ipv6Addr::from(bytes) == v6;
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn find_pid_by_inode(inode: u64) -> Option<u32> {
    let needle = format!("socket:[{inode}]");
    let entries = std::fs::read_dir("/proc").ok()?;
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(pid_str) = fname.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let fd_dir = entry.path().join("fd");
        let Ok(fds) = std::fs::read_dir(fd_dir) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(link) = std::fs::read_link(fd.path()) {
                if link.to_str() == Some(needle.as_str()) {
                    return Some(pid);
                }
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn read_linux_process_name(pid: u32) -> Option<String> {
    if let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) {
        if let Some(name) = exe.file_name().and_then(|s| s.to_str()) {
            let clean = name.trim_end_matches(" (deleted)").trim();
            if !clean.is_empty() {
                return Some(clean.to_string());
            }
        }
    }
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(target_os = "windows")]
pub fn resolve_process_name(is_udp: bool, src_ip: IpAddr, src_port: u16) -> Option<String> {
    let IpAddr::V4(v4) = src_ip else {
        return None;
    };
    let pid = find_windows_pid_v4(is_udp, v4, src_port)?;
    read_windows_process_name(pid)
}

#[cfg(target_os = "windows")]
fn find_windows_pid_v4(is_udp: bool, src_ip: Ipv4Addr, src_port: u16) -> Option<u32> {
    const AF_INET: u32 = 2;
    const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
    const UDP_TABLE_OWNER_PID: u32 = 1;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    extern "system" {
        fn GetExtendedTcpTable(
            p_tcp_table: *mut u8,
            pdw_size: *mut u32,
            b_order: i32,
            ul_af: u32,
            table_class: u32,
            reserved: u32,
        ) -> u32;
        fn GetExtendedUdpTable(
            p_udp_table: *mut u8,
            pdw_size: *mut u32,
            b_order: i32,
            ul_af: u32,
            table_class: u32,
            reserved: u32,
        ) -> u32;
    }

    let target_ip_be = u32::from_ne_bytes(src_ip.octets());
    let target_port_be = (src_port.to_be()) as u32;
    let mut size: u32 = 0;

    unsafe {
        let rc = if is_udp {
            GetExtendedUdpTable(std::ptr::null_mut(), &mut size, 0, AF_INET, UDP_TABLE_OWNER_PID, 0)
        } else {
            GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
        };
        if rc != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let rc = if is_udp {
            GetExtendedUdpTable(buf.as_mut_ptr(), &mut size, 0, AF_INET, UDP_TABLE_OWNER_PID, 0)
        } else {
            GetExtendedTcpTable(buf.as_mut_ptr(), &mut size, 0, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
        };
        if rc != 0 || buf.len() < 4 {
            return None;
        }
        let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if is_udp {
            // MIB_UDPROW_OWNER_PID: local_addr(u32), local_port(u32), owning_pid(u32) = 12 bytes
            for i in 0..count {
                let off = 4 + i * 12;
                if off + 12 > buf.len() {
                    break;
                }
                let local_addr = u32::from_ne_bytes(buf[off..off + 4].try_into().ok()?);
                let local_port = u32::from_ne_bytes(buf[off + 4..off + 8].try_into().ok()?) & 0xFFFF;
                let pid = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().ok()?);
                if local_port == target_port_be && (local_addr == target_ip_be || local_addr == 0) {
                    return Some(pid);
                }
            }
        } else {
            // MIB_TCPROW_OWNER_PID: state, local_addr, local_port, remote_addr, remote_port, owning_pid = 24 bytes
            for i in 0..count {
                let off = 4 + i * 24;
                if off + 24 > buf.len() {
                    break;
                }
                let local_addr = u32::from_ne_bytes(buf[off + 4..off + 8].try_into().ok()?);
                let local_port = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().ok()?) & 0xFFFF;
                let pid = u32::from_ne_bytes(buf[off + 20..off + 24].try_into().ok()?);
                if local_port == target_port_be && (local_addr == target_ip_be || local_addr == 0) {
                    return Some(pid);
                }
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn read_windows_process_name(pid: u32) -> Option<String> {
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut std::ffi::c_void;
        fn QueryFullProcessImageNameW(
            process: *mut std::ffi::c_void,
            flags: u32,
            buf: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
    }

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = [0u16; 512];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(handle);
        if ok == 0 || size == 0 {
            return None;
        }
        let full = String::from_utf16_lossy(&buf[..size as usize]);
        full.rsplit(['\\', '/']).next().map(|s| s.to_string())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub fn resolve_process_name(_is_udp: bool, _src_ip: IpAddr, _src_port: u16) -> Option<String> {
    None
}
