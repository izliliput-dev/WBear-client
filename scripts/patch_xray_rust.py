#!/usr/bin/env python3
"""
Version-independent, idempotent auto-patcher for `aimalygin/xray-rust`.

Adds the host per-process routing callback (`xray_core_set_process_route_callback`)
using semantic function-signature anchors instead of brittle line numbers or diffs.

Usage:
    python3 scripts/patch_xray_rust.py /path/to/xray-rust
"""

import re
import sys
from pathlib import Path

CORE_HOOK_CODE = '''
/// Optional host callback returning an outbound tag override for a flow's source process:
/// - `0` = no override (fall through to normal domain/IP routing rules)
/// - `1` = `"proxy"`
/// - `2` = `"direct"`
/// - `3` = `"block"`
pub type ProcessRouteCallback = unsafe extern "C" fn(
    is_udp: std::ffi::c_int,
    src_ip: *const std::ffi::c_char,
    src_port: u16,
    user_data: *mut std::ffi::c_void,
) -> std::ffi::c_int;

static PROCESS_ROUTE_CB: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static PROCESS_ROUTE_USER_DATA: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Registers or clears the global host process-route callback.
pub fn set_process_route_callback(
    callback: Option<ProcessRouteCallback>,
    user_data: *mut std::ffi::c_void,
) {
    let cb_addr = callback.map(|f| f as usize).unwrap_or(0);
    PROCESS_ROUTE_USER_DATA.store(user_data as usize, std::sync::atomic::Ordering::Release);
    PROCESS_ROUTE_CB.store(cb_addr, std::sync::atomic::Ordering::Release);
}

pub(crate) fn query_process_route_override(
    is_udp: bool,
    source: Option<std::net::SocketAddr>,
) -> Option<&'static str> {
    let src = source?;
    let cb_addr = PROCESS_ROUTE_CB.load(std::sync::atomic::Ordering::Acquire);
    if cb_addr == 0 {
        return None;
    }
    let user_data =
        PROCESS_ROUTE_USER_DATA.load(std::sync::atomic::Ordering::Acquire) as *mut std::ffi::c_void;
    let ip_cstr = std::ffi::CString::new(src.ip().to_string()).ok()?;
    let code = unsafe {
        let cb: ProcessRouteCallback = std::mem::transmute(cb_addr);
        cb(
            if is_udp { 1 } else { 0 },
            ip_cstr.as_ptr(),
            src.port(),
            user_data,
        )
    };
    match code {
        1 => Some("proxy"),
        2 => Some("direct"),
        3 => Some("block"),
        _ => None,
    }
}
'''

FFI_EXPORT_CODE = '''
/// Registers or clears the host per-process routing callback.
///
/// The callback receives `(is_udp, src_ip, src_port, user_data)` and returns:
/// `0` = no override, `1` = `"proxy"`, `2` = `"direct"`, `3` = `"block"`.
#[no_mangle]
pub unsafe extern "C" fn xray_core_set_process_route_callback(
    callback: Option<xray_core_rs::ProcessRouteCallback>,
    user_data: *mut c_void,
) {
    xray_core_rs::set_process_route_callback(callback, user_data);
}
'''

SYNC_HOOK_SNIPPET = """
        let is_udp = matches!(target_network, Some(Network::Udp));
        if let Some(tag) = crate::query_process_route_override(is_udp, route.source) {
            if let Ok(node) = self.node_for_tag(tag) {
                return Ok(node);
            }
        }"""

ASYNC_HOOK_SNIPPET = """
        let is_udp = matches!(target_network(dial_target), Network::Udp);
        if let Some(tag) = crate::query_process_route_override(is_udp, route.source) {
            if let Ok(node) = self.node_for_tag(tag) {
                return Ok(node);
            }
        }"""


def insert_before_tests_or_append(text: str, marker: str, code: str, label: str) -> tuple[str, bool]:
    if marker in text:
        print(f"[patch] {label}: already patched")
        return text, False
    test_mod = re.search(r"^\s*#\[cfg\(test\)\]\s*\n\s*mod tests\s*\{", text, re.MULTILINE)
    if test_mod:
        pos = test_mod.start()
        updated = text[:pos] + code.lstrip("\n") + "\n" + text[pos:]
    else:
        updated = text.rstrip("\n") + "\n\n" + code.lstrip("\n")
    print(f"[patch] {label}: applied")
    return updated, True


def inject_at_fn_body_start(text: str, fn_name: str, snippet: str, label: str) -> tuple[str, bool]:
    pattern = re.compile(rf"\b(?:async\s+)?fn\s+{re.escape(fn_name)}\s*\(", re.MULTILINE)
    match = pattern.search(text)
    if not match:
        raise RuntimeError(f"Anchor function `{fn_name}` not found in {label}")
    # Find the opening `{` of the function body (after parameter list and return type)
    brace_idx = text.find("{", match.end())
    if brace_idx == -1:
        raise RuntimeError(f"Opening brace not found for `{fn_name}` in {label}")
    # Check only the next 400 chars after `{` for idempotency
    window = text[brace_idx : brace_idx + 400]
    if "query_process_route_override" in window:
        print(f"[patch] {label}::{fn_name}: already patched")
        return text, False
    updated = text[: brace_idx + 1] + snippet + text[brace_idx + 1 :]
    print(f"[patch] {label}::{fn_name}: applied")
    return updated, True


def patch_connection_traffic(conn_rs: Path) -> bool:
    text = conn_rs.read_text(encoding="utf-8")
    changed = False

    ci_match = re.search(r"(pub struct ConnectionInfo\s*\{[^}]*pub started_unix_ms: u64,)", text)
    if not ci_match:
        raise RuntimeError("Anchor `ConnectionInfo::started_unix_ms` not found in connection.rs")
    if "uplink_bytes" not in ci_match.group(1):
        # Check the whole struct body up to closing brace
        close_idx = text.find("}", ci_match.end())
        if close_idx != -1 and "uplink_bytes" not in text[ci_match.start() : close_idx]:
            text = (
                text[: ci_match.end()]
                + "\n    pub uplink_bytes: u64,\n    pub downlink_bytes: u64,"
                + text[ci_match.end() :]
            )
            changed = True
            print("[patch] connection.rs::ConnectionInfo: added uplink_bytes/downlink_bytes")
        else:
            print("[patch] connection.rs::ConnectionInfo: already patched")
    else:
        print("[patch] connection.rs::ConnectionInfo: already patched")

    reg_match = re.search(r"(started_unix_ms:\s*unix_millis\(\),)", text)
    if not reg_match:
        raise RuntimeError("Anchor `started_unix_ms: unix_millis()` not found in connection.rs")
    reg_window = text[reg_match.end() : reg_match.end() + 120]
    if "uplink_bytes:" not in reg_window:
        text = (
            text[: reg_match.end()]
            + "\n            uplink_bytes: 0,\n            downlink_bytes: 0,"
            + text[reg_match.end() :]
        )
        changed = True
        print("[patch] connection.rs::register: initialized byte counters")
    else:
        print("[patch] connection.rs::register: already patched")

    if "info.uplink_bytes = entry.traffic" not in text:
        old = ".map(|entry| entry.info.clone())"
        new = (
            ".map(|entry| {\n"
            "                    let mut info = entry.info.clone();\n"
            "                    info.uplink_bytes = entry.traffic.uplink_bytes.load(Ordering::Acquire);\n"
            "                    info.downlink_bytes = entry.traffic.downlink_bytes.load(Ordering::Acquire);\n"
            "                    info\n"
            "                })"
        )
        if old not in text:
            raise RuntimeError("Anchor `entry.info.clone()` not found in connection.rs")
        text = text.replace(old, new, 1)
        changed = True
        print("[patch] connection.rs::snapshot: populated live byte counters")
    else:
        print("[patch] connection.rs::snapshot: already patched")

    if changed:
        conn_rs.write_text(text, encoding="utf-8")
    return changed


def patch_ffi_connection_json(ffi_lib: Path) -> bool:
    text = ffi_lib.read_text(encoding="utf-8")
    if '"uplinkBytes": connection.uplink_bytes' in text:
        print("[patch] xray-ffi/src/lib.rs::connection_snapshot_json: already patched")
        return False
    anchor = '"startedUnixMs": connection.started_unix_ms,'
    if anchor not in text:
        raise RuntimeError("Anchor `startedUnixMs` not found in xray-ffi/src/lib.rs")
    text = text.replace(
        anchor,
        anchor
        + '\n                "uplinkBytes": connection.uplink_bytes,'
        + '\n                "downlinkBytes": connection.downlink_bytes,',
        1,
    )
    ffi_lib.write_text(text, encoding="utf-8")
    print("[patch] xray-ffi/src/lib.rs::connection_snapshot_json: added byte counters")
    return True


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <path-to-xray-rust-repo>", file=sys.stderr)
        return 2

    root = Path(sys.argv[1]).resolve()
    core_lib = root / "crates/xray-core-rs/src/lib.rs"
    outbound_rs = root / "crates/xray-core-rs/src/outbound.rs"
    connection_rs = root / "crates/xray-core-rs/src/connection.rs"
    ffi_lib = root / "crates/xray-ffi/src/lib.rs"

    for p in (core_lib, outbound_rs, connection_rs, ffi_lib):
        if not p.is_file():
            print(f"[patch] ERROR: missing expected file {p}", file=sys.stderr)
            return 1

    # 1. Patch xray-core-rs/src/lib.rs
    core_text = core_lib.read_text(encoding="utf-8")
    core_text, core_changed = insert_before_tests_or_append(
        core_text, "pub type ProcessRouteCallback", CORE_HOOK_CODE, "xray-core-rs/src/lib.rs"
    )
    if core_changed:
        core_lib.write_text(core_text, encoding="utf-8")

    # 2. Patch xray-core-rs/src/outbound.rs
    ob_text = outbound_rs.read_text(encoding="utf-8")
    ob_text, ch1 = inject_at_fn_body_start(
        ob_text,
        "select_configured_node_in_policy",
        SYNC_HOOK_SNIPPET,
        "xray-core-rs/src/outbound.rs",
    )
    ob_text, ch2 = inject_at_fn_body_start(
        ob_text,
        "select_configured_node_with_resolver_in_policy",
        ASYNC_HOOK_SNIPPET,
        "xray-core-rs/src/outbound.rs",
    )
    if ch1 or ch2:
        outbound_rs.write_text(ob_text, encoding="utf-8")

    # 3. Patch xray-ffi/src/lib.rs
    ffi_text = ffi_lib.read_text(encoding="utf-8")
    ffi_text, ffi_changed = insert_before_tests_or_append(
        ffi_text,
        "fn xray_core_set_process_route_callback",
        FFI_EXPORT_CODE,
        "xray-ffi/src/lib.rs",
    )
    if ffi_changed:
        ffi_lib.write_text(ffi_text, encoding="utf-8")

    # 4. Patch per-connection live byte counters for domain statistics
    patch_connection_traffic(connection_rs)
    patch_ffi_connection_json(ffi_lib)

    print("[patch] OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
