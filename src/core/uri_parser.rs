use std::collections::HashMap;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{json, Value};
use url::Url;
use uuid::Uuid;

use super::types::{ProxyProtocol, ServerProfile};

fn make_id() -> String {
    Uuid::new_v4().to_string()
}

fn decode_base64(input: &str) -> Option<String> {
    let clean: String = input.trim().chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = STANDARD
        .decode(&clean)
        .or_else(|_| STANDARD_NO_PAD.decode(&clean))
        .or_else(|_| URL_SAFE.decode(&clean))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&clean))
        .ok()?;
    String::from_utf8(bytes).ok()
}

fn url_decode(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn build_transport(params: &HashMap<String, String>, default_host: &str) -> Option<Value> {
    let t = params
        .get("type")
        .map(|s| s.to_lowercase())
        .unwrap_or_else(|| "tcp".to_string());
    match t.as_str() {
        "ws" => {
            let path = params.get("path").cloned().unwrap_or_else(|| "/".to_string());
            let host = params
                .get("host")
                .cloned()
                .unwrap_or_else(|| default_host.to_string());
            let mut obj = json!({ "type": "ws", "path": path });
            if !host.is_empty() {
                obj["headers"] = json!({ "Host": host });
            }
            Some(obj)
        }
        "grpc" => {
            let sn = params
                .get("serviceName")
                .or_else(|| params.get("sn"))
                .cloned()
                .unwrap_or_default();
            Some(json!({ "type": "grpc", "service_name": sn }))
        }
        "httpupgrade" => {
            let path = params.get("path").cloned().unwrap_or_else(|| "/".to_string());
            let host = params
                .get("host")
                .cloned()
                .unwrap_or_else(|| default_host.to_string());
            let mut obj = json!({ "type": "httpupgrade", "path": path });
            if !host.is_empty() {
                obj["host"] = json!(host);
            }
            Some(obj)
        }
        "http" | "h2" => {
            let path = params.get("path").cloned().unwrap_or_else(|| "/".to_string());
            let mut obj = json!({ "type": "http", "path": path });
            if let Some(host) = params.get("host") {
                let hosts: Vec<&str> = host.split(',').map(|h| h.trim()).collect();
                obj["host"] = json!(hosts);
            }
            Some(obj)
        }
        _ => None,
    }
}

fn build_tls(params: &HashMap<String, String>, server: &str) -> Option<Value> {
    let security = params
        .get("security")
        .map(|s| s.to_lowercase())
        .unwrap_or_default();
    if security.is_empty() || security == "none" {
        return None;
    }

    let sni = params
        .get("sni")
        .or_else(|| params.get("peer"))
        .cloned()
        .unwrap_or_else(|| server.to_string());
    let insecure = params.get("allowInsecure").map(|v| v == "1").unwrap_or(false)
        || params.get("insecure").map(|v| v == "1").unwrap_or(false);
    let fp = params
        .get("fp")
        .cloned()
        .unwrap_or_else(|| "chrome".to_string());

    let mut tls = json!({
        "enabled": true,
        "server_name": sni,
        "insecure": insecure,
    });

    if let Some(alpn) = params.get("alpn") {
        let list: Vec<&str> = alpn
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if !list.is_empty() {
            tls["alpn"] = json!(list);
        }
    }

    if !fp.is_empty() {
        tls["utls"] = json!({ "enabled": true, "fingerprint": fp });
    }

    if security == "reality" {
        let pbk = params.get("pbk").cloned().unwrap_or_default();
        let sid = params.get("sid").cloned().unwrap_or_default();
        tls["reality"] = json!({
            "enabled": true,
            "public_key": pbk,
            "short_id": sid,
        });
    }

    Some(tls)
}

pub fn parse_vless_uri(uri: &str, sub_id: Option<String>) -> Option<ServerProfile> {
    let url = Url::parse(uri).ok()?;
    let uuid = url_decode(url.username());
    let server = url.host_str()?.to_string();
    let port = url.port().unwrap_or(443);
    let params: HashMap<String, String> = url
        .query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let name = url
        .fragment()
        .map(url_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{server}:{port}"));

    let mut outbound = json!({
        "type": "vless",
        "tag": "proxy",
        "server": server,
        "server_port": port,
        "uuid": uuid,
        "packet_encoding": params.get("packetEncoding").cloned().unwrap_or_else(|| "xudp".to_string()),
    });

    if let Some(flow) = params.get("flow").filter(|f| !f.is_empty()) {
        outbound["flow"] = json!(flow);
    }
    if let Some(tls) = build_tls(&params, &server) {
        outbound["tls"] = tls;
    }
    let default_host = params.get("sni").map(|s| s.as_str()).unwrap_or(&server);
    if let Some(transport) = build_transport(&params, default_host) {
        outbound["transport"] = transport;
    }

    Some(ServerProfile {
        id: make_id(),
        name,
        protocol: ProxyProtocol::Vless,
        server,
        port,
        subscription_id: sub_id,
        latency_ms: None,
        raw_uri: uri.to_string(),
        outbound,
    })
}

pub fn parse_vmess_uri(uri: &str, sub_id: Option<String>) -> Option<ServerProfile> {
    let encoded = uri.strip_prefix("vmess://")?.trim();
    let raw_json = decode_base64(encoded)?;
    let data: Value = serde_json::from_str(&raw_json).ok()?;

    let server = data.get("add")?.as_str()?.to_string();
    let port = data
        .get("port")
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
        })
        .unwrap_or(443) as u16;
    let uuid = data.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let alter_id = data
        .get("aid")
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
        })
        .unwrap_or(0);
    let name = data
        .get("ps")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("{server}:{port}"));
    let net = data
        .get("net")
        .and_then(|v| v.as_str())
        .unwrap_or("tcp")
        .to_lowercase();
    let tls_enabled = data
        .get("tls")
        .and_then(|v| v.as_str())
        .map(|s| s.eq_ignore_ascii_case("tls"))
        .unwrap_or(false);

    let mut outbound = json!({
        "type": "vmess",
        "tag": "proxy",
        "server": server,
        "server_port": port,
        "uuid": uuid,
        "security": data.get("scy").and_then(|v| v.as_str()).unwrap_or("auto"),
        "alter_id": alter_id,
    });

    if tls_enabled {
        let sni = data
            .get("sni")
            .or_else(|| data.get("host"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(&server);
        let insecure = data
            .get("allowInsecure")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        outbound["tls"] = json!({
            "enabled": true,
            "server_name": sni,
            "insecure": insecure,
        });
    }

    match net.as_str() {
        "ws" => {
            let path = data.get("path").and_then(|v| v.as_str()).unwrap_or("/");
            let host = data.get("host").and_then(|v| v.as_str()).unwrap_or("");
            let mut tr = json!({ "type": "ws", "path": path });
            if !host.is_empty() {
                tr["headers"] = json!({ "Host": host });
            }
            outbound["transport"] = tr;
        }
        "grpc" => {
            let sn = data.get("path").and_then(|v| v.as_str()).unwrap_or("");
            outbound["transport"] = json!({ "type": "grpc", "service_name": sn });
        }
        "h2" | "http" => {
            let path = data.get("path").and_then(|v| v.as_str()).unwrap_or("/");
            let mut tr = json!({ "type": "http", "path": path });
            if let Some(host) = data.get("host").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                let hosts: Vec<&str> = host.split(',').map(|h| h.trim()).collect();
                tr["host"] = json!(hosts);
            }
            outbound["transport"] = tr;
        }
        _ => {}
    }

    Some(ServerProfile {
        id: make_id(),
        name,
        protocol: ProxyProtocol::Vmess,
        server,
        port,
        subscription_id: sub_id,
        latency_ms: None,
        raw_uri: uri.to_string(),
        outbound,
    })
}

pub fn parse_trojan_uri(uri: &str, sub_id: Option<String>) -> Option<ServerProfile> {
    let url = Url::parse(uri).ok()?;
    let password = url_decode(url.username());
    let server = url.host_str()?.to_string();
    let port = url.port().unwrap_or(443);
    let mut params: HashMap<String, String> = url
        .query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    params.entry("security".to_string()).or_insert_with(|| "tls".to_string());

    let name = url
        .fragment()
        .map(url_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{server}:{port}"));

    let mut outbound = json!({
        "type": "trojan",
        "tag": "proxy",
        "server": server,
        "server_port": port,
        "password": password,
    });

    if let Some(tls) = build_tls(&params, &server) {
        outbound["tls"] = tls;
    }
    let default_host = params.get("sni").map(|s| s.as_str()).unwrap_or(&server);
    if let Some(transport) = build_transport(&params, default_host) {
        outbound["transport"] = transport;
    }

    Some(ServerProfile {
        id: make_id(),
        name,
        protocol: ProxyProtocol::Trojan,
        server,
        port,
        subscription_id: sub_id,
        latency_ms: None,
        raw_uri: uri.to_string(),
        outbound,
    })
}

pub fn parse_shadowsocks_uri(uri: &str, sub_id: Option<String>) -> Option<ServerProfile> {
    let body = uri.strip_prefix("ss://")?;
    let (without_hash, hash_part) = match body.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (body, None),
    };
    let name = hash_part.map(url_decode).unwrap_or_default();
    let main_part = without_hash.split('?').next().unwrap_or(without_hash);

    let (method, password, server, port) = if let Some((user_info, host_port)) = main_part.split_once('@') {
        let decoded_user = if user_info.contains(':') {
            url_decode(user_info)
        } else {
            decode_base64(user_info)?
        };
        let (m, p) = decoded_user.split_once(':')?;
        let (srv, prt) = parse_host_port(host_port)?;
        (m.to_string(), p.to_string(), srv, prt)
    } else {
        let decoded = decode_base64(main_part)?;
        let (user_info, host_port) = decoded.rsplit_once('@')?;
        let (m, p) = user_info.split_once(':')?;
        let (srv, prt) = parse_host_port(host_port)?;
        (m.to_string(), p.to_string(), srv, prt)
    };

    let display_name = if name.is_empty() {
        format!("{server}:{port}")
    } else {
        name
    };

    Some(ServerProfile {
        id: make_id(),
        name: display_name,
        protocol: ProxyProtocol::Shadowsocks,
        server: server.clone(),
        port,
        subscription_id: sub_id,
        latency_ms: None,
        raw_uri: uri.to_string(),
        outbound: json!({
            "type": "shadowsocks",
            "tag": "proxy",
            "server": server,
            "server_port": port,
            "method": method,
            "password": password,
        }),
    })
}

fn parse_host_port(host_port: &str) -> Option<(String, u16)> {
    let (host, port_str) = host_port.rsplit_once(':')?;
    let clean_host = host.trim_matches(|c| c == '[' || c == ']').to_string();
    let port = port_str.parse::<u16>().ok()?;
    Some((clean_host, port))
}

pub fn parse_single_uri(raw: &str, sub_id: Option<String>) -> Option<ServerProfile> {
    let trimmed = raw.trim();
    if trimmed.starts_with("vless://") {
        parse_vless_uri(trimmed, sub_id)
    } else if trimmed.starts_with("vmess://") {
        parse_vmess_uri(trimmed, sub_id)
    } else if trimmed.starts_with("trojan://") {
        parse_trojan_uri(trimmed, sub_id)
    } else if trimmed.starts_with("ss://") {
        parse_shadowsocks_uri(trimmed, sub_id)
    } else {
        None
    }
}

pub fn parse_subscription_payload(payload: &str, sub_id: Option<String>) -> Vec<ServerProfile> {
    let mut content = payload.trim().to_string();
    if content.is_empty() {
        return Vec::new();
    }

    // 1. sing-box JSON config
    if content.starts_with('{') {
        if let Ok(json) = serde_json::from_str::<Value>(&content) {
            if let Some(outbounds) = json.get("outbounds").and_then(|v| v.as_array()) {
                let mut profiles = Vec::new();
                for ob in outbounds {
                    let t = ob
                        .get("type")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_lowercase();
                    let protocol = match t.as_str() {
                        "vless" => ProxyProtocol::Vless,
                        "vmess" => ProxyProtocol::Vmess,
                        "trojan" => ProxyProtocol::Trojan,
                        "shadowsocks" => ProxyProtocol::Shadowsocks,
                        _ => continue,
                    };
                    let Some(server) = ob.get("server").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let port = ob
                        .get("server_port")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(443) as u16;
                    let name = ob
                        .get("tag")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| format!("{server}:{port}"));
                    let mut out_val = ob.clone();
                    if let Some(map) = out_val.as_object_mut() {
                        map.insert("tag".to_string(), json!("proxy"));
                    }
                    profiles.push(ServerProfile {
                        id: make_id(),
                        name,
                        protocol,
                        server: server.to_string(),
                        port,
                        subscription_id: sub_id.clone(),
                        latency_ms: None,
                        raw_uri: String::new(),
                        outbound: out_val,
                    });
                }
                if !profiles.is_empty() {
                    return profiles;
                }
            }
        }
    }

    // 2. Try base64 decode if raw doesn't contain known URI schemes
    let has_scheme = content.contains("vless://")
        || content.contains("vmess://")
        || content.contains("trojan://")
        || content.contains("ss://");
    if !has_scheme {
        if let Some(decoded) = decode_base64(&content) {
            if decoded.contains("vless://")
                || decoded.contains("vmess://")
                || decoded.contains("trojan://")
                || decoded.contains("ss://")
            {
                content = decoded;
            }
        }
    }

    content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .filter_map(|line| parse_single_uri(line, sub_id.clone()))
        .collect()
}
