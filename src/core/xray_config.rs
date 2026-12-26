use serde_json::{json, Value};

use super::types::{
    DomainRule, DomainRuleType, RoutingPreset, RuleAction, ServerProfile, VpnMode, VpnSettings,
};

fn normalize_domain_value(raw: &str) -> String {
    let mut s = raw.trim().to_lowercase();
    if let Some(rest) = s.strip_prefix("https://") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest.to_string();
    }
    if let Some((host, _)) = s.split_once('/') {
        s = host.to_string();
    }
    if !s.starts_with('[') {
        if let Some((host, port)) = s.rsplit_once(':') {
            if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
                s = host.to_string();
            }
        }
    }
    s.trim_start_matches('.').to_string()
}

fn action_to_tag(action: &RuleAction) -> &'static str {
    match action {
        RuleAction::Proxy => "proxy",
        RuleAction::Direct => "direct",
        RuleAction::Block => "block",
    }
}

/// Convert a sing-box style `profile.outbound` JSON object into an Xray-core JSON outbound
/// accepted by `xray-rust` (supports VLESS, VMess, Trojan, Shadowsocks + TCP/gRPC/WS/HTTPUpgrade + TLS/REALITY).
fn convert_outbound_to_xray(profile: &ServerProfile, resolved_ip: Option<&str>) -> Value {
    convert_outbound_to_xray_tagged(profile, resolved_ip, "proxy")
}

pub fn convert_outbound_to_xray_tagged(
    profile: &ServerProfile,
    resolved_ip: Option<&str>,
    tag: &str,
) -> Value {
    let ob = &profile.outbound;
    let proto = profile.protocol.as_str().to_lowercase();

    let server = ob
        .get("server")
        .and_then(|v| v.as_str())
        .unwrap_or(&profile.server);
    let dial_addr = resolved_ip.unwrap_or(server);
    let port = ob
        .get("server_port")
        .and_then(|v| v.as_u64())
        .unwrap_or(profile.port as u64);

    let settings = match proto.as_str() {
        "vless" => {
            let uuid = ob.get("uuid").and_then(|v| v.as_str()).unwrap_or("");
            let mut user = json!({
                "id": uuid,
                "encryption": "none"
            });
            if let Some(flow) = ob.get("flow").and_then(|v| v.as_str()) {
                if !flow.is_empty() {
                    user["flow"] = json!(flow);
                }
            }
            json!({
                "vnext": [{
                    "address": dial_addr,
                    "port": port,
                    "users": [user]
                }]
            })
        }
        "vmess" => {
            let uuid = ob.get("uuid").and_then(|v| v.as_str()).unwrap_or("");
            let security = ob
                .get("security")
                .and_then(|v| v.as_str())
                .unwrap_or("auto");
            json!({
                "vnext": [{
                    "address": dial_addr,
                    "port": port,
                    "users": [{
                        "id": uuid,
                        "security": security
                    }]
                }]
            })
        }
        "trojan" => {
            let password = ob.get("password").and_then(|v| v.as_str()).unwrap_or("");
            json!({
                "servers": [{
                    "address": dial_addr,
                    "port": port,
                    "password": password
                }]
            })
        }
        "shadowsocks" | "ss" => {
            let method = ob
                .get("method")
                .and_then(|v| v.as_str())
                .unwrap_or("aes-256-gcm");
            let password = ob.get("password").and_then(|v| v.as_str()).unwrap_or("");
            json!({
                "servers": [{
                    "address": dial_addr,
                    "port": port,
                    "method": method,
                    "password": password
                }]
            })
        }
        _ => json!({}),
    };

    let mut stream = json!({
        "network": "tcp"
    });

    if let Some(transport) = ob.get("transport") {
        let t_type = transport
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("tcp")
            .to_lowercase();
        match t_type.as_str() {
            "grpc" => {
                stream["network"] = json!("grpc");
                let service_name = transport
                    .get("service_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let mut grpc = json!({
                    "serviceName": service_name
                });
                let authority = transport
                    .get("authority")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        ob.get("tls")
                            .and_then(|t| t.get("server_name"))
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                    })
                    .unwrap_or(server);
                if !authority.is_empty() {
                    grpc["authority"] = json!(authority);
                }
                if let Some(multi) = transport.get("multi_mode").and_then(|v| v.as_bool()) {
                    grpc["multiMode"] = json!(multi);
                } else {
                    grpc["multiMode"] = json!(false);
                }
                stream["grpcSettings"] = grpc;
            }
            "ws" => {
                stream["network"] = json!("ws");
                let path = transport.get("path").and_then(|v| v.as_str()).unwrap_or("/");
                let mut ws = json!({ "path": path });
                if let Some(headers) = transport.get("headers") {
                    ws["headers"] = headers.clone();
                }
                stream["wsSettings"] = ws;
            }
            "httpupgrade" => {
                stream["network"] = json!("httpupgrade");
                let path = transport.get("path").and_then(|v| v.as_str()).unwrap_or("/");
                let mut hu = json!({ "path": path });
                if let Some(host) = transport.get("host").and_then(|v| v.as_str()) {
                    hu["host"] = json!(host);
                }
                stream["httpupgradeSettings"] = hu;
            }
            _ => {}
        }
    }

    if let Some(tls) = ob.get("tls") {
        let enabled = tls.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
        if enabled {
            let sni = tls
                .get("server_name")
                .and_then(|v| v.as_str())
                .unwrap_or(server);
            let fp = tls
                .get("utls")
                .and_then(|u| u.get("fingerprint"))
                .and_then(|v| v.as_str())
                .unwrap_or("chrome");

            if let Some(reality) = tls.get("reality") {
                if reality
                    .get("enabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    let pbk = reality
                        .get("public_key")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let sid = reality
                        .get("short_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    stream["security"] = json!("reality");
                    stream["realitySettings"] = json!({
                        "serverName": sni,
                        "fingerprint": fp,
                        "publicKey": pbk,
                        "shortId": sid,
                        "spiderX": "/"
                    });
                }
            } else {
                let insecure = tls
                    .get("insecure")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                stream["security"] = json!("tls");
                stream["tlsSettings"] = json!({
                    "serverName": sni,
                    "allowInsecure": insecure,
                    "fingerprint": fp
                });
            }
        }
    }

    json!({
        "tag": tag,
        "protocol": if proto == "ss" { "shadowsocks".to_string() } else { proto },
        "settings": settings,
        "streamSettings": stream
    })
}

/// Generates a minimal headless Xray-core JSON config with no inbounds (`inbounds: []`)
/// for parallel real HTTPS latency probing (`xray_core_probe_outbound_url`).
pub fn generate_ping_config(targets: &[(ServerProfile, Option<String>)]) -> Value {
    let mut outbounds: Vec<Value> = targets
        .iter()
        .enumerate()
        .map(|(i, (profile, resolved_ip))| {
            let tag = format!("p_{i}");
            convert_outbound_to_xray_tagged(profile, resolved_ip.as_deref(), &tag)
        })
        .collect();
    outbounds.push(json!({
        "tag": "direct",
        "protocol": "freedom",
        "settings": {}
    }));
    let default_tag = if targets.is_empty() {
        "direct".to_string()
    } else {
        "p_0".to_string()
    };
    json!({
        "log": {
            "loglevel": "error"
        },
        // xray-core-rs requires at least one inbound to start; port 0 picks an ephemeral unused loopback port
        "inbounds": [{
            "tag": "ping-socks-in",
            "protocol": "socks",
            "listen": "127.0.0.1",
            "port": 0,
            "settings": {}
        }],
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [{
                "type": "field",
                "network": "tcp,udp",
                "outboundTag": default_tag
            }]
        }
    })
}

pub fn generate_xray_config(
    profile: &ServerProfile,
    domain_rules: &[DomainRule],
    settings: &VpnSettings,
    resolved_ip: Option<&str>,
) -> Value {
    let listen = if settings.mixed_listen.trim().is_empty() {
        "127.0.0.1"
    } else {
        settings.mixed_listen.trim()
    };
    let http_port = settings.mixed_port;
    let socks_port = settings.mixed_port.saturating_add(1);

    let sniffing = json!({
        "enabled": true,
        "destOverride": ["http", "tls", "quic"],
        "routeOnly": true
    });
    let mut inbounds: Vec<Value> = Vec::new();
    if matches!(settings.mode, VpnMode::Tun | VpnMode::Both) {
        inbounds.push(json!({
            "tag": "tun-in",
            "protocol": "tun",
            "listen": "127.0.0.1",
            "port": 0,
            "settings": {},
            "sniffing": sniffing
        }));
    }
    if matches!(settings.mode, VpnMode::SystemProxy | VpnMode::Both) {
        inbounds.push(json!({
            "tag": "http-in",
            "protocol": "http",
            "listen": listen,
            "port": http_port,
            "settings": {},
            "sniffing": sniffing
        }));
        inbounds.push(json!({
            "tag": "socks-in",
            "protocol": "socks",
            "listen": listen,
            "port": socks_port,
            "settings": { "udp": true },
            "sniffing": sniffing
        }));
    }

    let outbounds = vec![
        convert_outbound_to_xray(profile, resolved_ip),
        json!({
            "tag": "direct",
            "protocol": "freedom",
            "settings": {}
        }),
        json!({
            "tag": "block",
            "protocol": "blackhole",
            "settings": {}
        }),
    ];

    let mut rules: Vec<Value> = Vec::new();

    if !settings.route_local_traffic {
        rules.push(json!({
            "type": "field",
            "ip": [
                "127.0.0.0/8",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "::1/128",
                "fc00::/7"
            ],
            "outboundTag": "direct"
        }));
    }

    for rule in domain_rules.iter().filter(|r| r.enabled) {
        let tag = action_to_tag(&rule.action);
        match rule.rule_type {
            DomainRuleType::IpCidr => {
                let ip = rule.value.trim();
                if !ip.is_empty() {
                    rules.push(json!({
                        "type": "field",
                        "ip": [ip],
                        "outboundTag": tag
                    }));
                }
            }
            DomainRuleType::Domain => {
                let d = normalize_domain_value(&rule.value);
                if !d.is_empty() {
                    rules.push(json!({
                        "type": "field",
                        "domain": [format!("full:{d}")],
                        "outboundTag": tag
                    }));
                }
            }
            DomainRuleType::DomainSuffix => {
                let d = normalize_domain_value(&rule.value);
                if !d.is_empty() {
                    rules.push(json!({
                        "type": "field",
                        "domain": [format!("domain:{d}")],
                        "outboundTag": tag
                    }));
                }
            }
            DomainRuleType::DomainKeyword => {
                let d = normalize_domain_value(&rule.value);
                if !d.is_empty() {
                    rules.push(json!({
                        "type": "field",
                        "domain": [format!("keyword:{d}")],
                        "outboundTag": tag
                    }));
                }
            }
        }
    }

    if settings.routing_preset == RoutingPreset::BypassRu {
        rules.push(json!({
            "type": "field",
            "domain": [
                "domain:ru",
                "domain:su",
                "domain:xn--p1ai",
                "domain:yandex.ru",
                "domain:vk.com",
                "domain:mail.ru"
            ],
            "outboundTag": "direct"
        }));
    }

    let default_action = settings.default_action.clone().unwrap_or(
        if settings.routing_preset == RoutingPreset::OnlyRules {
            RuleAction::Direct
        } else {
            RuleAction::Proxy
        },
    );
    rules.push(json!({
        "type": "field",
        "network": "tcp,udp",
        "outboundTag": action_to_tag(&default_action)
    }));

    // Omit the `dns` block so xray-rust doesn't deadlock trying to reach blocked DoH (e.g. 1.1.1.1)
    // before the tunnel is established. With `domainStrategy: "AsIs"`, proxied domains are sent as
    // hostnames and resolved remotely on the VPN server; direct traffic uses the OS resolver.
    json!({
        "log": {
            "loglevel": "info"
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "AsIs",
            "rules": rules
        }
    })
}
