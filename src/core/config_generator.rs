use serde_json::{json, Value};

use super::types::{AppRule, DomainRule, DomainRuleType, RoutingPreset, RuleAction, ServerProfile, VpnMode, VpnSettings};

fn apply_action(rule: &mut serde_json::Map<String, Value>, action: &RuleAction) {
    match action {
        RuleAction::Block => {
            rule.insert("action".to_string(), json!("reject"));
        }
        RuleAction::Proxy => {
            rule.insert("outbound".to_string(), json!("proxy"));
        }
        RuleAction::Direct => {
            rule.insert("outbound".to_string(), json!("direct"));
        }
    }
}

fn normalize_domain_value(rule_type: &DomainRuleType, value: &str) -> String {
    let mut clean = value.trim().to_lowercase();
    if *rule_type == DomainRuleType::IpCidr {
        return clean;
    }
    // Strip URL scheme, path, query, and port if user pasted a full URL
    if let Some(rest) = clean
        .strip_prefix("https://")
        .or_else(|| clean.strip_prefix("http://"))
    {
        clean = rest.to_string();
    }
    if let Some((host, _)) = clean.split_once('/') {
        clean = host.to_string();
    }
    if let Some((host, _)) = clean.split_once('?') {
        clean = host.to_string();
    }
    // Strip trailing :port (e.g. example.com:8443 -> example.com)
    if let Some((host, port)) = clean.rsplit_once(':') {
        if !host.is_empty() && !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
            clean = host.to_string();
        }
    }
    if *rule_type == DomainRuleType::DomainSuffix {
        while clean.starts_with("*.") || clean.starts_with('.') {
            if let Some(s) = clean.strip_prefix("*.") {
                clean = s.to_string();
            } else if let Some(s) = clean.strip_prefix('.') {
                clean = s.to_string();
            }
        }
        if let Some(s) = clean.strip_prefix("www.") {
            clean = s.to_string();
        }
    }
    clean
}

pub fn generate_singbox_config(
    profile: &ServerProfile,
    app_rules: &[AppRule],
    domain_rules: &[DomainRule],
    settings: &VpnSettings,
    clash_api_secret: &str,
) -> Value {
    let use_tun = matches!(settings.mode, VpnMode::Tun | VpnMode::Both);

    let mixed_listen = if settings.mixed_listen.trim().is_empty() {
        "127.0.0.1"
    } else {
        settings.mixed_listen.trim()
    };

    let mut inbounds = vec![json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": mixed_listen,
        "listen_port": settings.mixed_port,
        "set_system_proxy": false
    })];

    if use_tun {
        inbounds.push(json!({
            "type": "tun",
            "tag": "tun-in",
            "address": ["172.19.0.1/30"],
            "mtu": if settings.mtu > 0 { settings.mtu } else { 9000 },
            "auto_route": true,
            "strict_route": settings.strict_route,
            "stack": "mixed"
        }));
    }

    let mut route_rules: Vec<Value> = vec![
        json!({ "action": "sniff", "timeout": "300ms" }),
        json!({
            "type": "logical",
            "mode": "or",
            "rules": [{ "protocol": "dns" }, { "port": 53 }],
            "action": "hijack-dns"
        }),
    ];

    if !settings.route_local_traffic {
        route_rules.push(json!({ "ip_is_private": true, "outbound": "direct" }));
    }

    let mut dns_rules: Vec<Value> = Vec::new();
    let mut custom_dns_servers: Vec<Value> = Vec::new();
    let mut custom_dns_tags: std::collections::HashMap<(String, bool), String> =
        std::collections::HashMap::new();

    let mut ensure_custom_dns = |raw_dns: &str, via_proxy: bool| -> Option<String> {
        let clean = raw_dns.trim();
        if clean.is_empty() {
            return None;
        }
        let key = (clean.to_string(), via_proxy);
        if let Some(tag) = custom_dns_tags.get(&key) {
            return Some(tag.clone());
        }
        let tag = format!("dns-custom-{}", custom_dns_tags.len());
        let is_ip = clean.parse::<std::net::IpAddr>().is_ok();
        let mut srv = if is_ip && !settings.direct_dns_doh && !via_proxy {
            json!({
                "tag": tag,
                "type": "udp",
                "server": clean
            })
        } else if is_ip && (settings.direct_dns_doh || via_proxy) {
            json!({
                "tag": tag,
                "type": "https",
                "server": clean
            })
        } else {
            json!({
                "tag": tag,
                "type": "https",
                "server": clean
            })
        };
        if via_proxy {
            srv["detour"] = json!("proxy");
        }
        custom_dns_servers.push(srv);
        custom_dns_tags.insert(key, tag.clone());
        Some(tag)
    };

    // 1. Domain & IP rules first (higher priority than app rules)
    for rule in domain_rules {
        if !rule.enabled || rule.value.trim().is_empty() {
            continue;
        }
        let val = normalize_domain_value(&rule.rule_type, &rule.value);
        let key = rule.rule_type.as_str();

        let mut map = serde_json::Map::new();
        map.insert(key.to_string(), json!([val]));
        apply_action(&mut map, &rule.action);
        route_rules.push(Value::Object(map));

        if matches!(
            rule.rule_type,
            DomainRuleType::DomainSuffix | DomainRuleType::Domain | DomainRuleType::DomainKeyword
        ) {
            match rule.action {
                RuleAction::Block => {
                    dns_rules.push(json!({ key: [val], "action": "reject" }));
                }
                RuleAction::Proxy => {
                    let server_tag = rule
                        .custom_dns
                        .as_deref()
                        .and_then(|d| ensure_custom_dns(d, true))
                        .unwrap_or_else(|| "dns-remote".to_string());
                    dns_rules.push(json!({ key: [val], "server": server_tag }));
                }
                RuleAction::Direct => {
                    let server_tag = rule
                        .custom_dns
                        .as_deref()
                        .and_then(|d| ensure_custom_dns(d, false))
                        .unwrap_or_else(|| "dns-local".to_string());
                    dns_rules.push(json!({ key: [val], "server": server_tag }));
                }
            }
        }
    }

    // 2. Process / App rules
    for rule in app_rules {
        let proc = rule.process_name.trim();
        if !rule.enabled || proc.is_empty() {
            continue;
        }
        let mut map = serde_json::Map::new();
        map.insert("process_name".to_string(), json!([proc]));
        apply_action(&mut map, &rule.action);
        route_rules.push(Value::Object(map));

        match rule.action {
            RuleAction::Block => {
                dns_rules.push(json!({ "process_name": [proc], "action": "reject" }));
            }
            RuleAction::Proxy => {
                if let Some(tag) = rule
                    .custom_dns
                    .as_deref()
                    .and_then(|d| ensure_custom_dns(d, true))
                {
                    dns_rules.push(json!({ "process_name": [proc], "server": tag }));
                }
            }
            RuleAction::Direct => {
                if let Some(tag) = rule
                    .custom_dns
                    .as_deref()
                    .and_then(|d| ensure_custom_dns(d, false))
                {
                    dns_rules.push(json!({ "process_name": [proc], "server": tag }));
                }
            }
        }
    }

    // When route_local_traffic is enabled, private/LAN IPs are placed AFTER user rules
    // so your domain/app rules can inspect, block, or route LAN traffic through sing-box.
    if settings.route_local_traffic {
        route_rules.push(json!({ "ip_is_private": true, "outbound": "direct" }));
    }

    // 3. Bypass RU preset
    if settings.routing_preset == RoutingPreset::BypassRu {
        let ru_suffixes = ["ru", "su", "xn--p1ai", "yandex.ru", "vk.com", "mail.ru"];
        route_rules.push(json!({
            "domain_suffix": ru_suffixes,
            "outbound": "direct"
        }));
        dns_rules.push(json!({
            "domain_suffix": ru_suffixes,
            "server": "dns-local"
        }));
    }

    let effective_default = settings.default_action.clone().unwrap_or(
        if settings.routing_preset == RoutingPreset::OnlyRules {
            RuleAction::Direct
        } else {
            RuleAction::Proxy
        },
    );

    let (final_outbound, final_dns) = match effective_default {
        RuleAction::Direct => ("direct", "dns-local"),
        RuleAction::Proxy => ("proxy", "dns-remote"),
        RuleAction::Block => {
            // sing-box route.final takes an outbound tag, so add a trailing reject rule
            // to block all unmatched TCP/UDP traffic (strict allowlist mode).
            route_rules.push(json!({
                "network": ["tcp", "udp"],
                "action": "reject"
            }));
            dns_rules.push(json!({
                "query_type": ["A", "AAAA", "HTTPS", "SVCB"],
                "action": "reject"
            }));
            ("direct", "dns-local")
        }
    };

    let mut proxy_outbound = profile.outbound.clone();
    if let Some(obj) = proxy_outbound.as_object_mut() {
        obj.insert("tag".to_string(), json!("proxy"));
    }

    let dns_server = if settings.dns_server.trim().is_empty() {
        "1.1.1.1"
    } else {
        settings.dns_server.trim()
    };

    let dns_local_server = if settings.direct_dns_doh {
        json!({
            "tag": "dns-local",
            "type": "https",
            "server": "77.88.8.8",
            "tls": {
                "enabled": true,
                "server_name": "common.dot.dns.yandex.net"
            }
        })
    } else {
        json!({
            "tag": "dns-local",
            "type": "udp",
            "server": "77.88.8.8"
        })
    };

    let mut dns_servers = vec![
        json!({
            "tag": "dns-remote",
            "type": "https",
            "server": dns_server,
            "detour": "proxy"
        }),
        dns_local_server,
    ];
    dns_servers.extend(custom_dns_servers);

    json!({
        "log": {
            "level": "info",
            "timestamp": true
        },
        "dns": {
            "servers": dns_servers,
            "rules": dns_rules,
            "final": final_dns,
            "strategy": "prefer_ipv4"
        },
        "inbounds": inbounds,
        "outbounds": [
            proxy_outbound,
            {
                "type": "direct",
                "tag": "direct"
            }
        ],
        "route": {
            "auto_detect_interface": true,
            "default_domain_resolver": "dns-local",
            "rules": route_rules,
            "final": final_outbound
        },
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{}", settings.clash_api_port),
                "secret": clash_api_secret
            }
        }
    })
}
