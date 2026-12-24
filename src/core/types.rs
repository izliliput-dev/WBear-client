use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProxyProtocol {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
}

impl ProxyProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProxyProtocol::Vless => "vless",
            ProxyProtocol::Vmess => "vmess",
            ProxyProtocol::Trojan => "trojan",
            ProxyProtocol::Shadowsocks => "shadowsocks",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerProfile {
    pub id: String,
    pub name: String,
    pub protocol: ProxyProtocol,
    pub server: String,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subscription_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<Option<u64>>,
    pub raw_uri: String,
    pub outbound: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    pub updated_at: String,
    pub server_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Proxy,
    Direct,
    Block,
}

impl RuleAction {
    pub fn from_index(idx: i32) -> Self {
        match idx {
            1 => RuleAction::Direct,
            2 => RuleAction::Block,
            _ => RuleAction::Proxy,
        }
    }

    pub fn to_index(&self) -> i32 {
        match self {
            RuleAction::Proxy => 0,
            RuleAction::Direct => 1,
            RuleAction::Block => 2,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppRule {
    pub id: String,
    pub process_name: String,
    pub display_name: String,
    pub action: RuleAction,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_dns: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DomainRuleType {
    DomainSuffix,
    Domain,
    DomainKeyword,
    IpCidr,
}

impl DomainRuleType {
    pub fn as_str(&self) -> &'static str {
        match self {
            DomainRuleType::DomainSuffix => "domain_suffix",
            DomainRuleType::Domain => "domain",
            DomainRuleType::DomainKeyword => "domain_keyword",
            DomainRuleType::IpCidr => "ip_cidr",
        }
    }

    pub fn from_index(idx: i32) -> Self {
        match idx {
            1 => DomainRuleType::Domain,
            2 => DomainRuleType::DomainKeyword,
            3 => DomainRuleType::IpCidr,
            _ => DomainRuleType::DomainSuffix,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainRule {
    pub id: String,
    #[serde(rename = "type")]
    pub rule_type: DomainRuleType,
    pub value: String,
    pub action: RuleAction,
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_dns: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VpnMode {
    Tun,
    SystemProxy,
    Both,
}

impl VpnMode {
    pub fn from_index(idx: i32) -> Self {
        match idx {
            1 => VpnMode::SystemProxy,
            2 => VpnMode::Both,
            _ => VpnMode::Tun,
        }
    }

    pub fn to_index(&self) -> i32 {
        match self {
            VpnMode::Tun => 0,
            VpnMode::SystemProxy => 1,
            VpnMode::Both => 2,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RoutingPreset {
    Global,
    BypassRu,
    OnlyRules,
}

impl RoutingPreset {
    pub fn from_index(idx: i32) -> Self {
        match idx {
            1 => RoutingPreset::Global,
            2 => RoutingPreset::OnlyRules,
            _ => RoutingPreset::BypassRu,
        }
    }

    pub fn to_index(&self) -> i32 {
        match self {
            RoutingPreset::BypassRu => 0,
            RoutingPreset::Global => 1,
            RoutingPreset::OnlyRules => 2,
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_mixed_listen() -> String {
    "127.0.0.1".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnSettings {
    pub mode: VpnMode,
    pub routing_preset: RoutingPreset,
    #[serde(default)]
    pub default_action: Option<RuleAction>,
    pub dns_server: String,
    #[serde(default = "default_mixed_listen")]
    pub mixed_listen: String,
    pub mixed_port: u16,
    pub clash_api_port: u16,
    pub mtu: u32,
    pub strict_route: bool,
    #[serde(default = "default_true")]
    pub direct_dns_doh: bool,
    #[serde(default)]
    pub route_local_traffic: bool,
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    #[serde(default = "default_true")]
    pub enable_stats: bool,
    pub auto_connect: bool,
    pub send_hwid: bool,
    pub theme_preset: i32,
}

impl Default for VpnSettings {
    fn default() -> Self {
        Self {
            mode: VpnMode::Tun,
            routing_preset: RoutingPreset::BypassRu,
            default_action: None,
            dns_server: "1.1.1.1".to_string(),
            mixed_listen: "127.0.0.1".to_string(),
            mixed_port: 10808,
            clash_api_port: 19090,
            mtu: 9000,
            strict_route: true,
            direct_dns_doh: true,
            route_local_traffic: false,
            minimize_to_tray: true,
            enable_stats: true,
            auto_connect: false,
            send_hwid: true,
            theme_preset: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionStatus {
    Disconnected,
    Connecting,
    Connected,
    Error,
}

#[derive(Debug, Clone, Default)]
pub struct TrafficStats {
    pub up_speed: u64,
    pub down_speed: u64,
    pub up_total: u64,
    pub down_total: u64,
    pub proxy_speed: u64,
    pub direct_speed: u64,
    pub active_connections: usize,
    pub proxy_app_deltas: Vec<(String, u64, bool)>,
    pub domain_deltas: Vec<(String, u64, bool)>,
}

#[derive(Debug, Clone)]
pub struct TrafficBreakdownItem {
    pub name: String,
    pub bytes: u64,
    pub is_proxy: bool,
}

#[derive(Debug, Clone)]
pub struct InstalledApp {
    pub name: String,
    pub process_name: String,
    pub source: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppStoreData {
    pub profiles: Vec<ServerProfile>,
    pub subscriptions: Vec<Subscription>,
    pub selected_profile_id: Option<String>,
    pub app_rules: Vec<AppRule>,
    pub domain_rules: Vec<DomainRule>,
    pub settings: VpnSettings,
}

impl Default for AppStoreData {
    fn default() -> Self {
        Self {
            profiles: Vec::new(),
            subscriptions: Vec::new(),
            selected_profile_id: None,
            app_rules: Vec::new(),
            domain_rules: vec![
                DomainRule {
                    id: "default-ru-discord".to_string(),
                    rule_type: DomainRuleType::DomainSuffix,
                    value: ".discord.com".to_string(),
                    action: RuleAction::Proxy,
                    enabled: true,
                    note: Some("Discord".to_string()),
                    custom_dns: None,
                },
                DomainRule {
                    id: "default-ru-youtube".to_string(),
                    rule_type: DomainRuleType::DomainSuffix,
                    value: ".youtube.com".to_string(),
                    action: RuleAction::Proxy,
                    enabled: true,
                    note: Some("YouTube".to_string()),
                    custom_dns: None,
                },
            ],
            settings: VpnSettings::default(),
        }
    }
}

pub fn format_speed(bytes_per_sec: u64) -> String {
    if bytes_per_sec < 1024 {
        format!("{bytes_per_sec} B/s")
    } else if bytes_per_sec < 1024 * 1024 {
        format!("{:.1} KB/s", bytes_per_sec as f64 / 1024.0)
    } else {
        format!("{:.2} MB/s", bytes_per_sec as f64 / (1024.0 * 1024.0))
    }
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}
