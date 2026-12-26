mod core;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use chrono::Local;
use slint::{Model, ModelRc, SharedString, VecModel};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::core::app_scanner::scan_applications;
use crate::core::linux_tun::check_can_run_tun;
use crate::core::stats_store::{load_stats, save_stats, StatsStore};
use crate::core::storage::{load_store, save_store};
use crate::core::subscription::{fetch_subscription_text, is_http_url};
use crate::core::system_proxy::{disable_system_proxy, enable_system_proxy_split};
use crate::core::tray::{spawn_tray, TrayController, TrayEvent, TraySnapshot};
use crate::core::types::{
    format_bytes, format_speed, AppRule, AppStoreData, ConnectionStatus, DomainRule,
    DomainRuleType, RoutingPreset, RuleAction, Subscription, VpnMode,
};
use crate::core::uri_parser::parse_subscription_payload;
use crate::core::xray_config::generate_xray_config;
use crate::core::xray_embedded::{measure_profiles_http_latency, XrayEmbeddedRunner};
use crate::core::xray_runner::{probe_http_proxy, resolve_server_ipv4};
use crate::core::xray_updater::{
    build_and_install_xray_core, check_latest_xray_release, is_newer_version,
    read_current_core_version,
};

slint::include_modules!();

struct AppState {
    store: AppStoreData,
    stats_range: i32,
    app_search: String,
    status: ConnectionStatus,
    scanned_apps: Vec<crate::core::types::InstalledApp>,
}

fn build_tray_snapshot(state: &AppState) -> TraySnapshot {
    let selected_id = state
        .store
        .selected_profile_id
        .clone()
        .or_else(|| state.store.profiles.first().map(|p| p.id.clone()));
    let selected_name = selected_id
        .as_deref()
        .and_then(|id| state.store.profiles.iter().find(|p| p.id == id))
        .map(|p| p.name.clone())
        .unwrap_or_default();
    let servers = state
        .store
        .profiles
        .iter()
        .map(|p| (p.id.clone(), p.name.clone()))
        .collect();
    TraySnapshot {
        connected: state.status == ConnectionStatus::Connected,
        selected_name,
        selected_id,
        servers,
        mode: state.store.settings.mode.to_index(),
        routing_preset: state.store.settings.routing_preset.to_index(),
    }
}

fn push_aggregated_stats(ui: &MainWindow, stats: &StatsStore, range: i32) {
    let agg = stats.aggregate(range);
    ui.set_proxy_total(SharedString::from(format_bytes(agg.proxy_total)));
    ui.set_direct_total(SharedString::from(format_bytes(agg.direct_total)));

    let combined = agg.proxy_total + agg.direct_total;
    let ratio = if combined > 0 {
        agg.proxy_total as f32 / combined as f32
    } else {
        0.5
    };
    let p_pct = if combined > 0 {
        ((agg.proxy_total as f64 / combined as f64) * 100.0).round() as u32
    } else {
        0
    };
    let d_pct = if combined > 0 {
        100u32.saturating_sub(p_pct)
    } else {
        0
    };
    ui.set_proxy_ratio(ratio);
    ui.set_proxy_pct_label(SharedString::from(format!("{p_pct}%")));
    ui.set_direct_pct_label(SharedString::from(format!("{d_pct}%")));

    let max_bar = agg
        .bars
        .iter()
        .map(|(_, p, d)| p + d)
        .max()
        .unwrap_or(1)
        .max(1) as f32;
    let bars_ui: Vec<TrafficBarItem> = agg
        .bars
        .iter()
        .map(|(label, p, d)| TrafficBarItem {
            label: SharedString::from(label.clone()),
            proxy_pct: *p as f32 / max_bar,
            direct_pct: *d as f32 / max_bar,
        })
        .collect();
    ui.set_traffic_history(ModelRc::new(VecModel::from(bars_ui)));

    let max_app = agg.top_apps.first().map(|a| a.bytes).unwrap_or(1).max(1) as f32;
    let apps_ui: Vec<TrafficEntryItem> = agg
        .top_apps
        .iter()
        .map(|a| TrafficEntryItem {
            name: SharedString::from(a.name.clone()),
            bytes_label: SharedString::from(format_bytes(a.bytes)),
            ratio: a.bytes as f32 / max_app,
            is_proxy: a.is_proxy,
        })
        .collect();
    ui.set_top_apps(ModelRc::new(VecModel::from(apps_ui)));

    let max_dom = agg.top_domains.first().map(|d| d.bytes).unwrap_or(1).max(1) as f32;
    let doms_ui: Vec<TrafficEntryItem> = agg
        .top_domains
        .iter()
        .map(|d| TrafficEntryItem {
            name: SharedString::from(d.name.clone()),
            bytes_label: SharedString::from(format_bytes(d.bytes)),
            ratio: d.bytes as f32 / max_dom,
            is_proxy: d.is_proxy,
        })
        .collect();
    ui.set_top_domains(ModelRc::new(VecModel::from(doms_ui)));
}

/// Convert Unicode regional indicator flag emojis (e.g. 🇫🇮) into clean ASCII tags (e.g. [FI])
/// so Slint/FemtoVG doesn't render broken dotted boxes when no color emoji font is loaded.
fn format_profile_name(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if ('\u{1F1E6}'..='\u{1F1FF}').contains(&c)
            && i + 1 < chars.len()
            && ('\u{1F1E6}'..='\u{1F1FF}').contains(&chars[i + 1])
        {
            let a = ((c as u32 - 0x1F1E6) as u8 + b'A') as char;
            let b = ((chars[i + 1] as u32 - 0x1F1E6) as u8 + b'A') as char;
            out.push('[');
            out.push(a);
            out.push(b);
            out.push(']');
            i += 2;
            continue;
        }
        // Skip emoji variation selectors and ZWJ that render as blank/tofu boxes
        if c == '\u{FE0F}' || c == '\u{FE0E}' || c == '\u{200D}' {
            i += 1;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn read_clipboard_text() -> Option<String> {
    if let Ok(mut cb) = arboard::Clipboard::new() {
        if let Ok(text) = cb.get_text() {
            let trimmed = text.trim().to_string();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        let cmds: [(&str, &[&str]); 3] = [
            ("wl-paste", &["--no-newline"]),
            ("xclip", &["-o", "-selection", "clipboard"]),
            ("xsel", &["-ob"]),
        ];
        for (bin, args) in cmds {
            if let Ok(out) = std::process::Command::new(bin).args(args).output() {
                if out.status.success() {
                    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if !text.is_empty() {
                        return Some(text);
                    }
                }
            }
        }
    }

    None
}

fn status_to_int(status: ConnectionStatus) -> i32 {
    match status {
        ConnectionStatus::Disconnected => 0,
        ConnectionStatus::Connecting => 1,
        ConnectionStatus::Connected => 2,
        ConnectionStatus::Error => 3,
    }
}

fn sync_ui_from_store(ui: &MainWindow, state: &AppState) {
    let store = &state.store;

    ui.set_status(status_to_int(state.status));
    ui.set_vpn_mode(store.settings.mode.to_index());
    ui.set_routing_preset(store.settings.routing_preset.to_index());
    let eff_default = store.settings.default_action.clone().unwrap_or(
        if store.settings.routing_preset == RoutingPreset::OnlyRules {
            RuleAction::Direct
        } else {
            RuleAction::Proxy
        },
    );
    ui.set_default_action(eff_default.to_index());
    ui.set_dns_server(SharedString::from(store.settings.dns_server.clone()));
    ui.set_mixed_listen(SharedString::from(store.settings.mixed_listen.clone()));
    ui.set_mixed_port(SharedString::from(store.settings.mixed_port.to_string()));
    ui.set_mtu_value(SharedString::from(store.settings.mtu.to_string()));
    ui.set_strict_route(store.settings.strict_route);
    ui.set_direct_dns_doh(store.settings.direct_dns_doh);
    ui.set_route_local_traffic(store.settings.route_local_traffic);
    ui.set_minimize_to_tray(store.settings.minimize_to_tray);
    ui.set_enable_stats(store.settings.enable_stats);
    ui.set_auto_connect(store.settings.auto_connect);
    ui.set_send_hwid(store.settings.send_hwid);
    ui.set_theme_preset(store.settings.theme_preset);

    ui.set_app_rules_count(store.app_rules.iter().filter(|r| r.enabled).count() as i32);
    ui.set_domain_rules_count(store.domain_rules.iter().filter(|r| r.enabled).count() as i32);

    let selected_id = store
        .selected_profile_id
        .clone()
        .or_else(|| store.profiles.first().map(|p| p.id.clone()));

    let mut names = Vec::with_capacity(store.profiles.len());
    let mut selected_idx = -1i32;
    let mut server_items = Vec::with_capacity(store.profiles.len());

    for (idx, p) in store.profiles.iter().enumerate() {
        let display_name = format_profile_name(&p.name);
        let is_selected = selected_id.as_deref() == Some(p.id.as_str());
        let (latency, latency_ms) = match p.latency_ms {
            Some(Some(ms)) => (format!("{ms} ms"), ms as i32),
            Some(None) => ("timeout".to_string(), 0),
            None => (String::new(), -1),
        };
        if is_selected {
            selected_idx = idx as i32;
            ui.set_active_profile_name(SharedString::from(display_name.clone()));
            ui.set_active_profile_proto(SharedString::from(p.protocol.as_str().to_uppercase()));
            ui.set_active_profile_latency(SharedString::from(latency.clone()));
            ui.set_active_profile_latency_ms(latency_ms);
        }
        names.push(SharedString::from(format!(
            "{} ({})",
            display_name,
            p.protocol.as_str().to_uppercase()
        )));
        server_items.push(ServerItem {
            id: SharedString::from(p.id.clone()),
            name: SharedString::from(display_name),
            address: SharedString::from(format!("{}:{}", p.server, p.port)),
            protocol: SharedString::from(p.protocol.as_str().to_uppercase()),
            latency: SharedString::from(latency),
            latency_ms,
            selected: is_selected,
        });
    }

    if store.profiles.is_empty() {
        ui.set_active_profile_name(SharedString::from("Нет серверов"));
        ui.set_active_profile_proto(SharedString::from(""));
        ui.set_active_profile_latency(SharedString::from(""));
        ui.set_active_profile_latency_ms(-1);
    }

    ui.set_server_names(ModelRc::new(VecModel::from(names)));
    ui.set_selected_server_index(selected_idx);
    ui.set_servers(ModelRc::new(VecModel::from(server_items)));

    let app_rule_items: Vec<AppRuleItem> = store
        .app_rules
        .iter()
        .map(|r| AppRuleItem {
            id: SharedString::from(r.id.clone()),
            process_name: SharedString::from(r.process_name.clone()),
            display_name: SharedString::from(r.display_name.clone()),
            action_index: r.action.to_index(),
            custom_dns: SharedString::from(r.custom_dns.clone().unwrap_or_default()),
            enabled: r.enabled,
        })
        .collect();
    ui.set_app_rules(ModelRc::new(VecModel::from(app_rule_items)));

    let domain_rule_items: Vec<DomainRuleItem> = store
        .domain_rules
        .iter()
        .map(|r| DomainRuleItem {
            id: SharedString::from(r.id.clone()),
            rule_type: SharedString::from(r.rule_type.as_str()),
            value: SharedString::from(r.value.clone()),
            note: SharedString::from(r.note.clone().unwrap_or_default()),
            action_index: r.action.to_index(),
            custom_dns: SharedString::from(r.custom_dns.clone().unwrap_or_default()),
            enabled: r.enabled,
        })
        .collect();
    ui.set_domain_rules(ModelRc::new(VecModel::from(domain_rule_items)));

    let query = state.app_search.trim().to_lowercase();
    let scanned_items: Vec<ScannedAppItem> = state
        .scanned_apps
        .iter()
        .filter(|a| {
            query.is_empty()
                || a.name.to_lowercase().contains(&query)
                || a.process_name.to_lowercase().contains(&query)
        })
        .map(|a| {
            let exists = store
                .app_rules
                .iter()
                .any(|r| r.process_name.eq_ignore_ascii_case(&a.process_name));
            ScannedAppItem {
                name: SharedString::from(a.name.clone()),
                process_name: SharedString::from(a.process_name.clone()),
                source: SharedString::from(if a.source == "running" {
                    "Запущено"
                } else {
                    "Установлено"
                }),
                exists,
            }
        })
        .collect();
    ui.set_scanned_apps(ModelRc::new(VecModel::from(scanned_items)));
}

fn start_connection(
    rt: &tokio::runtime::Handle,
    ui_weak: slint::Weak<MainWindow>,
    state: Arc<Mutex<AppState>>,
    stats_store: Arc<Mutex<StatsStore>>,
    runner: Arc<XrayEmbeddedRunner>,
    tray: TrayController,
    window_visible: Arc<AtomicBool>,
    stats_enabled: Arc<AtomicBool>,
) {
    let ui_err = ui_weak.clone();
    rt.spawn(async move {
        let (profile, app_rules, domain_rules, settings) = {
            let guard = state.lock().await;
            let target_id = guard
                .store
                .selected_profile_id
                .clone()
                .or_else(|| guard.store.profiles.first().map(|p| p.id.clone()));
            let Some(id) = target_id else {
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_err.upgrade() {
                        ui.set_error_msg(SharedString::from(
                            "Сначала добавьте хотя бы один сервер или подписку.",
                        ));
                    }
                });
                return;
            };
            let Some(profile) = guard.store.profiles.iter().find(|p| p.id == id).cloned() else {
                return;
            };
            (
                profile,
                guard.store.app_rules.clone(),
                guard.store.domain_rules.clone(),
                guard.store.settings.clone(),
            )
        };
        crate::core::process_resolver::set_app_rules(&app_rules);

        let enable_tun = matches!(settings.mode, VpnMode::Tun | VpnMode::Both);
        let enable_proxy = matches!(settings.mode, VpnMode::SystemProxy | VpnMode::Both);
        if enable_tun && !check_can_run_tun() {
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = ui_err.upgrade() {
                    ui.set_status(3);
                    ui.set_error_msg(SharedString::from(
                        "Для режима TUN/Both нужен sudo или setcap cap_net_admin=ep для wbear-vpn-xray-rs. Либо выберите Proxy.",
                    ));
                }
            });
            return;
        }

        let resolved_ip = resolve_server_ipv4(&profile.server, profile.port).await;
        if let Some(ref ip) = resolved_ip {
            let ui_dns = ui_weak.clone();
            let srv = profile.server.clone();
            let ip_c = ip.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = ui_dns.upgrade() {
                    let model = ui.get_logs();
                    if let Some(vec_model) = model.as_any().downcast_ref::<VecModel<LogItem>>() {
                        vec_model.push(LogItem {
                            time: SharedString::from(Local::now().format("%H:%M:%S").to_string()),
                            level: SharedString::from("info"),
                            message: SharedString::from(format!("DNS: {srv} -> {ip_c}")),
                        });
                    }
                }
            });
        }

        let xray_cfg = generate_xray_config(
            &profile,
            &domain_rules,
            &settings,
            resolved_ip.as_deref(),
        );
        let http_p = settings.mixed_port;
        let socks_p = settings.mixed_port.saturating_add(1);
        let listen_addr = settings.mixed_listen.clone();

        let ui_status = ui_weak.clone();
        let state_status = state.clone();
        let ui_log = ui_weak.clone();
        let ui_traffic = ui_weak.clone();
        let state_traffic = state.clone();
        let stats_traffic = stats_store.clone();
        let vis_traffic = window_visible.clone();
        let tick_counter = Arc::new(std::sync::atomic::AtomicU32::new(0));

        let result = runner
            .start(
                &xray_cfg,
                enable_tun,
                resolved_ip.clone(),
                settings.mtu.clamp(1280, 1500) as u16,
                stats_enabled,
                window_visible,
                move |status, err| {
                    tray.set_connected(status == ConnectionStatus::Connected);
                    let s_clone = state_status.clone();
                    let u_clone = ui_status.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Ok(mut guard) = s_clone.try_lock() {
                            guard.status = status;
                        }
                        if let Some(ui) = u_clone.upgrade() {
                            ui.set_status(status_to_int(status));
                            if let Some(msg) = err {
                                ui.set_error_msg(SharedString::from(msg));
                            } else if matches!(
                                status,
                                ConnectionStatus::Connected | ConnectionStatus::Disconnected
                            ) {
                                ui.set_error_msg(SharedString::from(""));
                            }
                        }
                    });
                },
                move |level, message| {
                    let u_clone = ui_log.clone();
                    let time = Local::now().format("%H:%M:%S").to_string();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui) = u_clone.upgrade() {
                            let model = ui.get_logs();
                            if let Some(vec_model) =
                                model.as_any().downcast_ref::<VecModel<LogItem>>()
                            {
                                if vec_model.row_count() >= 300 {
                                    vec_model.remove(0);
                                }
                                vec_model.push(LogItem {
                                    time: SharedString::from(time),
                                    level: SharedString::from(level),
                                    message: SharedString::from(message),
                                });
                            }
                        }
                    });
                },
                move |stats| {
                    let s_clone = state_traffic.clone();
                    let st_clone = stats_traffic.clone();
                    let u_clone = ui_traffic.clone();
                    let v_clone = vis_traffic.clone();
                    let tick = tick_counter.fetch_add(1, Ordering::Relaxed) + 1;
                    tokio::spawn(async move {
                        {
                            let mut st = st_clone.lock().await;
                            st.record_delta(
                                stats.proxy_speed,
                                stats.direct_speed,
                                &stats.proxy_app_deltas,
                                &stats.domain_deltas,
                            );
                            if tick % 15 == 0 {
                                st.prune();
                                save_stats(&st);
                            }
                        }
                        if v_clone.load(Ordering::Relaxed) {
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(ui) = u_clone.upgrade() {
                                    ui.set_down_speed(SharedString::from(format_speed(
                                        stats.down_speed,
                                    )));
                                    ui.set_up_speed(SharedString::from(format_speed(
                                        stats.up_speed,
                                    )));
                                    ui.set_down_total(SharedString::from(format_bytes(
                                        stats.down_total,
                                    )));
                                    ui.set_up_total(SharedString::from(format_bytes(
                                        stats.up_total,
                                    )));
                                    ui.set_active_connections(stats.active_connections as i32);
                                    if ui.get_active_tab() == 4 {
                                        let range =
                                            s_clone.try_lock().map(|g| g.stats_range).unwrap_or(0);
                                        if let Ok(st) = st_clone.try_lock() {
                                            push_aggregated_stats(&ui, &st, range);
                                        }
                                    }
                                }
                            });
                        }
                    });
                },
            )
            .await;

        match result {
            Ok(()) => {
                if enable_proxy {
                    enable_system_proxy_split(
                        &listen_addr,
                        http_p,
                        socks_p,
                        settings.route_local_traffic,
                    );
                    let u_probe = ui_weak.clone();
                    let s_probe = state.clone();
                    let l_probe = listen_addr.clone();
                    let probe_res =
                        tokio::task::spawn_blocking(move || probe_http_proxy(&l_probe, http_p))
                            .await
                            .unwrap_or_else(|e| Err(format!("probe task error: {e}")));
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui) = u_probe.upgrade() {
                            let model = ui.get_logs();
                            match probe_res {
                                Ok((ext_ip, rtt_ms)) => {
                                    if let Ok(mut guard) = s_probe.try_lock() {
                                        guard.status = ConnectionStatus::Connected;
                                    }
                                    ui.set_status(status_to_int(ConnectionStatus::Connected));
                                    ui.set_error_msg(SharedString::from(""));
                                    if let Some(vec_model) =
                                        model.as_any().downcast_ref::<VecModel<LogItem>>()
                                    {
                                        vec_model.push(LogItem {
                                            time: SharedString::from(
                                                Local::now().format("%H:%M:%S").to_string(),
                                            ),
                                            level: SharedString::from("info"),
                                            message: SharedString::from(format!(
                                                "Туннель ОК: внешний IP {ext_ip} ({rtt_ms} ms)"
                                            )),
                                        });
                                    }
                                }
                                Err(err) => {
                                    if let Ok(mut guard) = s_probe.try_lock() {
                                        guard.status = ConnectionStatus::Error;
                                    }
                                    let msg = format!(
                                        "xray-core-rs запущен, но прокси :{http_p} не отвечает: {err}"
                                    );
                                    ui.set_status(status_to_int(ConnectionStatus::Error));
                                    ui.set_error_msg(SharedString::from(msg.clone()));
                                    if let Some(vec_model) =
                                        model.as_any().downcast_ref::<VecModel<LogItem>>()
                                    {
                                        vec_model.push(LogItem {
                                            time: SharedString::from(
                                                Local::now().format("%H:%M:%S").to_string(),
                                            ),
                                            level: SharedString::from("error"),
                                            message: SharedString::from(msg),
                                        });
                                    }
                                }
                            }
                        }
                    });
                } else {
                    disable_system_proxy();
                }
            }
            Err(msg) => {
                disable_system_proxy();
                let u_clone = ui_weak.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = u_clone.upgrade() {
                        ui.set_status(3);
                        ui.set_error_msg(SharedString::from(msg));
                    }
                });
            }
        }
    });
}

fn main() -> Result<(), slint::PlatformError> {
    // Lightweight single-threaded Tokio runtime on 1 background OS thread
    let (handle_tx, handle_rx) = std::sync::mpsc::channel();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let rt_thread = std::thread::Builder::new()
        .name("wbear-tokio".to_string())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("Failed to create Tokio runtime");
            let _ = handle_tx.send(rt.handle().clone());
            rt.block_on(async move {
                let _ = shutdown_rx.await;
            });
        })
        .expect("Failed to spawn Tokio thread");
    let handle = handle_rx.recv().expect("Failed to receive Tokio handle");

    let store = load_store();
    let stats_store = Arc::new(Mutex::new(load_stats()));
    let initial_theme = store.settings.theme_preset;
    let initial_tun_ready = check_can_run_tun();
    let auto_connect = store.settings.auto_connect && store.selected_profile_id.is_some();

    let state = Arc::new(Mutex::new(AppState {
        store,
        stats_range: 0,
        app_search: String::new(),
        status: ConnectionStatus::Disconnected,
        scanned_apps: Vec::new(),
    }));
    let runner = Arc::new(XrayEmbeddedRunner::new());

    let ui = MainWindow::new()?;
    ui.set_logs(ModelRc::new(VecModel::from(Vec::<LogItem>::new())));
    ui.global::<Theme>().invoke_apply_preset(initial_theme);
    ui.set_tun_ready(initial_tun_ready);
    {
        let range = state.blocking_lock().stats_range;
        let st = stats_store.blocking_lock();
        push_aggregated_stats(&ui, &st, range);
    }

    // Cross-platform system tray (ksni on Linux, tray-icon on Windows)
    let (tray_tx, tray_rx) = std::sync::mpsc::channel::<TrayEvent>();
    let initial_tray = {
        let guard = state.blocking_lock();
        build_tray_snapshot(&guard)
    };
    let tray = spawn_tray(&handle, tray_tx, initial_tray);
    let quitting = Arc::new(AtomicBool::new(false));
    let window_visible = Arc::new(AtomicBool::new(true));
    let stats_enabled = Arc::new(AtomicBool::new(
        state.blocking_lock().store.settings.enable_stats,
    ));

    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let stats_store = stats_store.clone();
        let runner = runner.clone();
        let h = handle.clone();
        let tray_clone = tray.clone();
        let quitting_clone = quitting.clone();
        let vis_clone = window_visible.clone();
        let se_clone = stats_enabled.clone();
        let stats_store = stats_store.clone();
        std::thread::Builder::new()
            .name("wbear-tray-events".to_string())
            .spawn(move || {
                while let Ok(ev) = tray_rx.recv() {
                    match ev {
                        TrayEvent::ShowWindow => {
                            vis_clone.store(true, Ordering::Relaxed);
                            let u = ui_weak.clone();
                            let s = state.clone();
                            let st = stats_store.clone();
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(ui) = u.upgrade() {
                                    let range = s.try_lock().map(|g| g.stats_range).unwrap_or(0);
                                    if let Ok(stats_guard) = st.try_lock() {
                                        push_aggregated_stats(&ui, &stats_guard, range);
                                    }
                                    let _ = ui.show();
                                }
                            });
                        }
                        TrayEvent::ToggleConnect => {
                            let current = state.blocking_lock().status;
                            if matches!(current, ConnectionStatus::Connected | ConnectionStatus::Connecting) {
                                let r = runner.clone();
                                let s = state.clone();
                                let u = ui_weak.clone();
                                let t = tray_clone.clone();
                                h.spawn(async move {
                                    disable_system_proxy();
                                    r.stop().await;
                                    s.lock().await.status = ConnectionStatus::Disconnected;
                                    t.set_connected(false);
                                    let _ = slint::invoke_from_event_loop(move || {
                                        if let Some(ui) = u.upgrade() {
                                            ui.set_status(0);
                                            ui.set_down_speed(SharedString::from("0 B/s"));
                                            ui.set_up_speed(SharedString::from("0 B/s"));
                                        }
                                    });
                                });
                            } else {
                                start_connection(&h, ui_weak.clone(), state.clone(), stats_store.clone(), runner.clone(), tray_clone.clone(), vis_clone.clone(), se_clone.clone());
                            }
                        }
                        TrayEvent::SelectServer(id) => {
                            let was_connected = {
                                let mut guard = state.blocking_lock();
                                guard.store.selected_profile_id = Some(id);
                                save_store(&guard.store);
                                tray_clone.update_snapshot(build_tray_snapshot(&guard));
                                let snapshot = guard.clone_for_ui();
                                let u = ui_weak.clone();
                                let _ = slint::invoke_from_event_loop(move || {
                                    if let Some(ui) = u.upgrade() {
                                        sync_ui_from_store(&ui, &snapshot);
                                    }
                                });
                                guard.status == ConnectionStatus::Connected
                            };
                            if was_connected {
                                start_connection(&h, ui_weak.clone(), state.clone(), stats_store.clone(), runner.clone(), tray_clone.clone(), vis_clone.clone(), se_clone.clone());
                            }
                        }
                        TrayEvent::SetMode(idx) => {
                            let was_connected = {
                                let mut guard = state.blocking_lock();
                                guard.store.settings.mode = VpnMode::from_index(idx);
                                save_store(&guard.store);
                                tray_clone.update_snapshot(build_tray_snapshot(&guard));
                                let snapshot = guard.clone_for_ui();
                                let u = ui_weak.clone();
                                let _ = slint::invoke_from_event_loop(move || {
                                    if let Some(ui) = u.upgrade() {
                                        sync_ui_from_store(&ui, &snapshot);
                                    }
                                });
                                guard.status == ConnectionStatus::Connected
                            };
                            if was_connected {
                                start_connection(&h, ui_weak.clone(), state.clone(), stats_store.clone(), runner.clone(), tray_clone.clone(), vis_clone.clone(), se_clone.clone());
                            }
                        }
                        TrayEvent::SetPreset(idx) => {
                            let was_connected = {
                                let mut guard = state.blocking_lock();
                                guard.store.settings.routing_preset = RoutingPreset::from_index(idx);
                                let next_default = if idx == 2 {
                                    RuleAction::Direct
                                } else {
                                    RuleAction::Proxy
                                };
                                guard.store.settings.default_action = Some(next_default);
                                save_store(&guard.store);
                                tray_clone.update_snapshot(build_tray_snapshot(&guard));
                                let snapshot = guard.clone_for_ui();
                                let u = ui_weak.clone();
                                let _ = slint::invoke_from_event_loop(move || {
                                    if let Some(ui) = u.upgrade() {
                                        sync_ui_from_store(&ui, &snapshot);
                                    }
                                });
                                guard.status == ConnectionStatus::Connected
                            };
                            if was_connected {
                                start_connection(&h, ui_weak.clone(), state.clone(), stats_store.clone(), runner.clone(), tray_clone.clone(), vis_clone.clone(), se_clone.clone());
                            }
                        }
                        TrayEvent::ImportClipboard => {
                            let u = ui_weak.clone();
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(ui) = u.upgrade() {
                                    ui.invoke_import_from_clipboard();
                                    let _ = ui.show();
                                }
                            });
                        }
                        TrayEvent::Quit => {
                            quitting_clone.store(true, Ordering::SeqCst);
                            let _ = slint::quit_event_loop();
                            break;
                        }
                    }
                }
            })
            .ok();
    }

    // Intercept window close when minimize_to_tray is enabled
    {
        let state = state.clone();
        let quitting_clone = quitting.clone();
        let vis_clone = window_visible.clone();
        ui.window().on_close_requested(move || {
            let minimize = state.blocking_lock().store.settings.minimize_to_tray;
            if minimize && !quitting_clone.load(Ordering::SeqCst) {
                vis_clone.store(false, Ordering::Relaxed);
                slint::CloseRequestResponse::HideWindow
            } else {
                let _ = slint::quit_event_loop();
                slint::CloseRequestResponse::KeepWindowShown
            }
        });
    }

    {
        let guard = state.blocking_lock();
        sync_ui_from_store(&ui, &guard);
    }

    // Toggle connect / disconnect
    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let stats_store = stats_store.clone();
        let runner = runner.clone();
        let h = handle.clone();
        let tray_clone = tray.clone();
        let vis_clone = window_visible.clone();
        let se_clone = stats_enabled.clone();
        let stats_store = stats_store.clone();
        ui.on_toggle_connect(move || {
            let current_status = state.blocking_lock().status;
            if matches!(current_status, ConnectionStatus::Connected | ConnectionStatus::Connecting) {
                let r = runner.clone();
                let s = state.clone();
                let u = ui_weak.clone();
                let t = tray_clone.clone();
                h.spawn(async move {
                    disable_system_proxy();
                    r.stop().await;
                    s.lock().await.status = ConnectionStatus::Disconnected;
                    t.set_connected(false);
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui) = u.upgrade() {
                            ui.set_status(0);
                            ui.set_down_speed(SharedString::from("0 B/s"));
                            ui.set_up_speed(SharedString::from("0 B/s"));
                        }
                    });
                });
            } else {
                start_connection(&h, ui_weak.clone(), state.clone(), stats_store.clone(), runner.clone(), tray_clone.clone(), vis_clone.clone(), se_clone.clone());
            }
        });
    }

    // Select server by index (Dashboard ComboBox)
    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let tray_clone = tray.clone();
        ui.on_select_server_index(move |idx| {
            let mut guard = state.blocking_lock();
            if idx >= 0 && (idx as usize) < guard.store.profiles.len() {
                let id = guard.store.profiles[idx as usize].id.clone();
                guard.store.selected_profile_id = Some(id);
                save_store(&guard.store);
                tray_clone.update_snapshot(build_tray_snapshot(&guard));
                if let Some(ui) = ui_weak.upgrade() {
                    sync_ui_from_store(&ui, &guard);
                }
            }
        });
    }

    // Select server by id (Servers tab)
    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let stats_store = stats_store.clone();
        let runner = runner.clone();
        let h = handle.clone();
        let tray_clone = tray.clone();
        let vis_clone = window_visible.clone();
        let se_clone = stats_enabled.clone();
        let stats_store = stats_store.clone();
        ui.on_select_server_by_id(move |id| {
            let was_connected = {
                let mut guard = state.blocking_lock();
                guard.store.selected_profile_id = Some(id.to_string());
                save_store(&guard.store);
                tray_clone.update_snapshot(build_tray_snapshot(&guard));
                if let Some(ui) = ui_weak.upgrade() {
                    sync_ui_from_store(&ui, &guard);
                }
                guard.status == ConnectionStatus::Connected
            };
            if was_connected {
                start_connection(&h, ui_weak.clone(), state.clone(), stats_store.clone(), runner.clone(), tray_clone.clone(), vis_clone.clone(), se_clone.clone());
            }
        });
    }

    // Delete server
    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let tray_clone = tray.clone();
        ui.on_delete_server(move |id| {
            let mut guard = state.blocking_lock();
            let id_str = id.to_string();
            guard.store.profiles.retain(|p| p.id != id_str);
            if guard.store.selected_profile_id.as_deref() == Some(id_str.as_str()) {
                guard.store.selected_profile_id = guard.store.profiles.first().map(|p| p.id.clone());
            }
            save_store(&guard.store);
            tray_clone.update_snapshot(build_tray_snapshot(&guard));
            if let Some(ui) = ui_weak.upgrade() {
                sync_ui_from_store(&ui, &guard);
            }
        });
    }

    // Paste clipboard into URI field
    {
        let ui_weak = ui.as_weak();
        ui.on_paste_to_uri(move || {
            if let Some(ui) = ui_weak.upgrade() {
                if let Some(text) = read_clipboard_text() {
                    ui.set_uri_input(SharedString::from(text));
                    ui.set_feedback_msg(SharedString::from(""));
                } else {
                    ui.set_feedback_is_error(true);
                    ui.set_feedback_msg(SharedString::from("Буфер обмена пуст или недоступен."));
                }
            }
        });
    }

    // Paste clipboard into subscription URL field
    {
        let ui_weak = ui.as_weak();
        ui.on_paste_to_sub_url(move || {
            if let Some(ui) = ui_weak.upgrade() {
                if let Some(text) = read_clipboard_text() {
                    ui.set_sub_url_input(SharedString::from(text));
                    ui.set_feedback_msg(SharedString::from(""));
                } else {
                    ui.set_feedback_is_error(true);
                    ui.set_feedback_msg(SharedString::from("Буфер обмена пуст или недоступен."));
                }
            }
        });
    }

    // Direct import from clipboard (URI, base64, JSON, or subscription URL)
    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let h = handle.clone();
        let tray_clone = tray.clone();
        ui.on_import_from_clipboard(move || {
            let Some(text) = read_clipboard_text() else {
                if let Some(ui) = ui_weak.upgrade() {
                    ui.set_feedback_is_error(true);
                    ui.set_feedback_msg(SharedString::from("Буфер обмена пуст или недоступен."));
                }
                return;
            };

            if is_http_url(&text) {
                let s = state.clone();
                let u = ui_weak.clone();
                let t = tray_clone.clone();
                h.spawn(async move {
                    let send_hwid = s.lock().await.store.settings.send_hwid;
                    match fetch_subscription_text(&text, send_hwid).await {
                        Ok((body, title)) => {
                            let sub_id = Uuid::new_v4().to_string();
                            let added = parse_subscription_payload(&body, Some(sub_id.clone()));
                            let count = added.len();
                            if count == 0 {
                                let _ = slint::invoke_from_event_loop(move || {
                                    if let Some(ui) = u.upgrade() {
                                        ui.set_feedback_is_error(true);
                                        ui.set_feedback_msg(SharedString::from("Подписка загружена, но серверы не найдены."));
                                    }
                                });
                                return;
                            }
                            let mut guard = s.lock().await;
                            guard.store.subscriptions.push(Subscription {
                                id: sub_id,
                                name: title.unwrap_or_else(|| "Подписка".to_string()),
                                url: text,
                                updated_at: Local::now().to_rfc3339(),
                                server_count: count,
                            });
                            if guard.store.selected_profile_id.is_none() {
                                guard.store.selected_profile_id = Some(added[0].id.clone());
                            }
                            guard.store.profiles.extend(added);
                            save_store(&guard.store);
                            t.update_snapshot(build_tray_snapshot(&guard));
                            let snapshot = guard.clone_for_ui();
                            drop(guard);
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(ui) = u.upgrade() {
                                    ui.set_feedback_is_error(false);
                                    ui.set_feedback_msg(SharedString::from(format!("Импортировано серверов: {count}")));
                                    sync_ui_from_store(&ui, &snapshot);
                                }
                            });
                        }
                        Err(e) => {
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(ui) = u.upgrade() {
                                    ui.set_feedback_is_error(true);
                                    ui.set_feedback_msg(SharedString::from(e));
                                }
                            });
                        }
                    }
                });
            } else {
                let added = parse_subscription_payload(&text, None);
                let mut guard = state.blocking_lock();
                if let Some(ui) = ui_weak.upgrade() {
                    if added.is_empty() {
                        ui.set_feedback_is_error(true);
                        ui.set_feedback_msg(SharedString::from("В буфере обмена нет VPN-ссылок или URL подписки."));
                    } else {
                        let count = added.len();
                        if guard.store.selected_profile_id.is_none() {
                            guard.store.selected_profile_id = Some(added[0].id.clone());
                        }
                        guard.store.profiles.extend(added);
                        save_store(&guard.store);
                        tray_clone.update_snapshot(build_tray_snapshot(&guard));
                        ui.set_feedback_is_error(false);
                        ui.set_feedback_msg(SharedString::from(format!("Импортировано серверов: {count}")));
                        sync_ui_from_store(&ui, &guard);
                    }
                }
            }
        });
    }

    // Import URI or URL
    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let h = handle.clone();
        let tray_clone = tray.clone();
        ui.on_import_uri(move |raw| {
            let raw_str = raw.trim().to_string();
            if raw_str.is_empty() {
                return;
            }
            if is_http_url(&raw_str) {
                let s = state.clone();
                let u = ui_weak.clone();
                let t = tray_clone.clone();
                h.spawn(async move {
                    let send_hwid = s.lock().await.store.settings.send_hwid;
                    match fetch_subscription_text(&raw_str, send_hwid).await {
                        Ok((text, title)) => {
                            let sub_id = Uuid::new_v4().to_string();
                            let added = parse_subscription_payload(&text, Some(sub_id.clone()));
                            let count = added.len();
                            if count == 0 {
                                let _ = slint::invoke_from_event_loop(move || {
                                    if let Some(ui) = u.upgrade() {
                                        ui.set_feedback_is_error(true);
                                        ui.set_feedback_msg(SharedString::from("Подписка загружена, но серверы не найдены."));
                                    }
                                });
                                return;
                            }
                            let mut guard = s.lock().await;
                            guard.store.subscriptions.push(Subscription {
                                id: sub_id,
                                name: title.unwrap_or_else(|| "Подписка".to_string()),
                                url: raw_str,
                                updated_at: Local::now().to_rfc3339(),
                                server_count: count,
                            });
                            if guard.store.selected_profile_id.is_none() {
                                guard.store.selected_profile_id = Some(added[0].id.clone());
                            }
                            guard.store.profiles.extend(added);
                            save_store(&guard.store);
                            t.update_snapshot(build_tray_snapshot(&guard));
                            let snapshot = guard.clone_for_ui();
                            drop(guard);
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(ui) = u.upgrade() {
                                    ui.set_uri_input(SharedString::from(""));
                                    ui.set_feedback_is_error(false);
                                    ui.set_feedback_msg(SharedString::from(format!("Добавлено серверов: {count}")));
                                    sync_ui_from_store(&ui, &snapshot);
                                }
                            });
                        }
                        Err(e) => {
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(ui) = u.upgrade() {
                                    ui.set_feedback_is_error(true);
                                    ui.set_feedback_msg(SharedString::from(e));
                                }
                            });
                        }
                    }
                });
            } else {
                let added = parse_subscription_payload(&raw_str, None);
                let mut guard = state.blocking_lock();
                if let Some(ui) = ui_weak.upgrade() {
                    if added.is_empty() {
                        ui.set_feedback_is_error(true);
                        ui.set_feedback_msg(SharedString::from("Не удалось распознать ссылки vless://, vmess://, trojan://, ss://"));
                    } else {
                        let count = added.len();
                        if guard.store.selected_profile_id.is_none() {
                            guard.store.selected_profile_id = Some(added[0].id.clone());
                        }
                        guard.store.profiles.extend(added);
                        save_store(&guard.store);
                        tray_clone.update_snapshot(build_tray_snapshot(&guard));
                        ui.set_uri_input(SharedString::from(""));
                        ui.set_feedback_is_error(false);
                        ui.set_feedback_msg(SharedString::from(format!("Добавлено серверов: {count}")));
                        sync_ui_from_store(&ui, &guard);
                    }
                }
            }
        });
    }

    // Add subscription by name + URL
    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let h = handle.clone();
        let tray_clone = tray.clone();
        ui.on_add_subscription(move |name, url| {
            let url_str = url.trim().to_string();
            let name_str = name.trim().to_string();
            if url_str.is_empty() {
                return;
            }
            let s = state.clone();
            let u = ui_weak.clone();
            let t = tray_clone.clone();
            h.spawn(async move {
                let send_hwid = s.lock().await.store.settings.send_hwid;
                match fetch_subscription_text(&url_str, send_hwid).await {
                    Ok((text, title)) => {
                        let sub_id = Uuid::new_v4().to_string();
                        let added = parse_subscription_payload(&text, Some(sub_id.clone()));
                        let count = added.len();
                        if count == 0 {
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(ui) = u.upgrade() {
                                    ui.set_feedback_is_error(true);
                                    ui.set_feedback_msg(SharedString::from("Серверы в подписке не найдены."));
                                }
                            });
                            return;
                        }
                        let mut guard = s.lock().await;
                        let final_name = if !name_str.is_empty() {
                            name_str
                        } else {
                            title.unwrap_or_else(|| "Подписка".to_string())
                        };
                        guard.store.subscriptions.push(Subscription {
                            id: sub_id,
                            name: final_name,
                            url: url_str,
                            updated_at: Local::now().to_rfc3339(),
                            server_count: count,
                        });
                        if guard.store.selected_profile_id.is_none() {
                            guard.store.selected_profile_id = Some(added[0].id.clone());
                        }
                        guard.store.profiles.extend(added);
                        save_store(&guard.store);
                        t.update_snapshot(build_tray_snapshot(&guard));
                        let snapshot = guard.clone_for_ui();
                        drop(guard);
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(ui) = u.upgrade() {
                                ui.set_sub_name_input(SharedString::from(""));
                                ui.set_sub_url_input(SharedString::from(""));
                                ui.set_feedback_is_error(false);
                                ui.set_feedback_msg(SharedString::from(format!("Подписка добавлена ({count} серверов)")));
                                sync_ui_from_store(&ui, &snapshot);
                            }
                        });
                    }
                    Err(e) => {
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(ui) = u.upgrade() {
                                ui.set_feedback_is_error(true);
                                ui.set_feedback_msg(SharedString::from(e));
                            }
                        });
                    }
                }
            });
        });
    }

    // Ping all servers concurrently via real HTTPS probe (cp.cloudflare.com/generate_204)
    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let h = handle.clone();
        ui.on_ping_all(move || {
            if let Some(ui) = ui_weak.upgrade() {
                if ui.get_is_pinging() {
                    return;
                }
                ui.set_is_pinging(true);
            }
            let s = state.clone();
            let u = ui_weak.clone();
            h.spawn(async move {
                let profiles = {
                    let guard = s.lock().await;
                    guard.store.profiles.clone()
                };
                let total = profiles.len();
                let results = measure_profiles_http_latency(profiles).await;
                let ok_count = results.iter().filter(|(_, ms)| ms.is_some()).count();
                let mut guard = s.lock().await;
                for (id, ms) in results {
                    if let Some(p) = guard.store.profiles.iter_mut().find(|p| p.id == id) {
                        p.latency_ms = Some(ms);
                    }
                }
                save_store(&guard.store);
                let snapshot = guard.clone_for_ui();
                drop(guard);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = u.upgrade() {
                        ui.set_is_pinging(false);
                        ui.set_feedback_is_error(ok_count == 0);
                        ui.set_feedback_msg(SharedString::from(format!(
                            "HTTP-пинг проверен: {ok_count}/{total} доступно"
                        )));
                        sync_ui_from_store(&ui, &snapshot);
                    }
                });
            });
        });
    }

    // Ping a single server by id (real HTTPS probe with TCP fallback)
    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let h = handle.clone();
        ui.on_ping_server(move |id| {
            let id_str = id.to_string();
            if let Some(ui) = ui_weak.upgrade() {
                if ui.get_is_pinging() {
                    return;
                }
                ui.set_is_pinging(true);
            }
            let s = state.clone();
            let u = ui_weak.clone();
            h.spawn(async move {
                let target = {
                    let guard = s.lock().await;
                    guard
                        .store
                        .profiles
                        .iter()
                        .find(|p| p.id == id_str)
                        .cloned()
                };
                if let Some(profile) = target {
                    let results = measure_profiles_http_latency(vec![profile]).await;
                    let mut guard = s.lock().await;
                    for (pid, ms) in results {
                        if let Some(p) = guard.store.profiles.iter_mut().find(|p| p.id == pid) {
                            p.latency_ms = Some(ms);
                        }
                    }
                    save_store(&guard.store);
                    let snapshot = guard.clone_for_ui();
                    drop(guard);
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui) = u.upgrade() {
                            ui.set_is_pinging(false);
                            sync_ui_from_store(&ui, &snapshot);
                        }
                    });
                } else {
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui) = u.upgrade() {
                            ui.set_is_pinging(false);
                        }
                    });
                }
            });
        });
    }

    // Ping the currently selected active server (Dashboard) via real HTTPS probe
    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let h = handle.clone();
        ui.on_ping_active(move || {
            if let Some(ui) = ui_weak.upgrade() {
                if ui.get_is_pinging() {
                    return;
                }
                ui.set_is_pinging(true);
            }
            let s = state.clone();
            let u = ui_weak.clone();
            h.spawn(async move {
                let target = {
                    let guard = s.lock().await;
                    let target_id = guard
                        .store
                        .selected_profile_id
                        .clone()
                        .or_else(|| guard.store.profiles.first().map(|p| p.id.clone()));
                    target_id.and_then(|id| {
                        guard.store.profiles.iter().find(|p| p.id == id).cloned()
                    })
                };
                if let Some(profile) = target {
                    let results = measure_profiles_http_latency(vec![profile]).await;
                    let mut guard = s.lock().await;
                    for (pid, ms) in results {
                        if let Some(p) = guard.store.profiles.iter_mut().find(|p| p.id == pid) {
                            p.latency_ms = Some(ms);
                        }
                    }
                    save_store(&guard.store);
                    let snapshot = guard.clone_for_ui();
                    drop(guard);
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui) = u.upgrade() {
                            ui.set_is_pinging(false);
                            sync_ui_from_store(&ui, &snapshot);
                        }
                    });
                } else {
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui) = u.upgrade() {
                            ui.set_is_pinging(false);
                        }
                    });
                }
            });
        });
    }

fn reconnect_if_connected(
    rt: &tokio::runtime::Handle,
    ui_weak: &slint::Weak<MainWindow>,
    state: &Arc<Mutex<AppState>>,
    stats_store: &Arc<Mutex<StatsStore>>,
    runner: &Arc<XrayEmbeddedRunner>,
    tray: &TrayController,
    window_visible: &Arc<AtomicBool>,
    stats_enabled: &Arc<AtomicBool>,
) {
    let is_connected = state.blocking_lock().status == ConnectionStatus::Connected;
    if is_connected {
        start_connection(rt, ui_weak.clone(), state.clone(), stats_store.clone(), runner.clone(), tray.clone(), window_visible.clone(), stats_enabled.clone());
    }
}

    // Mode & preset changes
    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let runner = runner.clone();
        let h = handle.clone();
        let tray_clone = tray.clone();
        let vis_clone = window_visible.clone();
        let se_clone = stats_enabled.clone();
        let stats_store = stats_store.clone();
        ui.on_mode_changed(move |idx| {
            {
                let mut guard = state.blocking_lock();
                guard.store.settings.mode = VpnMode::from_index(idx);
                save_store(&guard.store);
                tray_clone.update_snapshot(build_tray_snapshot(&guard));
            }
            reconnect_if_connected(&h, &ui_weak, &state, &stats_store, &runner, &tray_clone, &vis_clone, &se_clone);
        });
    }
    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let runner = runner.clone();
        let h = handle.clone();
        let tray_clone = tray.clone();
        let vis_clone = window_visible.clone();
        let se_clone = stats_enabled.clone();
        let stats_store = stats_store.clone();
        ui.on_preset_changed(move |idx| {
            {
                let mut guard = state.blocking_lock();
                guard.store.settings.routing_preset = RoutingPreset::from_index(idx);
                // Keep default_action synced with routing preset unless user picked Block
                let next_default = if idx == 2 {
                    RuleAction::Direct
                } else {
                    RuleAction::Proxy
                };
                guard.store.settings.default_action = Some(next_default.clone());
                save_store(&guard.store);
                tray_clone.update_snapshot(build_tray_snapshot(&guard));
                if let Some(ui) = ui_weak.upgrade() {
                    ui.set_default_action(next_default.to_index());
                }
            }
            reconnect_if_connected(&h, &ui_weak, &state, &stats_store, &runner, &tray_clone, &vis_clone, &se_clone);
        });
    }
    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let runner = runner.clone();
        let h = handle.clone();
        let tray_clone = tray.clone();
        let vis_clone = window_visible.clone();
        let se_clone = stats_enabled.clone();
        let stats_store = stats_store.clone();
        ui.on_default_action_changed(move |idx| {
            {
                let mut guard = state.blocking_lock();
                guard.store.settings.default_action = Some(RuleAction::from_index(idx));
                save_store(&guard.store);
            }
            reconnect_if_connected(&h, &ui_weak, &state, &stats_store, &runner, &tray_clone, &vis_clone, &se_clone);
        });
    }

    // Live search filter for scanned applications
    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        ui.on_app_search_changed(move |query| {
            let mut guard = state.blocking_lock();
            guard.app_search = query.to_string();
            if let Some(ui) = ui_weak.upgrade() {
                sync_ui_from_store(&ui, &guard);
            }
        });
    }

    // App scanning & rules
    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let h = handle.clone();
        ui.on_scan_apps(move || {
            let s = state.clone();
            let u = ui_weak.clone();
            h.spawn(async move {
                let apps = tokio::task::spawn_blocking(scan_applications)
                    .await
                    .unwrap_or_default();
                let mut guard = s.lock().await;
                guard.scanned_apps = apps;
                let snapshot = guard.clone_for_ui();
                drop(guard);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = u.upgrade() {
                        sync_ui_from_store(&ui, &snapshot);
                    }
                });
            });
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let runner = runner.clone();
        let h = handle.clone();
        let tray_clone = tray.clone();
        let vis_clone = window_visible.clone();
        let se_clone = stats_enabled.clone();
        let stats_store = stats_store.clone();
        ui.on_add_app_rule(move |proc_name, display_name, action_idx, custom_dns| {
            let clean = proc_name.trim().to_string();
            if clean.is_empty() {
                return;
            }
            let dns_opt = {
                let d = custom_dns.trim();
                if d.is_empty() { None } else { Some(d.to_string()) }
            };
            let changed = {
                let mut guard = state.blocking_lock();
                let added = !guard
                    .store
                    .app_rules
                    .iter()
                    .any(|r| r.process_name.eq_ignore_ascii_case(&clean));
                if added {
                    let disp = if display_name.trim().is_empty() {
                        clean.clone()
                    } else {
                        display_name.trim().to_string()
                    };
                    guard.store.app_rules.push(AppRule {
                        id: Uuid::new_v4().to_string(),
                        process_name: clean,
                        display_name: disp,
                        action: RuleAction::from_index(action_idx),
                        enabled: true,
                        custom_dns: dns_opt,
                    });
                    save_store(&guard.store);
                }
                if let Some(ui) = ui_weak.upgrade() {
                    ui.set_app_manual_input(SharedString::from(""));
                    ui.set_app_manual_dns(SharedString::from(""));
                    sync_ui_from_store(&ui, &guard);
                }
                added
            };
            if changed {
                reconnect_if_connected(&h, &ui_weak, &state, &stats_store, &runner, &tray_clone, &vis_clone, &se_clone);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let runner = runner.clone();
        let h = handle.clone();
        let tray_clone = tray.clone();
        let vis_clone = window_visible.clone();
        let se_clone = stats_enabled.clone();
        let stats_store = stats_store.clone();
        ui.on_toggle_app_rule(move |id| {
            {
                let mut guard = state.blocking_lock();
                if let Some(r) = guard.store.app_rules.iter_mut().find(|r| r.id == id.as_str()) {
                    r.enabled = !r.enabled;
                    save_store(&guard.store);
                }
                if let Some(ui) = ui_weak.upgrade() {
                    sync_ui_from_store(&ui, &guard);
                }
            }
            reconnect_if_connected(&h, &ui_weak, &state, &stats_store, &runner, &tray_clone, &vis_clone, &se_clone);
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let runner = runner.clone();
        let h = handle.clone();
        let tray_clone = tray.clone();
        let vis_clone = window_visible.clone();
        let se_clone = stats_enabled.clone();
        let stats_store = stats_store.clone();
        ui.on_change_app_rule_action(move |id, action_idx| {
            {
                let mut guard = state.blocking_lock();
                if let Some(r) = guard.store.app_rules.iter_mut().find(|r| r.id == id.as_str()) {
                    r.action = RuleAction::from_index(action_idx);
                    save_store(&guard.store);
                }
                if let Some(ui) = ui_weak.upgrade() {
                    sync_ui_from_store(&ui, &guard);
                }
            }
            reconnect_if_connected(&h, &ui_weak, &state, &stats_store, &runner, &tray_clone, &vis_clone, &se_clone);
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let runner = runner.clone();
        let h = handle.clone();
        let tray_clone = tray.clone();
        let vis_clone = window_visible.clone();
        let se_clone = stats_enabled.clone();
        let stats_store = stats_store.clone();
        ui.on_change_app_rule_dns(move |id, dns| {
            let dns_opt = {
                let d = dns.trim();
                if d.is_empty() { None } else { Some(d.to_string()) }
            };
            {
                let mut guard = state.blocking_lock();
                if let Some(r) = guard.store.app_rules.iter_mut().find(|r| r.id == id.as_str()) {
                    r.custom_dns = dns_opt;
                    save_store(&guard.store);
                }
                if let Some(ui) = ui_weak.upgrade() {
                    sync_ui_from_store(&ui, &guard);
                }
            }
            reconnect_if_connected(&h, &ui_weak, &state, &stats_store, &runner, &tray_clone, &vis_clone, &se_clone);
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let runner = runner.clone();
        let h = handle.clone();
        let tray_clone = tray.clone();
        let vis_clone = window_visible.clone();
        let se_clone = stats_enabled.clone();
        let stats_store = stats_store.clone();
        ui.on_delete_app_rule(move |id| {
            {
                let mut guard = state.blocking_lock();
                guard.store.app_rules.retain(|r| r.id != id.as_str());
                save_store(&guard.store);
                if let Some(ui) = ui_weak.upgrade() {
                    sync_ui_from_store(&ui, &guard);
                }
            }
            reconnect_if_connected(&h, &ui_weak, &state, &stats_store, &runner, &tray_clone, &vis_clone, &se_clone);
        });
    }

    // Domain rules
    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let runner = runner.clone();
        let h = handle.clone();
        let tray_clone = tray.clone();
        let vis_clone = window_visible.clone();
        let se_clone = stats_enabled.clone();
        let stats_store = stats_store.clone();
        ui.on_add_domain_rule(move |type_idx, value, note, action_idx, custom_dns| {
            let clean = value.trim().to_string();
            if clean.is_empty() {
                return;
            }
            let dns_opt = {
                let d = custom_dns.trim();
                if d.is_empty() { None } else { Some(d.to_string()) }
            };
            let rt_enum = DomainRuleType::from_index(type_idx);
            let changed = {
                let mut guard = state.blocking_lock();
                let added = !guard
                    .store
                    .domain_rules
                    .iter()
                    .any(|r| r.rule_type == rt_enum && r.value.eq_ignore_ascii_case(&clean));
                if added {
                    let note_opt = if note.trim().is_empty() {
                        None
                    } else {
                        Some(note.trim().to_string())
                    };
                    guard.store.domain_rules.push(DomainRule {
                        id: Uuid::new_v4().to_string(),
                        rule_type: rt_enum,
                        value: clean,
                        action: RuleAction::from_index(action_idx),
                        enabled: true,
                        note: note_opt,
                        custom_dns: dns_opt,
                    });
                    save_store(&guard.store);
                }
                if let Some(ui) = ui_weak.upgrade() {
                    ui.set_domain_value_input(SharedString::from(""));
                    ui.set_domain_note_input(SharedString::from(""));
                    ui.set_domain_dns_input(SharedString::from(""));
                    sync_ui_from_store(&ui, &guard);
                }
                added
            };
            if changed {
                reconnect_if_connected(&h, &ui_weak, &state, &stats_store, &runner, &tray_clone, &vis_clone, &se_clone);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let runner = runner.clone();
        let h = handle.clone();
        let tray_clone = tray.clone();
        let vis_clone = window_visible.clone();
        let se_clone = stats_enabled.clone();
        let stats_store = stats_store.clone();
        ui.on_add_domain_preset(move |value, note, action_idx| {
            let clean = value.trim().to_string();
            let changed = {
                let mut guard = state.blocking_lock();
                let added = !guard
                    .store
                    .domain_rules
                    .iter()
                    .any(|r| r.rule_type == DomainRuleType::DomainSuffix && r.value.eq_ignore_ascii_case(&clean));
                if added {
                    guard.store.domain_rules.push(DomainRule {
                        id: Uuid::new_v4().to_string(),
                        rule_type: DomainRuleType::DomainSuffix,
                        value: clean,
                        action: RuleAction::from_index(action_idx),
                        enabled: true,
                        note: Some(note.to_string()),
                        custom_dns: None,
                    });
                    save_store(&guard.store);
                }
                if let Some(ui) = ui_weak.upgrade() {
                    sync_ui_from_store(&ui, &guard);
                }
                added
            };
            if changed {
                reconnect_if_connected(&h, &ui_weak, &state, &stats_store, &runner, &tray_clone, &vis_clone, &se_clone);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let runner = runner.clone();
        let h = handle.clone();
        let tray_clone = tray.clone();
        let vis_clone = window_visible.clone();
        let se_clone = stats_enabled.clone();
        let stats_store = stats_store.clone();
        ui.on_add_recommended_domain_presets(move || {
            let presets: [(&str, &str, RuleAction); 15] = [
                (".youtube.com", "YouTube", RuleAction::Proxy),
                (".googlevideo.com", "YouTube Media", RuleAction::Proxy),
                (".ytimg.com", "YouTube Images", RuleAction::Proxy),
                (".ggpht.com", "YouTube CDN", RuleAction::Proxy),
                (".youtu.be", "YouTube Short", RuleAction::Proxy),
                (".googleapis.com", "Google APIs", RuleAction::Proxy),
                (".discord.com", "Discord", RuleAction::Proxy),
                (".discord.gg", "Discord Invites", RuleAction::Proxy),
                (".discordapp.com", "Discord CDN", RuleAction::Proxy),
                (".discordapp.net", "Discord Media", RuleAction::Proxy),
                (".openai.com", "ChatGPT", RuleAction::Proxy),
                (".chatgpt.com", "ChatGPT", RuleAction::Proxy),
                (".instagram.com", "Instagram", RuleAction::Proxy),
                (".gosuslugi.ru", "Госуслуги", RuleAction::Direct),
                (".yandex.ru", "Яндекс", RuleAction::Direct),
            ];
            let changed = {
                let mut guard = state.blocking_lock();
                let mut added_any = false;
                for (val, note, action) in presets {
                    let exists = guard.store.domain_rules.iter().any(|r| {
                        r.rule_type == DomainRuleType::DomainSuffix
                            && r.value.eq_ignore_ascii_case(val)
                    });
                    if !exists {
                        guard.store.domain_rules.push(DomainRule {
                            id: Uuid::new_v4().to_string(),
                            rule_type: DomainRuleType::DomainSuffix,
                            value: val.to_string(),
                            action,
                            enabled: true,
                            note: Some(note.to_string()),
                            custom_dns: None,
                        });
                        added_any = true;
                    }
                }
                if added_any {
                    save_store(&guard.store);
                }
                if let Some(ui) = ui_weak.upgrade() {
                    sync_ui_from_store(&ui, &guard);
                }
                added_any
            };
            if changed {
                reconnect_if_connected(&h, &ui_weak, &state, &stats_store, &runner, &tray_clone, &vis_clone, &se_clone);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let runner = runner.clone();
        let h = handle.clone();
        let tray_clone = tray.clone();
        let vis_clone = window_visible.clone();
        let se_clone = stats_enabled.clone();
        let stats_store = stats_store.clone();
        ui.on_toggle_domain_rule(move |id| {
            {
                let mut guard = state.blocking_lock();
                if let Some(r) = guard.store.domain_rules.iter_mut().find(|r| r.id == id.as_str()) {
                    r.enabled = !r.enabled;
                    save_store(&guard.store);
                }
                if let Some(ui) = ui_weak.upgrade() {
                    sync_ui_from_store(&ui, &guard);
                }
            }
            reconnect_if_connected(&h, &ui_weak, &state, &stats_store, &runner, &tray_clone, &vis_clone, &se_clone);
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let runner = runner.clone();
        let h = handle.clone();
        let tray_clone = tray.clone();
        let vis_clone = window_visible.clone();
        let se_clone = stats_enabled.clone();
        let stats_store = stats_store.clone();
        ui.on_change_domain_rule_action(move |id, action_idx| {
            {
                let mut guard = state.blocking_lock();
                if let Some(r) = guard.store.domain_rules.iter_mut().find(|r| r.id == id.as_str()) {
                    r.action = RuleAction::from_index(action_idx);
                    save_store(&guard.store);
                }
                if let Some(ui) = ui_weak.upgrade() {
                    sync_ui_from_store(&ui, &guard);
                }
            }
            reconnect_if_connected(&h, &ui_weak, &state, &stats_store, &runner, &tray_clone, &vis_clone, &se_clone);
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let runner = runner.clone();
        let h = handle.clone();
        let tray_clone = tray.clone();
        let vis_clone = window_visible.clone();
        let se_clone = stats_enabled.clone();
        let stats_store = stats_store.clone();
        ui.on_change_domain_rule_dns(move |id, dns| {
            let dns_opt = {
                let d = dns.trim();
                if d.is_empty() { None } else { Some(d.to_string()) }
            };
            {
                let mut guard = state.blocking_lock();
                if let Some(r) = guard.store.domain_rules.iter_mut().find(|r| r.id == id.as_str()) {
                    r.custom_dns = dns_opt;
                    save_store(&guard.store);
                }
                if let Some(ui) = ui_weak.upgrade() {
                    sync_ui_from_store(&ui, &guard);
                }
            }
            reconnect_if_connected(&h, &ui_weak, &state, &stats_store, &runner, &tray_clone, &vis_clone, &se_clone);
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let runner = runner.clone();
        let h = handle.clone();
        let tray_clone = tray.clone();
        let vis_clone = window_visible.clone();
        let se_clone = stats_enabled.clone();
        let stats_store = stats_store.clone();
        ui.on_delete_domain_rule(move |id| {
            {
                let mut guard = state.blocking_lock();
                guard.store.domain_rules.retain(|r| r.id != id.as_str());
                save_store(&guard.store);
                if let Some(ui) = ui_weak.upgrade() {
                    sync_ui_from_store(&ui, &guard);
                }
            }
            reconnect_if_connected(&h, &ui_weak, &state, &stats_store, &runner, &tray_clone, &vis_clone, &se_clone);
        });
    }

    // Clear logs
    {
        let ui_weak = ui.as_weak();
        ui.on_clear_logs(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_logs(ModelRc::new(VecModel::from(Vec::<LogItem>::new())));
            }
        });
    }

    // Refresh statistics immediately when user opens the Statistics tab
    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let stats_store = stats_store.clone();
        ui.on_stats_tab_opened(move || {
            let range = state.blocking_lock().stats_range;
            let st = stats_store.blocking_lock();
            if let Some(ui) = ui_weak.upgrade() {
                push_aggregated_stats(&ui, &st, range);
            }
        });
    }

    // Switch statistics time range (0=24h, 1=month, 2=all time)
    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let stats_store = stats_store.clone();
        ui.on_stats_range_changed(move |range| {
            state.blocking_lock().stats_range = range;
            let st = stats_store.blocking_lock();
            if let Some(ui) = ui_weak.upgrade() {
                push_aggregated_stats(&ui, &st, range);
            }
        });
    }

    // Reset statistics view & persisted history
    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let runner = runner.clone();
        let h = handle.clone();
        let tray_clone = tray.clone();
        let vis_clone = window_visible.clone();
        let se_clone = stats_enabled.clone();
        let stats_store = stats_store.clone();
        ui.on_reset_stats(move || {
            {
                let range = state.blocking_lock().stats_range;
                let mut st = stats_store.blocking_lock();
                *st = StatsStore::default();
                save_stats(&st);
                if let Some(ui) = ui_weak.upgrade() {
                    push_aggregated_stats(&ui, &st, range);
                }
            }
            reconnect_if_connected(&h, &ui_weak, &state, &stats_store, &runner, &tray_clone, &vis_clone, &se_clone);
        });
    }

    // Save settings & theme preset
    {
        let ui_weak = ui.as_weak();
        let state = state.clone();
        let runner = runner.clone();
        let h = handle.clone();
        let tray_clone = tray.clone();
        let vis_clone = window_visible.clone();
        let se_clone = stats_enabled.clone();
        let stats_store = stats_store.clone();
        ui.on_save_settings(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let mut guard = state.blocking_lock();
                let new_listen = {
                    let s = ui.get_mixed_listen().trim().to_string();
                    if s.is_empty() { "127.0.0.1".to_string() } else { s }
                };
                let new_port: u16 = ui.get_mixed_port().trim().parse().unwrap_or(10808);
                let reconnect_needed = guard.store.settings.direct_dns_doh != ui.get_direct_dns_doh()
                    || guard.store.settings.route_local_traffic != ui.get_route_local_traffic()
                    || guard.store.settings.mixed_listen != new_listen
                    || guard.store.settings.mixed_port != new_port;
                guard.store.settings.dns_server = ui.get_dns_server().trim().to_string();
                guard.store.settings.mixed_listen = new_listen;
                guard.store.settings.mixed_port = new_port;
                guard.store.settings.mtu = ui.get_mtu_value().trim().parse().unwrap_or(9000);
                guard.store.settings.strict_route = ui.get_strict_route();
                guard.store.settings.direct_dns_doh = ui.get_direct_dns_doh();
                guard.store.settings.route_local_traffic = ui.get_route_local_traffic();
                guard.store.settings.minimize_to_tray = ui.get_minimize_to_tray();
                guard.store.settings.enable_stats = ui.get_enable_stats();
                se_clone.store(ui.get_enable_stats(), Ordering::Relaxed);
                guard.store.settings.auto_connect = ui.get_auto_connect();
                guard.store.settings.send_hwid = ui.get_send_hwid();
                save_store(&guard.store);
                drop(guard);
                if reconnect_needed {
                    reconnect_if_connected(&h, &ui_weak, &state, &stats_store, &runner, &tray_clone, &vis_clone, &se_clone);
                }
            }
        });
    }

    {
        let state = state.clone();
        ui.on_theme_preset_changed(move |idx| {
            let mut guard = state.blocking_lock();
            guard.store.settings.theme_preset = idx;
            save_store(&guard.store);
        });
    }

    let current_core_ver = read_current_core_version();
    ui.set_core_current_version(SharedString::from(current_core_ver.clone()));

    let check_core_fn = |rt: &tokio::runtime::Handle, ui_weak: slint::Weak<MainWindow>| {
        let u_start = ui_weak.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = u_start.upgrade() {
                ui.set_core_update_status(SharedString::from("Проверка версии на GitHub..."));
            }
        });
        rt.spawn(async move {
            let cur = read_current_core_version();
            let res = tokio::task::spawn_blocking(check_latest_xray_release)
                .await
                .unwrap_or_else(|e| Err(format!("task error: {e}")));
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = ui_weak.upgrade() {
                    ui.set_core_current_version(SharedString::from(cur.clone()));
                    match res {
                        Ok(info) => {
                            let newer = is_newer_version(&cur, &info.tag);
                            ui.set_core_latest_version(SharedString::from(info.tag.clone()));
                            ui.set_core_update_available(newer);
                            if newer {
                                let msg = format!(
                                    "Доступно обновление: {cur} → {} ({})",
                                    info.tag, info.published_date
                                );
                                ui.set_core_update_status(SharedString::from(msg.clone()));
                                let model = ui.get_logs();
                                if let Some(vec_model) =
                                    model.as_any().downcast_ref::<VecModel<LogItem>>()
                                {
                                    vec_model.push(LogItem {
                                        time: SharedString::from(
                                            Local::now().format("%H:%M:%S").to_string(),
                                        ),
                                        level: SharedString::from("warn"),
                                        message: SharedString::from(format!(
                                            "{msg} — Настройки → Обновить ядро"
                                        )),
                                    });
                                }
                            } else {
                                ui.set_core_update_status(SharedString::from(format!(
                                    "Установлена актуальная версия ({}).",
                                    info.tag
                                )));
                            }
                        }
                        Err(e) => {
                            ui.set_core_update_available(false);
                            ui.set_core_update_status(SharedString::from(format!(
                                "Не удалось проверить GitHub: {e}"
                            )));
                        }
                    }
                }
            });
        });
    };

    // Check xray-rust version on GitHub at startup
    check_core_fn(&handle, ui.as_weak());

    {
        let ui_weak = ui.as_weak();
        let h = handle.clone();
        ui.on_check_core_update(move || {
            check_core_fn(&h, ui_weak.clone());
        });
    }

    {
        let ui_weak = ui.as_weak();
        ui.on_update_core(move || {
            let target_tag = {
                if let Some(ui) = ui_weak.upgrade() {
                    if ui.get_core_updating() {
                        return;
                    }
                    ui.set_core_updating(true);
                    ui.set_core_update_status(SharedString::from("Подготовка обновления..."));
                    let latest = ui.get_core_latest_version().trim().to_string();
                    if latest.is_empty() {
                        None
                    } else {
                        Some(latest)
                    }
                } else {
                    return;
                }
            };
            let u = ui_weak.clone();
            std::thread::Builder::new()
                .name("wbear-core-updater".to_string())
                .spawn(move || {
                    let tag = match target_tag {
                        Some(t) => t,
                        None => match check_latest_xray_release() {
                            Ok(info) => {
                                let u_t = u.clone();
                                let tag_c = info.tag.clone();
                                let _ = slint::invoke_from_event_loop(move || {
                                    if let Some(ui) = u_t.upgrade() {
                                        ui.set_core_latest_version(SharedString::from(tag_c));
                                    }
                                });
                                info.tag
                            }
                            Err(e) => {
                                let _ = slint::invoke_from_event_loop(move || {
                                    if let Some(ui) = u.upgrade() {
                                        ui.set_core_updating(false);
                                        ui.set_core_update_status(SharedString::from(e));
                                    }
                                });
                                return;
                            }
                        },
                    };

                    let u_prog = u.clone();
                    let res = build_and_install_xray_core(&tag, move |msg| {
                        let u_p = u_prog.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(ui) = u_p.upgrade() {
                                ui.set_core_update_status(SharedString::from(msg));
                            }
                        });
                    });
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui) = u.upgrade() {
                            ui.set_core_updating(false);
                            match res {
                                Ok(done_msg) => {
                                    ui.set_core_current_version(SharedString::from(tag));
                                    ui.set_core_update_available(false);
                                    ui.set_core_update_status(SharedString::from(done_msg));
                                }
                                Err(err_msg) => {
                                    ui.set_core_update_status(SharedString::from(err_msg));
                                }
                            }
                        }
                    });
                })
                .ok();
        });
    }

    if auto_connect {
        start_connection(&handle, ui.as_weak(), state.clone(), stats_store.clone(), runner.clone(), tray.clone(), window_visible.clone(), stats_enabled.clone());
    }

    // Show window and keep event loop alive even when hidden to tray
    ui.show()?;
    let res = slint::run_event_loop_until_quit();
    disable_system_proxy();
    crate::core::linux_tun::cleanup_stale_rules();
    {
        let st = stats_store.blocking_lock();
        save_stats(&st);
    }
    let r = runner.clone();
    let _ = handle.spawn(async move {
        r.stop().await;
        let _ = shutdown_tx.send(());
    });
    let _ = rt_thread.join();
    res
}

impl AppState {
    fn clone_for_ui(&self) -> Self {
        Self {
            store: self.store.clone(),
            stats_range: self.stats_range,
            app_search: self.app_search.clone(),
            status: self.status,
            scanned_apps: self.scanned_apps.clone(),
        }
    }
}
