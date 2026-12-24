use std::sync::mpsc::Sender;

#[derive(Debug, Clone)]
pub enum TrayEvent {
    ShowWindow,
    ToggleConnect,
    SelectServer(String),
    SetMode(i32),
    SetPreset(i32),
    ImportClipboard,
    Quit,
}

#[derive(Debug, Clone, Default)]
pub struct TraySnapshot {
    pub connected: bool,
    pub selected_name: String,
    pub selected_id: Option<String>,
    pub servers: Vec<(String, String)>, // (id, display_name)
    pub mode: i32,                      // 0=TUN, 1=Proxy, 2=Оба
    pub routing_preset: i32,            // 0=bypass_ru, 1=global, 2=only_rules
}

#[derive(Clone)]
pub struct TrayController {
    #[cfg(target_os = "linux")]
    handle: Option<ksni::blocking::Handle<LinuxTray>>,
    #[cfg(not(target_os = "linux"))]
    _dummy: (),
}

impl TrayController {
    pub fn update_snapshot(&self, snapshot: TraySnapshot) {
        #[cfg(target_os = "linux")]
        if let Some(ref handle) = self.handle {
            let _ = handle.update(move |tray: &mut LinuxTray| {
                tray.snapshot = snapshot;
            });
        }
        #[cfg(not(target_os = "linux"))]
        let _ = snapshot;
    }

    pub fn set_connected(&self, connected: bool) {
        #[cfg(target_os = "linux")]
        if let Some(ref handle) = self.handle {
            let _ = handle.update(move |tray: &mut LinuxTray| {
                tray.snapshot.connected = connected;
            });
        }
        #[cfg(not(target_os = "linux"))]
        let _ = connected;
    }
}

#[cfg(target_os = "linux")]
struct LinuxTray {
    tx: Sender<TrayEvent>,
    snapshot: TraySnapshot,
}

#[cfg(target_os = "linux")]
fn build_icon_pixmap(connected: bool) -> ksni::Icon {
    let size = 24i32;
    let mut data = Vec::with_capacity((size * size * 4) as usize);
    let cx = 11.5f32;
    let cy = 11.5f32;
    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - cx;
            let dy = y as f32 - cy;
            let dist = (dx * dx + dy * dy).sqrt();
            let (a, r, g, b) = if dist <= 10.5 {
                if dist <= 4.5 && connected {
                    (255u8, 141u8, 213u8, 165u8)
                } else if connected {
                    (255u8, 30u8, 56u8, 42u8)
                } else if dist <= 4.5 {
                    (255u8, 198u8, 198u8, 198u8)
                } else {
                    (255u8, 42u8, 42u8, 46u8)
                }
            } else {
                (0u8, 0u8, 0u8, 0u8)
            };
            data.push(a);
            data.push(r);
            data.push(g);
            data.push(b);
        }
    }
    ksni::Icon {
        width: size,
        height: size,
        data,
    }
}

#[cfg(target_os = "linux")]
impl ksni::Tray for LinuxTray {
    fn id(&self) -> String {
        "wbear-vpn-rs".to_string()
    }

    fn title(&self) -> String {
        if self.snapshot.connected {
            format!("WBear. VPN — Подключено ({})", self.snapshot.selected_name)
        } else {
            "WBear. VPN — Отключено".to_string()
        }
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        vec![build_icon_pixmap(self.snapshot.connected)]
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        let _ = self.tx.send(TrayEvent::ShowWindow);
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::{CheckmarkItem, StandardItem, SubMenu};
        use ksni::MenuItem;

        let header = if self.snapshot.selected_name.is_empty() {
            "Сервер не выбран".to_string()
        } else {
            format!("Выбрано {}", self.snapshot.selected_name)
        };

        let server_items: Vec<MenuItem<Self>> = if self.snapshot.servers.is_empty() {
            vec![StandardItem {
                label: "Нет серверов".to_string(),
                enabled: false,
                ..Default::default()
            }
            .into()]
        } else {
            self.snapshot
                .servers
                .iter()
                .map(|(id, name)| {
                    let id_clone = id.clone();
                    let checked = self.snapshot.selected_id.as_deref() == Some(id.as_str());
                    CheckmarkItem {
                        label: name.clone(),
                        checked,
                        activate: Box::new(move |tray: &mut Self| {
                            let _ = tray.tx.send(TrayEvent::SelectServer(id_clone.clone()));
                        }),
                        ..Default::default()
                    }
                    .into()
                })
                .collect()
        };

        let mode_items: Vec<MenuItem<Self>> = [
            (0, "TUN"),
            (1, "System Proxy"),
            (2, "Оба (TUN + Proxy)"),
        ]
        .into_iter()
        .map(|(idx, label)| {
            CheckmarkItem {
                label: label.to_string(),
                checked: self.snapshot.mode == idx,
                activate: Box::new(move |tray: &mut Self| {
                    let _ = tray.tx.send(TrayEvent::SetMode(idx));
                }),
                ..Default::default()
            }
            .into()
        })
        .collect();

        let routing_items: Vec<MenuItem<Self>> = [
            (0, "Обход РФ (.ru)"),
            (1, "Весь трафик"),
            (2, "Только по правилам"),
        ]
        .into_iter()
        .map(|(idx, label)| {
            CheckmarkItem {
                label: label.to_string(),
                checked: self.snapshot.routing_preset == idx,
                activate: Box::new(move |tray: &mut Self| {
                    let _ = tray.tx.send(TrayEvent::SetPreset(idx));
                }),
                ..Default::default()
            }
            .into()
        })
        .collect();

        vec![
            StandardItem {
                label: header,
                enabled: false,
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: if self.snapshot.connected {
                    "Отключиться".to_string()
                } else {
                    "Подключиться".to_string()
                },
                activate: Box::new(|tray: &mut Self| {
                    let _ = tray.tx.send(TrayEvent::ToggleConnect);
                }),
                ..Default::default()
            }
            .into(),
            SubMenu {
                label: "Сменить сервер".to_string(),
                submenu: server_items,
                ..Default::default()
            }
            .into(),
            SubMenu {
                label: "Режим транспорта".to_string(),
                submenu: mode_items,
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Импорт из буфера обмена".to_string(),
                activate: Box::new(|tray: &mut Self| {
                    let _ = tray.tx.send(TrayEvent::ImportClipboard);
                }),
                ..Default::default()
            }
            .into(),
            SubMenu {
                label: "Маршрутизация".to_string(),
                submenu: routing_items,
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "Показать окно".to_string(),
                activate: Box::new(|tray: &mut Self| {
                    let _ = tray.tx.send(TrayEvent::ShowWindow);
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Выйти".to_string(),
                activate: Box::new(|tray: &mut Self| {
                    let _ = tray.tx.send(TrayEvent::Quit);
                }),
                ..Default::default()
            }
            .into(),
        ]
    }
}

pub fn spawn_tray(
    _rt_handle: &tokio::runtime::Handle,
    tx: Sender<TrayEvent>,
    initial_snapshot: TraySnapshot,
) -> TrayController {
    #[cfg(target_os = "linux")]
    {
        use ksni::blocking::TrayMethods;
        let tray = LinuxTray {
            tx,
            snapshot: initial_snapshot,
        };
        let handle = tray.assume_sni_available(true).spawn().ok();
        TrayController { handle }
    }

    #[cfg(target_os = "windows")]
    {
        use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
        use tray_icon::{Icon, TrayIconBuilder};

        let _ = (_rt_handle, initial_snapshot);
        let menu = Menu::new();
        let show_item = MenuItem::new("Показать окно", true, None);
        let toggle_item = MenuItem::new("Подключиться / Отключиться", true, None);
        let import_item = MenuItem::new("Импорт из буфера обмена", true, None);
        let quit_item = MenuItem::new("Выйти", true, None);
        let show_id = show_item.id().clone();
        let toggle_id = toggle_item.id().clone();
        let import_id = import_item.id().clone();
        let quit_id = quit_item.id().clone();

        let _ = menu.append(&toggle_item);
        let _ = menu.append(&import_item);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&show_item);
        let _ = menu.append(&quit_item);

        let rgba = vec![200u8; 16 * 16 * 4];
        if let Ok(icon) = Icon::from_rgba(rgba, 16, 16) {
            if let Ok(tray) = TrayIconBuilder::new()
                .with_menu(Box::new(menu))
                .with_tooltip("WBear. VPN")
                .with_icon(icon)
                .build()
            {
                std::mem::forget(tray);
            }
        }

        std::thread::spawn(move || {
            let rx = MenuEvent::receiver();
            while let Ok(ev) = rx.recv() {
                if ev.id == show_id {
                    let _ = tx.send(TrayEvent::ShowWindow);
                } else if ev.id == toggle_id {
                    let _ = tx.send(TrayEvent::ToggleConnect);
                } else if ev.id == import_id {
                    let _ = tx.send(TrayEvent::ImportClipboard);
                } else if ev.id == quit_id {
                    let _ = tx.send(TrayEvent::Quit);
                    break;
                }
            }
        });

        TrayController { _dummy: () }
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (_rt_handle, tx, initial_snapshot);
        TrayController { _dummy: () }
    }
}
