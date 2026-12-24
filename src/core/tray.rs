use std::sync::mpsc::Sender;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayEvent {
    ShowWindow,
    ToggleConnect,
    Quit,
}

#[derive(Clone)]
pub struct TrayController {
    #[cfg(target_os = "linux")]
    handle: Option<ksni::blocking::Handle<LinuxTray>>,
    #[cfg(not(target_os = "linux"))]
    _dummy: (),
}

impl TrayController {
    pub fn set_connected(&self, connected: bool) {
        #[cfg(target_os = "linux")]
        if let Some(ref handle) = self.handle {
            let _ = handle.update(move |tray: &mut LinuxTray| {
                tray.connected = connected;
            });
        }
        #[cfg(not(target_os = "linux"))]
        let _ = connected;
    }
}

#[cfg(target_os = "linux")]
struct LinuxTray {
    tx: Sender<TrayEvent>,
    connected: bool,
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
            // Rounded circular badge with subtle inner dot
            let (a, r, g, b) = if dist <= 10.5 {
                if dist <= 4.5 && connected {
                    (255u8, 141u8, 213u8, 165u8) // M3 sage/green dot when connected
                } else if connected {
                    (255u8, 30u8, 56u8, 42u8)
                } else if dist <= 4.5 {
                    (255u8, 198u8, 198u8, 198u8) // neutral light gray dot when offline
                } else {
                    (255u8, 42u8, 42u8, 46u8)
                }
            } else {
                (0u8, 0u8, 0u8, 0u8)
            };
            // ARGB32 network byte order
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
        if self.connected {
            "WBear. VPN — Подключено".to_string()
        } else {
            "WBear. VPN — Отключено".to_string()
        }
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        vec![build_icon_pixmap(self.connected)]
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        let _ = self.tx.send(TrayEvent::ShowWindow);
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::StandardItem;
        vec![
            StandardItem {
                label: "Открыть WBear. VPN".to_string(),
                activate: Box::new(|tray: &mut Self| {
                    let _ = tray.tx.send(TrayEvent::ShowWindow);
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: if self.connected {
                    "Отключить VPN".to_string()
                } else {
                    "Подключить VPN".to_string()
                },
                activate: Box::new(|tray: &mut Self| {
                    let _ = tray.tx.send(TrayEvent::ToggleConnect);
                }),
                ..Default::default()
            }
            .into(),
            ksni::MenuItem::Separator,
            StandardItem {
                label: "Выход".to_string(),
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
    initial_connected: bool,
) -> TrayController {
    #[cfg(target_os = "linux")]
    {
        use ksni::blocking::TrayMethods;
        let tray = LinuxTray {
            tx,
            connected: initial_connected,
        };
        let handle = tray.assume_sni_available(true).spawn().ok();
        TrayController { handle }
    }

    #[cfg(target_os = "windows")]
    {
        let _ = rt_handle;
        use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
        use tray_icon::{Icon, TrayIconBuilder};

        let _ = initial_connected;
        let menu = Menu::new();
        let show_item = MenuItem::new("Открыть WBear. VPN", true, None);
        let toggle_item = MenuItem::new("Подключить / Отключить VPN", true, None);
        let quit_item = MenuItem::new("Выход", true, None);
        let show_id = show_item.id().clone();
        let toggle_id = toggle_item.id().clone();
        let quit_id = quit_item.id().clone();

        let _ = menu.append(&show_item);
        let _ = menu.append(&toggle_item);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&quit_item);

        // Minimal 16x16 RGBA icon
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
        let _ = (rt_handle, tx, initial_connected);
        TrayController { _dummy: () }
    }
}
