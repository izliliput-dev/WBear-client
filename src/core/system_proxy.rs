use std::process::Command;

#[allow(dead_code)]
pub fn enable_system_proxy(listen: &str, port: u16, route_local: bool) {
    enable_system_proxy_split(listen, port, port, route_local);
}

pub fn enable_system_proxy_split(listen: &str, http_port: u16, socks_port: u16, route_local: bool) {
    let hp = http_port.to_string();
    let sp = socks_port.to_string();
    let host = match listen.trim() {
        "" | "0.0.0.0" | "::" => "127.0.0.1",
        other => other,
    };

    #[cfg(target_os = "linux")]
    {
        let ignore = if route_local {
            // Only bypass loopback so LAN (192.168.x.x / 10.x.x.x / 172.16.x.x) passes through proxy
            "['localhost', '127.0.0.0/8', '::1']"
        } else {
            "['localhost', '127.0.0.0/8', '::1', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']"
        };
        let gsettings_ok = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy", "mode", "manual"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);

        if gsettings_ok {
            for (proto, port_str) in [("http", hp.as_str()), ("https", hp.as_str()), ("socks", sp.as_str())] {
                let schema = format!("org.gnome.system.proxy.{proto}");
                let _ = Command::new("gsettings")
                    .args(["set", &schema, "host", host])
                    .status();
                let _ = Command::new("gsettings")
                    .args(["set", &schema, "port", port_str])
                    .status();
            }
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "ignore-hosts", ignore])
                .status();
            return;
        }

        // KDE Plasma fallback
        for bin in ["kwriteconfig6", "kwriteconfig5"] {
            let ok = Command::new(bin)
                .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "1"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if ok {
                let _ = Command::new(bin)
                    .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpProxy", &format!("http://{host}:{hp}")])
                    .status();
                let _ = Command::new(bin)
                    .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpsProxy", &format!("http://{host}:{hp}")])
                    .status();
                let _ = Command::new(bin)
                    .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "socksProxy", &format!("socks://{host}:{sp}")])
                    .status();
                let _ = Command::new("dbus-send")
                    .args(["--type=signal", "/KIO/Scheduler", "org.kde.KIO.Scheduler.reparseSlaveConfiguration", "string:"])
                    .status();
                return;
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        let reg_path = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let bypass = if route_local {
            "localhost;127.*"
        } else {
            "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.2*;172.30.*;172.31.*;192.168.*;<local>"
        };
        let _ = Command::new("reg.exe")
            .args(["add", reg_path, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f"])
            .status();
        let _ = Command::new("reg.exe")
            .args(["add", reg_path, "/v", "ProxyServer", "/t", "REG_SZ", "/d", &format!("{host}:{hp}"), "/f"])
            .status();
        let _ = Command::new("reg.exe")
            .args(["add", reg_path, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", bypass, "/f"])
            .status();
    }

    #[cfg(target_os = "macos")]
    {
        for service in ["Wi-Fi", "Ethernet"] {
            let _ = Command::new("networksetup")
                .args(["-setwebproxy", service, host, &hp])
                .status();
            let _ = Command::new("networksetup")
                .args(["-setsecurewebproxy", service, host, &hp])
                .status();
            let _ = Command::new("networksetup")
                .args(["-setsocksfirewallproxy", service, host, &sp])
                .status();
        }
    }
}

pub fn disable_system_proxy() {
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy", "mode", "none"])
            .status();
        for bin in ["kwriteconfig6", "kwriteconfig5"] {
            if Command::new(bin)
                .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "0"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
            {
                let _ = Command::new("dbus-send")
                    .args(["--type=signal", "/KIO/Scheduler", "org.kde.KIO.Scheduler.reparseSlaveConfiguration", "string:"])
                    .status();
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        let reg_path = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let _ = Command::new("reg.exe")
            .args(["add", reg_path, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f"])
            .status();
    }

    #[cfg(target_os = "macos")]
    {
        for service in ["Wi-Fi", "Ethernet"] {
            let _ = Command::new("networksetup")
                .args(["-setwebproxystate", service, "off"])
                .status();
            let _ = Command::new("networksetup")
                .args(["-setsecurewebproxystate", service, "off"])
                .status();
            let _ = Command::new("networksetup")
                .args(["-setsocksfirewallproxystate", service, "off"])
                .status();
        }
    }
}
