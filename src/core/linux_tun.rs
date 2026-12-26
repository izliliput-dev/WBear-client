#[cfg(target_os = "linux")]
pub const XRAY_FWMARK: u32 = 0x200;

#[cfg(target_os = "linux")]
const TUN_NAME: &str = "wbear0";
#[cfg(target_os = "linux")]
const TUN_CIDR: &str = "172.29.0.1/30";
#[cfg(target_os = "linux")]
const ROUTE_TABLE: &str = "200";
#[cfg(target_os = "linux")]
const RULE_PRIORITY: &str = "100";

#[cfg(target_os = "linux")]
fn ip_command() -> std::process::Command {
    use std::os::unix::process::CommandExt;
    let mut cmd = std::process::Command::new("ip");
    unsafe {
        cmd.pre_exec(|| {
            const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
            const PR_CAP_AMBIENT: i32 = 47;
            const PR_CAP_AMBIENT_RAISE: u64 = 2;
            const CAP_NET_ADMIN: u64 = 12;
            const CAP_NET_ADMIN_MASK: u32 = 1 << CAP_NET_ADMIN;

            #[repr(C)]
            struct CapUserHeader {
                version: u32,
                pid: i32,
            }
            #[repr(C)]
            #[derive(Clone, Copy, Default)]
            struct CapUserData {
                effective: u32,
                permitted: u32,
                inheritable: u32,
            }

            let mut hdr = CapUserHeader {
                version: LINUX_CAPABILITY_VERSION_3,
                pid: 0,
            };
            let mut data = [CapUserData::default(); 2];
            if capget_c(
                &mut hdr as *mut _ as *mut std::ffi::c_void,
                data.as_mut_ptr() as *mut std::ffi::c_void,
            ) == 0
                && (data[0].permitted & CAP_NET_ADMIN_MASK) != 0
            {
                // PR_CAP_AMBIENT_RAISE requires the cap in both permitted and inheritable sets.
                // File caps (cap_net_admin=eip) populate pP/pE, not pI, so copy it into pI first.
                data[0].inheritable |= CAP_NET_ADMIN_MASK;
                let _ = capset_c(
                    &mut hdr as *mut _ as *mut std::ffi::c_void,
                    data.as_ptr() as *const std::ffi::c_void,
                );
            }
            prctl_c(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_NET_ADMIN, 0, 0);
            Ok(())
        });
    }
    cmd
}

/// Remove any stale wbear0 policy rules/routes left behind by an unclean exit.
pub fn cleanup_stale_rules() {
    #[cfg(target_os = "linux")]
    {
        for prio in ["87", "88", "89", "90", "91", "92", "93", RULE_PRIORITY] {
            let _ = ip_command()
                .args(["rule", "del", "priority", prio])
                .output();
        }
        let _ = ip_command()
            .args(["route", "flush", "table", ROUTE_TABLE])
            .output();
        let _ = ip_command()
            .args(["link", "delete", TUN_NAME])
            .output();
    }
}

/// Returns true if the current process can create TUN devices and manage policy routes
/// (root or `CAP_NET_ADMIN` effective capability).
pub fn check_can_run_tun() -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(hex) = line.strip_prefix("CapEff:") {
                    if let Ok(caps) = u64::from_str_radix(hex.trim(), 16) {
                        const CAP_NET_ADMIN: u64 = 1 << 12;
                        if (caps & CAP_NET_ADMIN) != 0 {
                            return true;
                        }
                    }
                }
            }
        }
        // Fallback: check file capabilities on current executable
        if let Ok(exe) = std::env::current_exe() {
            for getcap in ["getcap", "/sbin/getcap", "/usr/sbin/getcap"] {
                if let Ok(out) = std::process::Command::new(getcap).arg(&exe).output() {
                    let text = String::from_utf8_lossy(&out.stdout).to_lowercase();
                    if let Some((_, rhs)) = text.split_once('=') {
                        let lhs = text.split('=').next().unwrap_or("");
                        if lhs.contains("cap_net_admin") && rhs.contains('e') && rhs.contains('p') {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Manages a Linux `wbear0` TUN interface and policy routing table 200.
/// All outbound sockets created by `xray-core-rs` are marked with `SO_MARK = 0x200`
/// so they bypass table 200 and never loop back into the TUN.
pub struct LinuxTunGuard {
    #[cfg(target_os = "linux")]
    routes_active: bool,
}

impl LinuxTunGuard {
    #[cfg(target_os = "linux")]
    pub fn open_and_configure(mtu: u16, bypass_ip: Option<&str>) -> Result<(i32, Self), String> {
        use std::ffi::CString;

        const IFF_TUN: i16 = 0x0001;
        const IFF_NO_PI: i16 = 0x1000;
        const TUNSETIFF: u64 = 0x4004_54ca;
        const O_RDWR: i32 = 2;

        #[repr(C)]
        struct IfReq {
            ifr_name: [u8; 16],
            ifr_flags: i16,
            _pad: [u8; 22],
        }

        // Clean stale rules/routes/interface BEFORE creating the new wbear0 device
        cleanup_stale_rules();

        let dev = CString::new("/dev/net/tun").unwrap();
        let fd = unsafe { open_c(dev.as_ptr(), O_RDWR) };
        if fd < 0 {
            return Err(format!(
                "Не удалось открыть /dev/net/tun: {}",
                std::io::Error::last_os_error()
            ));
        }

        let mut ifr = IfReq {
            ifr_name: [0u8; 16],
            ifr_flags: IFF_TUN | IFF_NO_PI,
            _pad: [0u8; 22],
        };
        let name_bytes = TUN_NAME.as_bytes();
        ifr.ifr_name[..name_bytes.len()].copy_from_slice(name_bytes);

        let ret = unsafe { ioctl_c(fd, TUNSETIFF, &mut ifr as *mut IfReq as *mut std::ffi::c_void) };
        if ret < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { close_c(fd) };
            return Err(format!(
                "Не удалось создать TUN-интерфейс {TUN_NAME} (нужен CAP_NET_ADMIN / sudo): {err}"
            ));
        }

        // Clamp MTU to 1400 for safe TLS 1.3 ClientHello delivery over tunnels
        let safe_mtu = mtu.clamp(1280, 1500).to_string();

        let run_ip = |args: &[&str]| -> Result<(), String> {
            let out = ip_command()
                .args(args)
                .output()
                .map_err(|e| format!("ip {}: {e}", args.join(" ")))?;
            if !out.status.success() {
                return Err(format!(
                    "ip {} failed: {}",
                    args.join(" "),
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            Ok(())
        };

        let setup = (|| -> Result<(), String> {
            run_ip(&["addr", "replace", TUN_CIDR, "dev", TUN_NAME])?;
            run_ip(&["link", "set", "dev", TUN_NAME, "mtu", &safe_mtu, "up"])?;
            // Disable reverse-path filtering on wbear0 so return packets aren't dropped by Fedora
            match std::fs::write("/proc/sys/net/ipv4/conf/wbear0/rp_filter", b"0") {
                Ok(()) => eprintln!("[wbear0] rp_filter=0 OK"),
                Err(e) => eprintln!("[wbear0] rp_filter=0 FAILED: {e}"),
            }
            // Keep wbear0 subnet & packets coming out of wbear0 in the main/local table
            run_ip(&["rule", "add", "to", "172.29.0.0/30", "lookup", "main", "priority", "87"])?;
            run_ip(&["rule", "add", "iif", TUN_NAME, "lookup", "main", "priority", "88"])?;
            // Route non-marked traffic into table 200 -> wbear0 (except loopback, LAN, and VPN server IP)
            run_ip(&["route", "replace", "default", "dev", TUN_NAME, "table", ROUTE_TABLE])?;
            if let Some(ip) = bypass_ip {
                let cidr = format!("{ip}/32");
                run_ip(&["rule", "add", "to", &cidr, "lookup", "main", "priority", "89"])?;
            }
            run_ip(&[
                "rule",
                "add",
                "not",
                "fwmark",
                "0x200",
                "lookup",
                ROUTE_TABLE,
                "priority",
                RULE_PRIORITY,
            ])?;
            run_ip(&["rule", "add", "to", "127.0.0.0/8", "lookup", "main", "priority", "90"])?;
            run_ip(&["rule", "add", "to", "10.0.0.0/8", "lookup", "main", "priority", "91"])?;
            run_ip(&["rule", "add", "to", "172.16.0.0/12", "lookup", "main", "priority", "92"])?;
            run_ip(&["rule", "add", "to", "192.168.0.0/16", "lookup", "main", "priority", "93"])?;
            eprintln!(
                "[wbear0] UP: fd={fd} cidr={TUN_CIDR} mtu={safe_mtu} bypass_ip={bypass_ip:?}"
            );
            Ok(())
        })();

        if let Err(e) = setup {
            let _ = Self { routes_active: true }.cleanup();
            unsafe { close_c(fd) };
            return Err(e);
        }

        Ok((
            fd,
            Self {
                routes_active: true,
            },
        ))
    }

    #[cfg(not(target_os = "linux"))]
    pub fn open_and_configure(_mtu: u16, _bypass_ip: Option<&str>) -> Result<(i32, Self), String> {
        Err("Встроенный TUN в xray-rust сейчас поддерживается только на Linux.".to_string())
    }

    pub fn cleanup(&mut self) {
        #[cfg(target_os = "linux")]
        if self.routes_active {
            cleanup_stale_rules();
            self.routes_active = false;
        }
    }
}

impl Drop for LinuxTunGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

#[cfg(target_os = "linux")]
extern "C" {
    #[link_name = "open"]
    fn open_c(path: *const std::ffi::c_char, oflag: i32, ...) -> i32;
    #[link_name = "ioctl"]
    fn ioctl_c(fd: i32, request: u64, ...) -> i32;
    #[link_name = "close"]
    fn close_c(fd: i32) -> i32;
    #[link_name = "setsockopt"]
    pub fn setsockopt_c(
        socket: i32,
        level: i32,
        name: i32,
        value: *const std::ffi::c_void,
        option_len: u32,
    ) -> i32;
    #[link_name = "capget"]
    fn capget_c(hdrp: *mut std::ffi::c_void, datap: *mut std::ffi::c_void) -> i32;
    #[link_name = "capset"]
    fn capset_c(hdrp: *mut std::ffi::c_void, datap: *const std::ffi::c_void) -> i32;
    #[link_name = "prctl"]
    fn prctl_c(option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> i32;
}
