# WBear. VPN

Кроссплатформенный VPN-клиент **100% на Rust** — Material You UI на [Slint](https://slint.dev) + встроенное ядро [`xray-core-rs`](https://github.com/aimalygin/xray-rust) (`xray-ffi`), **без `sing-box` и Go**.

## Возможности
- **Единый процесс (`~112 MiB` RAM, `41 MB` на диске):** UI + VPN-ядро + `smoltcp` TUN в одном процессе.
- **Протоколы:** VLESS (REALITY, TLS, TCP, gRPC, WS, HTTPUpgrade, uTLS), VMess AEAD, Trojan, Shadowsocks 2022/AEAD, Hysteria 2, WireGuard.
- **Режимы работы:** `TUN` (`wbear0` + `SO_MARK` + policy routing), `Proxy` (`HTTP :10808`, `SOCKS5 :10809`), `Оба`.
- **Маршрутизация:** домены/суффиксы/ключевые слова/IP CIDR, `sniffing` (`http`/`tls`/`quic`, `routeOnly: true`), пресеты `BypassRu` / `Global` / `OnlyRules`, **кроссплатформенные правила по `process_name`** (`Proxy` / `Direct` / `Block` через наш автопатч `xray-core-rs`).
- **Реальный HTTPS-пинг:** параллельная проверка всех серверов через `xray_core_probe_outbound_url` (`https://cp.cloudflare.com/generate_204`, `4000 ms`) с автоматическим fallback на TCP-пинг.
- **Живая статистика:** `VPN` vs `Direct`, почасовой/дневной график, Топ-10 сайтов и IP прямо из in-process `xray-ffi` (без Clash API).
- **Автообновление ядра:** проверка новых релизов `aimalygin/xray-rust` при запуске, пересборка из тега в настройках с автоматическим применением `scripts/patch_xray_rust.py`.
- **Системный трей:** `ksni` (Linux) / `tray-icon` (Windows), 6 Material You цветовых тем (включая AMOLED).

## Структура репозитория
```text
.
├── .github/workflows/release.yml   # Автосборка релизов Linux (.deb, .tar.gz) и Windows (.exe, .zip)
├── packaging/
│   ├── linux/install.sh            # Установщик Linux (/opt/wbear-vpn, /usr/local/lib, setcap =eip)
│   └── windows/
│       ├── installer.nsi           # NSIS-установщик Windows
│       └── install.ps1             # PowerShell-установщик для portable .zip
├── resources/bin/
│   └── libxray_ffi.so              # Пропатченное ядро xray-ffi для Linux x86_64 (24 MB)
├── scripts/
│   └── patch_xray_rust.py          # Идемпотентный автопатчер (process_name + per-connection bytes)
├── src/
│   ├── main.rs                     # Точка входа, Slint UI-привязки, трей, автообновление
│   └── core/
│       ├── xray_embedded.rs        # FFI-обёртка над xray-core-rs, live accounting, HTTPS-пинг
│       ├── xray_config.rs          # Генератор строгого Xray-core JSON (inbounds, sniffing, gRPC authority)
│       ├── xray_updater.rs         # Проверка релизов и автосборка/патч ядра с GitHub
│       ├── linux_tun.rs            # Linux TUN (wbear0), rp_filter=0, policy routing, ambient CAP_NET_ADMIN
│       ├── process_resolver.rs     # Резолв имени процесса (Linux /proc, Windows iphlpapi)
│       ├── system_proxy.rs         # Системный прокси (GNOME/KDE/Windows/macOS)
│       ├── tray.rs                 # Системный трей
│       ├── stats_store.rs          # Персистентная история трафика (атомарная запись, prune)
│       ├── storage.rs              # Приватное атомарное хранилище (0o700 / 0o600)
│       ├── uri_parser.rs           # Парсер VLESS/VMess/Trojan/SS/sub-конфигов
│       ├── subscription.rs         # Загрузка подписок (лимит 5 MB, HWID только по HTTPS)
│       ├── app_scanner.rs          # Поиск запущенных и установленных приложений
│       └── hwid.rs, types.rs
└── ui/app.slint                    # Material You UI (Slint)
```

## Сборка и запуск (Linux)
```bash
# 1. При необходимости пересобрать пропатченное ядро xray-ffi:
git clone --depth 1 --branch v0.12.0 https://github.com/aimalygin/xray-rust.git /tmp/xray-rust
python3 scripts/patch_xray_rust.py /tmp/xray-rust
cargo build --release --locked -p xray-ffi --manifest-path /tmp/xray-rust/Cargo.toml
cp /tmp/xray-rust/target/release/libxray_ffi.so resources/bin/libxray_ffi.so

# 2. Собрать клиент:
cargo build --release --offline

# 3. Установить системную .so и выдать права для TUN/Оба без sudo:
sudo cp resources/bin/libxray_ffi.so /usr/local/lib/libxray_ffi.so
echo "/usr/local/lib" | sudo tee /etc/ld.so.conf.d/wbear-xray.conf
sudo ldconfig
sudo setcap 'cap_net_bind_service,cap_net_admin=eip' target/release/wbear-vpn-rs

# 4. Запустить:
./target/release/wbear-vpn-rs
```

## Ветки Git
- `main` — актуальная 100% Rust версия на встроенном **`xray-core-rs`**.
- `backup/sing-box` — архивная копия предыдущей версии на `sing-box`.
- `feat/windows` — старая ветка адаптации под Windows (до перехода на `xray-core-rs`; рекомендуется пересоздать от `main` после CI-сборки Windows).
