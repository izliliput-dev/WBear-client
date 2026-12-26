# WBear. VPN — Pure `xray-rust` Experiment

Экспериментальная версия клиента **полностью без `sing-box` и Go**.
Использует **только** Rust-стек: Slint Material You UI + **`xray-rust` v0.12.0** (`resources/bin/xray-rust`, `25 MB`).

## Что работает сейчас
- Протоколы: **VLESS** (REALITY, TLS, TCP, gRPC, WS, HTTPUpgrade, uTLS), **VMess**, **Trojan**, **Shadowsocks**
- Импорт подписок, URI и из буфера обмена (с поддержкой HWID)
- Режим **System Proxy**: раздельные локальные порты `HTTP` (`mixed_port`) и `SOCKS5` (`mixed_port + 1`)
- DoH DNS (`1.1.1.1` / `77.88.8.8`), правила по доменам/IP, пресеты `BypassRu` / `Global` / `OnlyRules`
- Проверка TCP-пинга (активный сервер, одиночный, все сразу) с цветовой индикацией
- Системный трей (`ksni` на Linux, `tray-icon` на Windows) и вкладка логов

## Ограничения текущего `xray-rust` CLI (`xray-cli`)
- **TUN (`auto_route`, `strict_route`)**: `xray-cli` принимает только уже созданный хостом TUN fd / пакетный интерфейс. Для нативного TUN нужно встроить `xray-core-rs` + создание интерфейса и маршрутов ОС (`ip route` / `nftables` на Linux, Wintun на Windows).
- **Per-app (`process_name`) маршрутизация**: отсутствует в JSON-схеме `xray-cli`.
- **Статистика трафика**: `xray-cli` не поднимает Clash/gRPC stats API (живые счётчики доступны только через библиотечный API `xray-core-rs` / C ABI `xray-ffi`).

## Сборка и запуск
```bash
cd "/home/tima/Документы/linux VPN/wbear-vpn-xray-rs"
cargo build --release --offline
./target/release/wbear-vpn-xray-rs
```
