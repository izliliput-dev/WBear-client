# WBear. VPN

Лёгкий кроссплатформенный VPN-клиент на **100% Rust + Slint** с дизайном **Material You (M3)** на базе ядра **sing-box**.

- **Вес бинарника:** `~16 MB` (без браузера, без Node.js, без OpenSSL — `rustls`)
- **Рендеринг:** нативный GPU (FemtoVG)
- **Асинхронный рантайм:** 1 фоновый поток `tokio` (`current_thread`)
- **Платформы:** Linux / Windows / macOS

---

## Возможности

- **Протоколы и подписки**
  - Парсинг `vless://` (Reality, TLS, WS, gRPC, HTTPUpgrade, HTTP/H2), `vmess://`, `trojan://`, `ss://`, JSON `sing-box` и base64-подписок.
  - Передача HWID-заголовков (`x-hwid`, `x-device-os`, `x-ver-os`, `x-device-model`) и перебор `User-Agent`.
  - Конкурентный TCP-пинг всех серверов.
  - Отдельные кнопки вставки из буфера (`arboard` + fallback на `wl-paste` / `xclip` / `xsel` на Linux).
- **Режимы работы**
  - **`TUN`** — перехват всего системного TCP/UDP-трафика.
  - **`System Proxy`** — GNOME (`gsettings`), KDE (`kwriteconfig6/5` + D-Bus), Windows (`reg.exe`), macOS (`networksetup`).
  - **`Оба`** — `TUN` + системный прокси одновременно.
- **Гибкая маршрутизация**
  - Правила **сайтов и IP** (`domain_suffix`, `domain`, `domain_keyword`, `ip_cidr`) с умной нормализацией URL.
  - Правила **приложений** (`process_name`) с живым поиском и добавлением в один клик (`+`).
  - **Правило по умолчанию** (`Через VPN` / `Напрямую` / `Без сети`) на обеих вкладках.
  - Кнопка **`+ Все нужные (YT/Discord/AI)`** — пакетное добавление `youtube.com`, `googlevideo.com`, `ytimg.com`, `ggpht.com`, `youtu.be`, `googleapis.com`, `discord.*`, `openai.com`, `chatgpt.com`, `instagram.com`, `gosuslugi.ru`, `yandex.ru`.
  - Авто-переподключение `sing-box` при изменении режима, пресета, правил и сетевых настроек.
- **DNS и приватность**
  - Индивидуальный **DNS** для каждого приложения и сайта (IP и DoH).
  - Режим **`Без сети`** блокирует и трафик, и DNS (`action: reject`).
  - **DoH для прямого трафика** (`direct_dns_doh`, включён по умолчанию).
  - Настройка **«Локальный трафик (LAN) через ядро»** (`192.168.x.x` / `10.x.x.x` / `172.16.x.x`).
  - Настраиваемый адрес и порт **Mixed Proxy** (`127.0.0.1` или `0.0.0.0` для раздачи в LAN).
- **Статистика трафика**
  - Периоды: **`24 часа` / `Месяц` / `Всё время`** (история хранится в `~/.config/wbear-vpn/wbear-stats.json`).
  - График соотношения `VPN / Direct` и столбчатый график.
  - **Топ-10 приложений** и **топ-10 сайтов/IP** (в общих счётчиках учитывается весь трафик через `sing-box`).
  - Опрос Clash API автоматически ставится на паузу при сворачивании в трей.
- **Интерфейс и трей**
  - 6 Material You палитр: `Noir`, `Iris Blue`, `Ocean`, `Sage`, `Coral`, `AMOLED`.
  - Системный трей: **`ksni`** (Linux StatusNotifierItem) и **`tray-icon`** (Windows) с настройкой сворачивания при закрытии.
  - Аккуратное отображение флагов стран (`[FI]`, `[JP]`, `[DE]`).

---

## Быстрый старт (Linux)

### 1. Сборка

```bash
cargo build --release
```

Готовый бинарник появится в `target/release/wbear-vpn-rs`.

### 2. Установка бинарника `sing-box`

Скачайте `sing-box` для вашей платформы с [SagerNet/sing-box/releases](https://github.com/SagerNet/sing-box/releases) и положите его в:
- `resources/bin/sing-box` (Linux / macOS, не забудьте `chmod +x resources/bin/sing-box`), или
- `resources/bin/sing-box.exe` (Windows), или
- в `bin/sing-box` рядом с исполняемым файлом.

### 3. Права для режима TUN на Linux (без `sudo` при каждом запуске)

```bash
sudo setcap cap_net_admin,cap_net_bind_service=+ep "$(pwd)/resources/bin/sing-box"
```

Чтобы `systemd-resolved` (polkit) не запрашивал пароль при включении TUN, создайте правило (замените `YOUR_USER` на ваше имя пользователя):

```bash
sudo tee /etc/polkit-1/rules.d/50-wbear-resolved.rules > /dev/null <<'EOF'
polkit.addRule(function(action, subject) {
    if ((action.id.indexOf("org.freedesktop.resolve1.") === 0) &&
        subject.user === "YOUR_USER") {
        return polkit.Result.YES;
    }
});
EOF
```

### 4. Запуск

```bash
./target/release/wbear-vpn-rs
```

---

## Структура проекта

```text
.
├── Cargo.toml                 # зависимости и release-профиль (opt-level=s, lto, strip, panic=abort)
├── build.rs                   # компиляция Slint UI
├── ui/
│   └── app.slint              # интерфейс Material You (M3)
└── src/
    ├── main.rs                # связка Slint UI, single-thread tokio, трея и хранилищ
    └── core/
        ├── types.rs           # модели данных, настроек и правил
        ├── storage.rs         # хранение конфигурации (wbear-store.json)
        ├── stats_store.rs     # хранение и агрегация статистики (wbear-stats.json)
        ├── config_generator.rs# генерация конфига sing-box (TUN, mixed, DoH, правила)
        ├── singbox_runner.rs  # управление sing-box, логи, Clash API, TCP-пинг
        ├── uri_parser.rs      # парсинг vless/vmess/trojan/ss, JSON и base64
        ├── subscription.rs    # загрузка подписок через ureq (HTTPS + HWID)
        ├── hwid.rs            # генерация HWID (Linux / Windows / macOS)
        ├── system_proxy.rs    # системный прокси (GNOME/KDE, Windows, macOS)
        ├── app_scanner.rs     # сканер процессов и приложений
        └── tray.rs            # системный трей (ksni / tray-icon)
```

---

## Настройки и данные

Хранятся в стандартной папке конфигурации ОС (`dirs::config_dir()`):
- Linux: `~/.config/wbear-vpn/`
- Windows: `%APPDATA%\wbear-vpn\`
- macOS: `~/Library/Application Support/wbear-vpn/`

Файлы: `wbear-store.json` (профили, правила, настройки), `wbear-stats.json` (история трафика), `singbox-config.json` (активный конфиг ядра).
