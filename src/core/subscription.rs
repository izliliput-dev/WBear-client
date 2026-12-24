use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;

use super::hwid::{get_device_hwid, get_device_os, get_hostname};

const SUB_USER_AGENTS: [&str; 4] = [
    "v2RayTun/3.0.0",
    "v2rayNG/1.8.5",
    "Happ/2.0",
    "HiddifyNext/2.0",
];

pub fn is_http_url(text: &str) -> bool {
    let trimmed = text.trim();
    (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        && !trimmed.contains(char::is_whitespace)
}

pub async fn fetch_subscription_text(
    url: &str,
    send_hwid: bool,
) -> Result<(String, Option<String>), String> {
    if !is_http_url(url) {
        return Err("Некорректный URL подписки. Используйте http:// или https://".to_string());
    }

    let url_owned = url.to_string();
    tokio::task::spawn_blocking(move || fetch_subscription_blocking(&url_owned, send_hwid))
        .await
        .map_err(|e| format!("Ошибка потока загрузки: {e}"))?
}

fn fetch_subscription_blocking(
    url: &str,
    send_hwid: bool,
) -> Result<(String, Option<String>), String> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(15))
        .build();

    let mut last_error = String::new();
    let hwid = if send_hwid { Some(get_device_hwid()) } else { None };
    let os_name = get_device_os();
    let host = get_hostname();

    for ua in SUB_USER_AGENTS {
        let mut req = agent.get(url).set("User-Agent", ua);
        if let Some(ref id) = hwid {
            req = req
                .set("x-hwid", id)
                .set("x-device-os", os_name)
                .set("x-ver-os", std::env::consts::ARCH)
                .set("x-device-model", &host);
        }

        match req.call() {
            Ok(res) => {
                let mut title = res.header("profile-title").map(|s| s.to_string());
                if let Some(ref t) = title {
                    if let Some(b64) = t.strip_prefix("base64:") {
                        if let Ok(bytes) = STANDARD.decode(b64.trim()) {
                            if let Ok(decoded) = String::from_utf8(bytes) {
                                title = Some(decoded);
                            }
                        }
                    }
                }
                let text = res.into_string().unwrap_or_default();
                return Ok((text, title));
            }
            Err(ureq::Error::Status(code, _)) => {
                last_error = format!("HTTP {code}");
            }
            Err(ureq::Error::Transport(t)) => {
                last_error = t.to_string();
            }
        }
    }

    Err(format!("Сервер подписки отклонил запрос ({last_error})"))
}
