#!/usr/bin/env bash
set -euo pipefail

APP_NAME="WBear. VPN"
BIN_NAME="wbear-vpn-rs"
INSTALL_DIR="/opt/wbear-vpn"
BIN_LINK="/usr/local/bin/${BIN_NAME}"
DESKTOP_FILE="/usr/share/applications/wbear-vpn.desktop"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  echo "Usage: sudo ./install.sh [--uninstall]"
  exit 1
}

need_root() {
  if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    echo "Запустите скрипт с правами root: sudo $0 $*"
    exit 1
  fi
}

uninstall() {
  need_root
  echo "Удаление ${APP_NAME}..."
  rm -f "${BIN_LINK}" "${DESKTOP_FILE}"
  rm -rf "${INSTALL_DIR}"
  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
  fi
  echo "Готово. Конфигурация пользователя (~/.config/wbear-vpn) сохранена."
  exit 0
}

if [ "${1:-}" = "--uninstall" ]; then
  uninstall
elif [ -n "${1:-}" ]; then
  usage
fi

need_root

# Support running either from an unpacked release archive or from repo root/packaging/linux
if [ -f "${SCRIPT_DIR}/${BIN_NAME}" ]; then
  SRC_BIN="${SCRIPT_DIR}/${BIN_NAME}"
  SRC_SINGBOX="${SCRIPT_DIR}/resources/bin/sing-box"
elif [ -f "${SCRIPT_DIR}/../../target/release/${BIN_NAME}" ]; then
  SRC_BIN="${SCRIPT_DIR}/../../target/release/${BIN_NAME}"
  SRC_SINGBOX="${SCRIPT_DIR}/../../resources/bin/sing-box"
else
  echo "Не найден бинарник ${BIN_NAME}. Распакуйте архив релиза или выполните cargo build --release."
  exit 1
fi

if [ ! -f "${SRC_SINGBOX}" ]; then
  echo "Не найден ${SRC_SINGBOX}."
  exit 1
fi

echo "Установка ${APP_NAME} в ${INSTALL_DIR}..."
install -d -m 755 "${INSTALL_DIR}/resources/bin"
install -m 755 "${SRC_BIN}" "${INSTALL_DIR}/${BIN_NAME}"
install -m 755 "${SRC_SINGBOX}" "${INSTALL_DIR}/resources/bin/sing-box"

ln -sf "${INSTALL_DIR}/${BIN_NAME}" "${BIN_LINK}"

if command -v setcap >/dev/null 2>&1; then
  setcap 'cap_net_bind_service,cap_net_admin=ep' "${INSTALL_DIR}/resources/bin/sing-box" || {
    echo "Предупреждение: не удалось выдать capabilities sing-box. Режим TUN потребует root."
  }
fi

cat > "${DESKTOP_FILE}" <<EOF
[Desktop Entry]
Name=${APP_NAME}
Comment=VPN client (Rust + Slint + sing-box)
Exec=${BIN_LINK}
Terminal=false
Type=Application
Categories=Network;Security;
StartupNotify=true
EOF

chmod 644 "${DESKTOP_FILE}"
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
fi

echo "${APP_NAME} установлен! Запуск: ${BIN_NAME} или из меню приложений."
