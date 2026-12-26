#!/usr/bin/env bash
set -euo pipefail

APP_NAME="WBear. VPN"
BIN_NAME="wbear-vpn-rs"
LIB_NAME="libxray_ffi.so"
INSTALL_DIR="/opt/wbear-vpn"
SYS_LIB_DIR="/usr/local/lib"
LD_CONF="/etc/ld.so.conf.d/wbear-xray.conf"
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
  rm -f "${BIN_LINK}" "${DESKTOP_FILE}" "${SYS_LIB_DIR}/${LIB_NAME}" "${LD_CONF}"
  rm -rf "${INSTALL_DIR}"
  if command -v ldconfig >/dev/null 2>&1; then
    ldconfig || true
  fi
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

if [ -f "${SCRIPT_DIR}/${BIN_NAME}" ]; then
  SRC_BIN="${SCRIPT_DIR}/${BIN_NAME}"
  SRC_LIB="${SCRIPT_DIR}/resources/bin/${LIB_NAME}"
  SRC_PATCH="${SCRIPT_DIR}/scripts/patch_xray_rust.py"
elif [ -f "${SCRIPT_DIR}/../../target/release/${BIN_NAME}" ]; then
  SRC_BIN="${SCRIPT_DIR}/../../target/release/${BIN_NAME}"
  SRC_LIB="${SCRIPT_DIR}/../../resources/bin/${LIB_NAME}"
  SRC_PATCH="${SCRIPT_DIR}/../../scripts/patch_xray_rust.py"
else
  echo "Не найден бинарник ${BIN_NAME}. Распакуйте архив релиза или выполните cargo build --release."
  exit 1
fi

if [ ! -f "${SRC_LIB}" ]; then
  echo "Не найдена библиотека ${SRC_LIB}."
  exit 1
fi

echo "Установка ${APP_NAME} в ${INSTALL_DIR}..."
install -d -m 755 "${INSTALL_DIR}/resources/bin" "${INSTALL_DIR}/scripts"
install -m 755 "${SRC_BIN}" "${INSTALL_DIR}/${BIN_NAME}"
install -m 755 "${SRC_LIB}" "${INSTALL_DIR}/resources/bin/${LIB_NAME}"
install -m 755 "${SRC_LIB}" "${SYS_LIB_DIR}/${LIB_NAME}"

if [ -f "${SRC_PATCH}" ]; then
  install -m 755 "${SRC_PATCH}" "${INSTALL_DIR}/scripts/patch_xray_rust.py"
fi

echo "${SYS_LIB_DIR}" > "${LD_CONF}"
if command -v ldconfig >/dev/null 2>&1; then
  ldconfig
fi

ln -sf "${INSTALL_DIR}/${BIN_NAME}" "${BIN_LINK}"

if command -v setcap >/dev/null 2>&1; then
  setcap 'cap_net_bind_service,cap_net_admin=eip' "${INSTALL_DIR}/${BIN_NAME}" || {
    echo "Предупреждение: не удалось выдать capabilities ${BIN_NAME}. Режим TUN потребует sudo."
  }
fi

cat > "${DESKTOP_FILE}" <<EOF
[Desktop Entry]
Name=${APP_NAME}
Comment=100% Rust VPN client (Slint + embedded xray-core-rs)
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
