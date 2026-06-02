#!/usr/bin/env sh
set -eu

PREFIX="${PREFIX:-/usr/local/bin}"
CONFIG_DIR="${CONFIG_DIR:-/etc/zerossl-ip-renewer}"
STATE_DIR="${STATE_DIR:-/var/lib/zerossl-ip-renewer}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
SOURCE_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"

install -d "$PREFIX" "$CONFIG_DIR" "$STATE_DIR"
install -m 0755 "$SOURCE_DIR/src/zerossl_ip_renewer.py" "$PREFIX/zerossl-ip-renewer"

if [ ! -f "$CONFIG_DIR/config.ini" ]; then
  install -m 0600 "$SOURCE_DIR/config.example.ini" "$CONFIG_DIR/config.ini"

  if [ -n "${ZEROSSL_API_KEY:-}" ]; then
    sed -i "s/^api_key =.*/api_key = ${ZEROSSL_API_KEY}/" "$CONFIG_DIR/config.ini"
  fi
  if [ -n "${IP_ADDRESS:-}" ]; then
    sed -i "s/^ip_address =.*/ip_address = ${IP_ADDRESS}/" "$CONFIG_DIR/config.ini"
  fi
  if [ -n "${VALIDATION_MODE:-}" ]; then
    sed -i "s/^mode =.*/mode = ${VALIDATION_MODE}/" "$CONFIG_DIR/config.ini"
  fi
  if [ -n "${WEBROOT:-}" ]; then
    sed -i "s|^webroot =.*|webroot = ${WEBROOT}|" "$CONFIG_DIR/config.ini"
  fi
  if [ -n "${OUTPUT_DIR:-}" ]; then
    sed -i "s|^output_dir =.*|output_dir = ${OUTPUT_DIR}|" "$CONFIG_DIR/config.ini"
  fi
  if [ -n "${POST_ISSUE_COMMAND:-}" ]; then
    sed -i "s|^post_issue_command =.*|post_issue_command = ${POST_ISSUE_COMMAND}|" "$CONFIG_DIR/config.ini"
  fi
else
  echo "Keeping existing config: $CONFIG_DIR/config.ini"
fi

if command -v systemctl >/dev/null 2>&1; then
  install -m 0644 "$SOURCE_DIR/systemd/zerossl-ip-renewer.service" "$SYSTEMD_DIR/zerossl-ip-renewer.service"
  install -m 0644 "$SOURCE_DIR/systemd/zerossl-ip-renewer.timer" "$SYSTEMD_DIR/zerossl-ip-renewer.timer"
  systemctl daemon-reload
  systemctl enable --now zerossl-ip-renewer.timer
fi

echo "Installed zerossl-ip-renewer"
echo "Config: $CONFIG_DIR/config.ini"
echo "Run: zerossl-ip-renewer --config $CONFIG_DIR/config.ini renew --force"
