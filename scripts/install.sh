#!/usr/bin/env sh
set -eu

PREFIX="${PREFIX:-/usr/local/bin}"
CONFIG_DIR="${CONFIG_DIR:-/etc/zerossl-ip-renewer}"
STATE_DIR="${STATE_DIR:-/var/lib/zerossl-ip-renewer}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
SOURCE_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"

set_ini_value() {
  section="$1"
  key="$2"
  value="$3"
  file="$4"
  python3 - "$section" "$key" "$value" "$file" <<'PY'
import configparser
import sys

section, key, value, path = sys.argv[1:5]
parser = configparser.ConfigParser()
parser.read(path)
if not parser.has_section(section):
    parser.add_section(section)
parser.set(section, key, value)
with open(path, "w", encoding="utf-8") as handle:
    parser.write(handle)
PY
}

install -d "$PREFIX" "$CONFIG_DIR" "$STATE_DIR"
install -m 0755 "$SOURCE_DIR/src/zerossl_ip_renewer.py" "$PREFIX/zerossl-ip-renewer"

if [ ! -f "$CONFIG_DIR/config.ini" ]; then
  install -m 0600 "$SOURCE_DIR/config.example.ini" "$CONFIG_DIR/config.ini"

  if [ -n "${ZEROSSL_API_KEY:-}" ]; then
    set_ini_value zerossl api_key "$ZEROSSL_API_KEY" "$CONFIG_DIR/config.ini"
  fi
  if [ -n "${IP_ADDRESS:-}" ]; then
    set_ini_value certificate ip_address "$IP_ADDRESS" "$CONFIG_DIR/config.ini"
  fi
  if [ -n "${VALIDATION_MODE:-}" ]; then
    set_ini_value validation mode "$VALIDATION_MODE" "$CONFIG_DIR/config.ini"
  fi
  if [ -n "${WEBROOT:-}" ]; then
    set_ini_value validation webroot "$WEBROOT" "$CONFIG_DIR/config.ini"
  fi
  if [ -n "${OUTPUT_DIR:-}" ]; then
    set_ini_value certificate output_dir "$OUTPUT_DIR" "$CONFIG_DIR/config.ini"
  fi
  if [ -n "${POST_ISSUE_COMMAND:-}" ]; then
    set_ini_value deploy post_issue_command "$POST_ISSUE_COMMAND" "$CONFIG_DIR/config.ini"
  fi
  if [ -n "${BAOTA_ENABLED:-}" ]; then
    set_ini_value baota enabled "$BAOTA_ENABLED" "$CONFIG_DIR/config.ini"
  fi
  if [ -n "${BAOTA_SITE:-}" ]; then
    set_ini_value baota site_name "$BAOTA_SITE" "$CONFIG_DIR/config.ini"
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
