#!/usr/bin/env bash
# Inlet 状态备份：打包配置与 .nodb（证书 PEM 是派生物，无需备份）。
# 用法：sudo ./backup.sh [输出目录]
set -euo pipefail

OUT_DIR="${1:-/var/backups/inlet}"
CONF_DIR="${INLET_CONF_DIR:-/opt/inlet}"
DATA_DB="${INLET_DB:-/var/lib/inlet/inlet.nodb}"
KEEP=14

mkdir -p "$OUT_DIR"
STAMP="$(date +%Y%m%d-%H%M%S)"
TARGET="$OUT_DIR/inlet-$STAMP.tar.gz"

# 只打包真源：全局配置、站点片段、状态库。
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/conf.d"
cp "$CONF_DIR/inlet.toml" "$TMP/inlet.toml"
if compgen -G "$CONF_DIR/conf.d/*.toml" > /dev/null; then
  cp "$CONF_DIR"/conf.d/*.toml "$TMP/conf.d/"
fi
cp "$DATA_DB" "$TMP/inlet.nodb"

tar -czf "$TARGET" -C "$TMP" .
chmod 600 "$TARGET"
echo "已备份: $TARGET"

# 只保留最近 N 份。
ls -1t "$OUT_DIR"/inlet-*.tar.gz 2>/dev/null | tail -n +$((KEEP + 1)) | xargs -r rm -f
