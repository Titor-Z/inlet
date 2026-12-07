#!/usr/bin/env bash
# 流式转发冒烟测试：确认大响应不会被整体缓冲进内存。
# 用法：./scripts/stream-smoke.sh [inlet 二进制路径]
set -euo pipefail

BIN="${1:-./target/release/inlet}"
# 脚本会切换工作目录，这里先转成绝对路径。
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"
WORK="$(mktemp -d)"
HTTP_PORT=19220
UP_PORT=19221
UPSTREAM_PID=""
INLET_PID=""
SAMPLER_PID=""

cleanup() {
  [ -n "$SAMPLER_PID" ] && kill "$SAMPLER_PID" 2>/dev/null || true
  [ -n "$INLET_PID" ] && kill "$INLET_PID" 2>/dev/null || true
  [ -n "$UPSTREAM_PID" ] && kill "$UPSTREAM_PID" 2>/dev/null || true
  wait 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

echo "== 准备 300MB 测试文件 =="
dd if=/dev/zero of="$WORK/big.bin" bs=1m count=300 2>/dev/null

cat > "$WORK/up.py" <<'PY'
import os, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

BIG = os.path.abspath("big.bin")

class Handler(BaseHTTPRequestHandler):
    """带长度的大文件与 chunked 流两种响应。"""
    def do_GET(self):
        if self.path.startswith("/chunked"):
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.end_headers()
            for _ in range(300):
                self.wfile.write(b"\0" * (1024 * 1024))
            return
        if self.path.startswith("/text"):
            body = b"hello " * 400
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        size = os.path.getsize(BIG)
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(size))
        self.end_headers()
        with open(BIG, "rb") as f:
            for chunk in iter(lambda: f.read(256 * 1024), b""):
                self.wfile.write(chunk)

    def log_message(self, *args):
        pass

HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
PY

mkdir -p "$WORK/conf.d"
cat > "$WORK/inlet.toml" <<EOF
version = 1
[service]
data_dir = "./.inlet-data"
log = "warn"
[ports]
http = $HTTP_PORT
https = 19520
[admin]
enabled = false
listen = "127.0.0.1:19920"
allow_first_setup = true
require_https = false
trusted_proxies = ["127.0.0.1/32"]
[state]
db = "./inlet.nodb"
[lets_encrypt]
enabled = false
email = ""
mode = "staging"
certs_dir = "./certs"
accounts_dir = "./acme"
renew_before_days = 30
[defaults]
connect_timeout_secs = 5
upstream_timeout_secs = 60
max_body_mb = 10
websocket = true
gzip = "auto"
forward_headers = true
redirect_http_to_https = false
EOF

cat > "$WORK/conf.d/10-big.toml" <<'EOF'
[[site]]
name = "big"
enabled = true
[site.match]
host = "big.test"
[site.to]
url = "http://127.0.0.1:19221"
[site.https]
mode = "off"
redirect_http = false
EOF

cd "$WORK"
python3 up.py "$UP_PORT" &
UPSTREAM_PID=$!
disown "$UPSTREAM_PID" 2>/dev/null || true
"$BIN" serve -c inlet.toml > serve.log 2>&1 &
INLET_PID=$!
disown "$INLET_PID" 2>/dev/null || true
sleep 3

( while kill -0 "$INLET_PID" 2>/dev/null; do ps -o rss= -p "$INLET_PID" 2>/dev/null || true; sleep 0.2; done > rss.log ) &
SAMPLER_PID=$!
disown "$SAMPLER_PID" 2>/dev/null || true

echo "== 下载 300MB（Content-Length） =="
curl -s -o /dev/null -w 'status=%{http_code} bytes=%{size_download}\n' -H 'Host: big.test' "http://127.0.0.1:$HTTP_PORT/"
echo "== 下载 300MB（chunked） =="
curl -s -o /dev/null -w 'status=%{http_code} bytes=%{size_download}\n' -H 'Host: big.test' "http://127.0.0.1:$HTTP_PORT/chunked"

kill "$SAMPLER_PID" 2>/dev/null || true
SAMPLER_PID=""
PEAK_KB="$(sort -n rss.log | tail -1)"
echo "== 内存峰值: ${PEAK_KB} KB =="
# 300MB 的响应若被整体缓冲，RSS 至少会到 300000 KB；这里要求远低于该值。
if [ "${PEAK_KB:-0}" -gt 150000 ]; then
  echo "失败：内存峰值过高，响应疑似被整体缓冲"
  exit 1
fi

echo "== 文本响应仍应 gzip =="
curl -s -H 'Host: big.test' -H 'Accept-Encoding: gzip' -o /dev/null -D - \
  "http://127.0.0.1:$HTTP_PORT/text" | grep -qi 'content-encoding: gzip'
echo "通过"
