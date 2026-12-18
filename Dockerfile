# Inlet 容器镜像：构建期编译前端与 Rust，运行期只保留二进制与 Alpine 最小系统。
# 本地构建用 scripts/build-image.sh（多平台），单架构也可直接 docker build。

# 1) 前端构建（Vite + Svelte，产物由 rust-embed 内嵌进二进制）
FROM oven/bun:1-alpine AS web
WORKDIR /app/web
COPY web/package.json web/bun.lock ./
RUN bun install --frozen-lockfile
COPY web/ ./
RUN bun run build

# 2) Rust 构建（musl 静态链接，产物可直接跑在 alpine 上）
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev make perl git
WORKDIR /app
COPY Cargo.toml Cargo.lock build.rs ./
COPY src ./src
COPY --from=web /app/web/dist ./web/dist
RUN cargo build --release --locked

# 3) 运行镜像
FROM alpine:3.22
RUN apk add --no-cache ca-certificates tzdata \
    && adduser -D -H -h /var/lib/inlet inlet \
    && mkdir -p /usr/share/inlet/defaults/conf.d /var/lib/inlet/certs /var/lib/inlet/acme \
    && chown -R inlet:inlet /var/lib/inlet

COPY --from=build /app/target/release/inlet /usr/local/bin/inlet
COPY scripts/inlet-entrypoint.sh /usr/local/bin/inlet-entrypoint
RUN chmod 755 /usr/local/bin/inlet-entrypoint

# 默认配置放在模板目录：由入口脚本在首次启动时复制到数据卷 /var/lib/inlet，
# 随卷持久化；宿主机挂载 /opt/inlet/inlet.toml 时改用挂载配置。
RUN printf '%s\n' \
      'version = 1' \
      '' \
      '[service]' \
      'data_dir = "/var/lib/inlet"' \
      'log = "info"' \
      '' \
      '[ports]' \
      'http = 80' \
      'https = 443' \
      '' \
      '[admin]' \
      'enabled = true' \
      'listen = "0.0.0.0:81"' \
      'allow_first_setup = true' \
      'require_https = false' \
      'trusted_proxies = ["172.16.0.0/12", "10.0.0.0/8", "192.168.0.0/16"]' \
      'login_max_attempts = 5' \
      'login_window_secs = 600' \
      'login_lock_secs = 900' \
      '' \
      '[state]' \
      'db = "/var/lib/inlet/inlet.nodb"' \
      '' \
      '[lets_encrypt]' \
      'enabled = false' \
      'email = ""' \
      'mode = "production"' \
      'certs_dir = "/var/lib/inlet/certs"' \
      'accounts_dir = "/var/lib/inlet/acme"' \
      'renew_before_days = 30' \
      '' \
      '[defaults]' \
      'connect_timeout_secs = 5' \
      'upstream_timeout_secs = 30' \
      'max_body_mb = 10' \
      'websocket = true' \
      'gzip = "auto"' \
      'forward_headers = true' \
      'redirect_http_to_https = false' \
      '' \
      '[observability]' \
      'capture_body = false' \
      'memory_events = 5000' \
      'suspicious_404_window_secs = 60' \
      'suspicious_404_threshold = 20' \
      'retention_days = 30' \
      'max_file_mb = 100' \
      '' \
      '[security]' \
      'ip_whitelist = []' \
      'ip_blacklist = []' \
      'auto_ban_secs = 0' \
      > /usr/share/inlet/defaults/inlet.toml \
    && printf '%s\n' \
      '[[site]]' \
      'name = "default"' \
      'enabled = true' \
      '' \
      '[site.match]' \
      '# 兜底站点：先显示 Inlet 内置页，接入业务时改成自己的域名与上游。' \
      'host_wildcard = "*"' \
      'path_prefix = "/"' \
      '' \
      '[site.to]' \
      'url = "builtin:default"' \
      '' \
      '[site.https]' \
      'mode = "off"' \
      'redirect_http = false' \
      '' \
      '[site.options]' \
      'websocket = true' \
      'gzip = "auto"' \
      'forward_headers = true' \
      > /usr/share/inlet/defaults/conf.d/00-default.toml \
    && chown -R inlet:inlet /usr/share/inlet/defaults

USER inlet
WORKDIR /var/lib/inlet
# 80/443 为业务端口，81 为管理面板。
EXPOSE 80 443 81
# 数据卷同时承载状态库、证书、ACME 账号与运行配置（inlet.toml + conf.d）。
VOLUME ["/var/lib/inlet"]
ENTRYPOINT ["/usr/local/bin/inlet-entrypoint"]
CMD ["serve"]
