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
    && mkdir -p /opt/inlet/conf.d /var/lib/inlet/certs /var/lib/inlet/acme \
    && chown -R inlet:inlet /var/lib/inlet /opt/inlet

COPY --from=build /app/target/release/inlet /usr/local/bin/inlet

# 默认配置内置在镜像里：不挂任何配置也能起（数据落在 /var/lib/inlet）。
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
      > /opt/inlet/inlet.toml \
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
      > /opt/inlet/conf.d/00-default.toml \
    && chown -R inlet:inlet /opt/inlet

USER inlet
WORKDIR /opt/inlet
# 80/443 为业务端口，81 为管理面板。
EXPOSE 80 443 81
VOLUME ["/var/lib/inlet"]
ENTRYPOINT ["/usr/local/bin/inlet"]
CMD ["serve", "-c", "/opt/inlet/inlet.toml"]
