# Inlet 容器镜像：构建期编译前端与 Rust，运行期只保留二进制与 Alpine 最小系统。
# 用法见 deploy/README.md 的「Docker 部署」章节。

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
COPY deploy/docker/inlet.toml /opt/inlet/inlet.toml
COPY deploy/docker/conf.d/ /opt/inlet/conf.d/
RUN chown -R inlet:inlet /opt/inlet

USER inlet
WORKDIR /opt/inlet
# 80/443 为业务端口，81 为管理面板。
EXPOSE 80 443 81
VOLUME ["/var/lib/inlet"]
ENTRYPOINT ["/usr/local/bin/inlet"]
CMD ["serve", "-c", "/opt/inlet/inlet.toml"]
