#!/usr/bin/env bash
# Inlet 镜像本地构建脚本：构建结果直接留在本地 docker images，不产出归档、不自动推送。
# 单平台（默认）用 docker build，能直接复用本地已有的基础镜像；多平台走 buildx。
set -euo pipefail

cd "$(dirname "$0")/.."

TAG="inlet"
VERSION="$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)"
PLATFORMS="linux/amd64"
PUSH_TARGET=""

usage() {
  cat <<'EOF'
用法: scripts/build-image.sh [选项]

  -v, --version <ver>    镜像版本标签（默认取 Cargo.toml 的 version）
  -t, --tag <name>       镜像名（默认 inlet）
  -p, --platforms <list> 平台列表，逗号分隔（默认 linux/amd64；多平台时每架构加 -<arch> 后缀分别装入）
      --push <repo>      额外推送到指定仓库（如 registry.example.com/ns/inlet），默认只装本地
  -h, --help             显示本帮助
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    -v|--version) VERSION="$2"; shift 2 ;;
    -t|--tag) TAG="$2"; shift 2 ;;
    -p|--platforms) PLATFORMS="$2"; shift 2 ;;
    --push) PUSH_TARGET="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; usage >&2; exit 1 ;;
  esac
done

[ -n "$VERSION" ] || { echo "版本号为空：检查 Cargo.toml" >&2; exit 1; }
[ -n "$PLATFORMS" ] || { echo "平台列表为空" >&2; exit 1; }

IFS=',' read -ra PLATFORM_LIST <<< "$PLATFORMS"

# 单平台：docker build 直接用本地镜像层，无需 buildx builder。
# --network host 用于访问 git 依赖（Cargo.lock 里的 git 源），容器内网络常受限。
if [ "${#PLATFORM_LIST[@]}" -eq 1 ]; then
  echo "构建 ${PLATFORM_LIST[0]} -> 本地镜像 ${TAG}:${VERSION} / ${TAG}:latest"
  docker build --network host -t "${TAG}:${VERSION}" -t "${TAG}:latest" \
    $( [ "${PLATFORM_LIST[0]}" = "linux/amd64" ] || echo "--platform ${PLATFORM_LIST[0]}" ) .
else
  docker buildx version >/dev/null 2>&1 || { echo "缺少 docker buildx，多平台构建需要 buildx 插件" >&2; exit 1; }
  # 多平台需要 docker-container 驱动的 builder，不存在则创建。
  if ! docker buildx inspect inlet-builder >/dev/null 2>&1; then
    echo "创建 builder: inlet-builder"
    docker buildx create --driver docker-container --name inlet-builder --use >/dev/null
  else
    docker buildx use inlet-builder >/dev/null
  fi
  # 多平台逐个构建装入本地：docker load 不支持一次装入多架构。
  for platform in "${PLATFORM_LIST[@]}"; do
    arch="${platform##*/}"
    echo "构建 $platform -> 本地镜像 ${TAG}:${VERSION}-${arch} / ${TAG}:${arch}"
    docker buildx build --platform "$platform" \
      -t "${TAG}:${VERSION}-${arch}" -t "${TAG}:${arch}" --load .
  done
fi

# 推送是显式动作，与装本地互不替代。
if [ -n "$PUSH_TARGET" ]; then
  echo "构建 ${PLATFORMS} 并推送 ${PUSH_TARGET}"
  docker buildx build --platform "$PLATFORMS" \
    -t "${PUSH_TARGET}:${VERSION}" -t "${PUSH_TARGET}:latest" \
    --push .
fi

docker images --format '{{.Repository}}:{{.Tag}}\t{{.Size}}' | grep -E "^${TAG}:" || true
