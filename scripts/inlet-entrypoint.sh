#!/bin/sh
# Inlet 容器入口脚本：决定运行配置路径，并在文件缺失时从只读模板补齐默认配置。
# 职责：
# 1. 非默认子命令（--version、check、init-admin 等）原样透传给二进制，不改变 CLI 行为；
# 2. 默认 serve：若宿主机挂了 /opt/inlet/inlet.toml 则用挂载配置，否则使用数据卷内配置；
# 3. 数据卷内配置缺失时从镜像只读模板复制，不覆盖已有的状态库、证书与站点片段。
set -eu

# 默认数据目录（Dockerfile 中 VOLUME 声明），承载状态、证书与运行配置。
DATA_DIR="/var/lib/inlet"
# 可选的宿主机配置挂载点，挂载后由使用者直接编辑维护。
MOUNT_CONFIG="/opt/inlet"
# 镜像内置的只读默认配置模板目录。
TEMPLATE_DIR="/usr/share/inlet/defaults"

# 非默认子命令或带额外参数时直接交给二进制处理。
if [ "$#" -gt 1 ] || { [ "$#" -eq 1 ] && [ "$1" != "serve" ]; }; then
  exec inlet "$@"
fi

# 选择主配置路径：宿主挂载优先，其次数据卷。
if [ -f "$MOUNT_CONFIG/inlet.toml" ]; then
  CONFIG_PATH="$MOUNT_CONFIG/inlet.toml"
elif [ -e "$MOUNT_CONFIG" ]; then
  # 挂载了配置目录但缺少 inlet.toml：明确报错，不静默改用卷内配置。
  echo "错误: 已挂载 $MOUNT_CONFIG，但目录内缺少 inlet.toml；请补齐文件，或移除该挂载以使用数据卷内配置。" >&2
  exit 1
else
  CONFIG_PATH="$DATA_DIR/inlet.toml"
  # 数据卷必须对容器内非 root 用户可写。
  if [ ! -w "$DATA_DIR" ]; then
    echo "错误: 数据目录 $DATA_DIR 不可写；请检查挂载卷的属主是否为容器内用户 inlet。" >&2
    exit 1
  fi
  # 确保子目录存在（状态库、证书派生文件、ACME 账号各自落点）。
  mkdir -p "$DATA_DIR/conf.d" "$DATA_DIR/certs" "$DATA_DIR/acme"
  # 首次启动或旧卷缺少主配置时，从只读模板补齐，不覆盖已有文件。
  if [ ! -f "$CONFIG_PATH" ]; then
    cp "$TEMPLATE_DIR/inlet.toml" "$CONFIG_PATH"
  fi
  # 仅在 conf.d 中没有任何 toml 站点时放入默认兜底站点。
  if ! find "$DATA_DIR/conf.d" -maxdepth 1 -type f -name '*.toml' | grep -q .; then
    cp "$TEMPLATE_DIR/conf.d/00-default.toml" "$DATA_DIR/conf.d/00-default.toml"
  fi
fi

# 以 PID 1 运行二进制，保证信号能直接送达进程。
exec inlet serve -c "$CONFIG_PATH"
