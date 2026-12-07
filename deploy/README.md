# Inlet 部署说明

Inlet 是单文件反向代理：一个二进制 + 一份配置 + 一个状态库就能跑。

- 程序与配置：`/opt/inlet`
- 运行数据：`/var/lib/inlet`（状态库 `inlet.nodb`、证书派生文件）
- 备份：`/var/backups/inlet`

## 1. 准备

```bash
sudo useradd --system --home /opt/inlet --shell /usr/sbin/nologin inlet
sudo mkdir -p /opt/inlet /var/lib/inlet /var/backups/inlet
```

上传以下内容到 `/opt/inlet`：

```
inlet            # 二进制（cargo build --release 产物）
inlet.toml       # 全局配置
conf.d/          # 站点片段，一个站点一个文件
deploy/          # 本目录（service 与备份脚本）
```

权限：

```bash
sudo chown -R inlet:inlet /opt/inlet /var/lib/inlet /var/backups/inlet
sudo chmod +x /opt/inlet/inlet /opt/inlet/deploy/backup.sh
```

## 2. 配置要点

`inlet.toml` 里至少确认这几项：

```toml
[ports]
http = 80
https = 443

[admin]
listen = "127.0.0.1:81"   # 面板不直接暴露公网

[state]
db = "/var/lib/inlet/inlet.nodb"

[lets_encrypt]
enabled = true
email = "你的真实邮箱"
mode = "production"        # 首次测试可先用 staging
certs_dir = "/var/lib/inlet/certs"
accounts_dir = "/var/lib/inlet/acme"
```

改完先做一次全量校验（不写任何文件）：

```bash
/opt/inlet/inlet check -c /opt/inlet/inlet.toml
```

## 3. 安装服务

```bash
sudo cp /opt/inlet/deploy/inlet.service /etc/systemd/system/inlet.service
sudo systemctl daemon-reload
sudo systemctl enable --now inlet
sudo journalctl -u inlet -f
```

正常应看到三行监听日志：HTTP、HTTPS、管理面板。

## 4. 防火墙

```bash
# 只放行业务端口
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
```

面板端口 `81` 不要对公网开放。要远程使用面板，推荐建一个 HTTPS 站点反代到面板：

```toml
[[site]]
name = "panel"
enabled = true

[site.match]
host = "panel.example.com"

[site.to]
url = "http://127.0.0.1:81"

[site.https]
mode = "acme"
redirect_http = true
```

## 5. 首次使用

1. 浏览器访问面板（直连 `http://服务器:81` 或上面的 HTTPS 站点）。
2. 初始化管理员账号；之后把 `[admin] allow_first_setup` 改为 `false`。
3. 「站点」页新建站点：填域名、协议、上游（如 `127.0.0.1:3000`）、证书。
4. 「证书」页可「申请证书」：单个域名走 HTTP-01，要求域名已解析到本机且公网 80 可达。

## 6. 备份

```bash
sudo /opt/inlet/deploy/backup.sh
```

建议 cron 每日执行：

```
15 3 * * * root /opt/inlet/deploy/backup.sh >> /var/log/inlet-backup.log 2>&1
```

备份内容只有三样：`inlet.toml`、`conf.d/*.toml`、`inlet.nodb`。

**证书 PEM 是派生物**：从 `.nodb` 自动生成，丢失后无需恢复。禁止反向把磁盘 PEM 写回 `.nodb`（唯一的人为入口是 `inlet import-cert` 与面板上传）。

## 7. 升级与回滚

```bash
sudo systemctl stop inlet
sudo cp /opt/inlet/inlet /opt/inlet/inlet.prev   # 回滚用
sudo cp ./new-inlet /opt/inlet/inlet
sudo chown inlet:inlet /opt/inlet/inlet
sudo systemctl start inlet
```

回滚：

```bash
sudo systemctl stop inlet
sudo mv /opt/inlet/inlet.prev /opt/inlet/inlet
sudo systemctl start inlet
```

站点配置每次面板写入都会留 `conf.d/*.toml.bak`，可直接还原。

## 8. 常见故障

| 现象 | 原因与处理 |
|---|---|
| 启动即退出，日志有「监听失败」 | 端口被占用或特权端口未授权；检查 `ss -lntp`，或确认 service 里有 `CAP_NET_BIND_SERVICE` |
| 面板能开、站点 404 | 站点未匹配：检查 `host` 与请求 Host 是否一致；`*` 兜底站点已被精确域名优先规则覆盖 |
| 证书一直不签发 | 域名未解析到本机、公网 80 不可达、邮箱无效；先切 `mode = "staging"` 验证链路 |
| 日志报「证书尚未签发，跳过 SNI 绑定」 | 正常中间态：签发成功后自动热加载，无需重启 |
| 大文件/克隆很慢且内存上涨 | 确认使用的是支持流式转发的版本；`./scripts/stream-smoke.sh` 可自检 |
| 面板登录后被踢 | 会话存于 `.nodb`；恢复备份或重启后需重新登录 |
