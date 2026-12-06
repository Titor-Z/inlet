use anyhow::{anyhow, Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

/// 运行时完整配置（主配置 + 站点片段合并后的结果）。
#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    /// 主配置。
    pub main: MainConfig,
    /// 合并后的站点列表（按 conf.d 文件名顺序）。
    pub sites: Vec<SiteConfig>,
    /// 主配置文件所在目录（用于解析 conf.d）。
    pub base_dir: PathBuf,
}

impl RuntimeConfig {
    /// 服务配置便捷访问。
    pub fn service(&self) -> &ServiceConfig {
        &self.main.service
    }
    /// 端口配置便捷访问。
    pub fn ports(&self) -> &PortsConfig {
        &self.main.ports
    }
    /// 管理面板配置便捷访问。
    pub fn admin(&self) -> &AdminConfig {
        &self.main.admin
    }
}

/// 主配置（inlet.toml）。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct MainConfig {
    /// 配置版本号。
    pub version: u32,
    /// 服务配置。
    pub service: ServiceConfig,
    /// 监听端口配置。
    pub ports: PortsConfig,
    /// 管理面板配置。
    pub admin: AdminConfig,
    /// 状态存储配置（nosqlite .nodb）。
    pub state: StateConfig,
    /// Let's Encrypt 配置。
    pub lets_encrypt: LetsEncryptConfig,
    /// 默认代理行为。
    pub defaults: DefaultsConfig,
}

/// 服务配置。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ServiceConfig {
    /// 数据目录（证书/状态/临时文件等）。
    pub data_dir: String,
    /// 日志级别。
    pub log: String,
}

/// 端口配置。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PortsConfig {
    /// HTTP 监听端口。
    pub http: u16,
    /// HTTPS 监听端口。
    pub https: u16,
    /// 管理面板监听端口。
    pub admin: u16,
}

/// 管理面板配置。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AdminConfig {
    /// 是否启用管理面板。
    pub enabled: bool,
    /// 管理面板监听地址。
    pub listen: String,
    /// 是否允许首次初始化管理员。
    pub allow_first_setup: bool,
    /// 对外访问时是否强制 HTTPS（基于受信代理头判断）。
    pub require_https: bool,
    /// 受信代理 CIDR/地址列表（用于信任 X-Forwarded-*）。
    pub trusted_proxies: Vec<String>,
}

/// 状态存储配置。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct StateConfig {
    /// nosqlite/nodblite 数据库文件路径（必须是 .nodb）。
    pub db: String,
}

/// Let's Encrypt 配置。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LetsEncryptConfig {
    /// 是否启用 ACME。
    pub enabled: bool,
    /// ACME 账号邮箱。
    pub email: String,
    /// 环境模式：production/staging。
    pub mode: String,
    /// 证书目录。
    pub certs_dir: String,
    /// ACME 账号目录。
    pub accounts_dir: String,
    /// 提前续期天数。
    pub renew_before_days: u32,
}

/// 默认代理行为配置。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DefaultsConfig {
    /// 连接上游超时（秒）。
    pub connect_timeout_secs: u64,
    /// 上游响应超时（秒）。
    pub upstream_timeout_secs: u64,
    /// 最大请求体（MB，0 表示不限制）。
    pub max_body_mb: u64,
    /// 是否默认启用 WebSocket 透传。
    pub websocket: bool,
    /// gzip 策略：off/on/auto。
    pub gzip: String,
    /// 是否默认透传转发头。
    pub forward_headers: bool,
    /// 是否默认将 HTTP 跳转到 HTTPS。
    pub redirect_http_to_https: bool,
}

/// 站点片段文件结构（conf.d/*.toml）。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SiteFile {
    /// 站点列表（一个文件可包含多个 site）。
    #[serde(default)]
    pub site: Vec<SiteConfig>,
}

/// 单个站点配置。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SiteConfig {
    /// 站点唯一名称。
    pub name: String,
    /// 是否启用。
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// 匹配规则。
    #[serde(rename = "match")]
    pub match_rule: MatchConfig,
    /// 上游配置（v0.1 单上游）。
    pub to: UpstreamConfig,
    /// HTTPS 配置。
    pub https: SiteHttpsConfig,
    /// 站点行为选项。
    #[serde(default)]
    pub options: SiteOptionsConfig,
    /// 头处理配置。
    #[serde(default)]
    pub headers: SiteHeadersConfig,
}

/// 站点匹配规则（显式字段）。
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct MatchConfig {
    /// 精确主机名。
    pub host: Option<String>,
    /// 通配符主机名（如 *.example.com）。
    pub host_wildcard: Option<String>,
    /// 主机名正则。
    pub host_regex: Option<String>,
    /// 路径前缀。
    pub path_prefix: Option<String>,
    /// 路径通配符。
    pub path_wildcard: Option<String>,
    /// 路径正则。
    pub path_regex: Option<String>,
}

/// 上游配置。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct UpstreamConfig {
    /// 上游 URL（如 http://127.0.0.1:3000）；内置默认页可用 "builtin:default"。
    pub url: String,
}

/// 站点 HTTPS 配置。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SiteHttpsConfig {
    /// 模式：acme/manual/off。
    pub mode: String,
    /// 手动证书名称（对应 .nodb 中的证书记录；mode=manual 时必填）。
    pub cert_name: Option<String>,
    /// 是否将 HTTP 跳转到 HTTPS。
    #[serde(default)]
    pub redirect_http: bool,
}

/// 站点行为选项。
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct SiteOptionsConfig {
    /// WebSocket 开关（None 表示继承 defaults）。
    pub websocket: Option<bool>,
    /// gzip 策略（off/on/auto；None 表示继承 defaults）。
    pub gzip: Option<String>,
    /// 是否透传转发头（None 表示继承 defaults）。
    pub forward_headers: Option<bool>,
}

/// 站点头处理配置。
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct SiteHeadersConfig {
    /// 转发给上游时追加/覆盖的头。
    #[serde(default)]
    pub add_to_request: std::collections::BTreeMap<String, String>,
    /// 转发给上游时移除的头。
    #[serde(default)]
    pub remove_from_request: Vec<String>,
    /// 返回给客户端时追加/覆盖的头。
    #[serde(default)]
    pub add_to_response: std::collections::BTreeMap<String, String>,
    /// 返回给客户端时移除的头。
    #[serde(default)]
    pub remove_from_response: Vec<String>,
}

/// 默认 true 辅助函数（serde 默认值）。
fn default_true() -> bool {
    true
}

impl RuntimeConfig {
    /// 获取 HTTP 监听地址。
    pub fn http_addr(&self) -> SocketAddr {
        SocketAddr::from(([0, 0, 0, 0], self.main.ports.http))
    }
    /// 获取 HTTPS 监听地址。
    pub fn https_addr(&self) -> SocketAddr {
        SocketAddr::from(([0, 0, 0, 0], self.main.ports.https))
    }
}

/// 加载并校验运行配置（主配置 + conf.d 片段）。
pub fn load(path: &Path) -> Result<RuntimeConfig> {
    // 读取主配置文件。
    let raw = fs::read_to_string(path).with_context(|| format!("读取配置文件失败: {}", path.display()))?;
    // 解析主配置 TOML。
    let main: MainConfig = toml::from_str(&raw).with_context(|| "解析 inlet.toml 失败")?;
    // 校验主配置。
    validate_main(&main)?;
    // 解析 conf.d 目录下的站点片段。
    let base_dir = path
        .parent()
        .map(|p| {
            if p.as_os_str().is_empty() {
                PathBuf::from(".")
            } else {
                p.to_path_buf()
            }
        })
        .unwrap_or_else(|| PathBuf::from("."));
    let sites = load_site_fragments(&base_dir.join("conf.d"))?;
    // 校验站点配置。
    validate_sites(&sites)?;
    Ok(RuntimeConfig {
        main,
        sites,
        base_dir,
    })
}

/// 校验主配置。
fn validate_main(main: &MainConfig) -> Result<()> {
    // 版本号检查。
    if main.version != 1 {
        return Err(anyhow!("不支持的配置版本: {}（当前仅支持 1）", main.version));
    }
    // 日志级别检查。
    let allowed_logs = ["off", "error", "warn", "info", "debug", "trace"];
    if !allowed_logs.contains(&main.service.log.as_str()) {
        return Err(anyhow!("service.log 不合法: {}", main.service.log));
    }
    // admin.listen 必须是合法 socket 地址。
    main.admin
        .listen
        .parse::<SocketAddr>()
        .with_context(|| "admin.listen 不是合法的监听地址（例如 0.0.0.0:88）")?;
    // state.db 必须是 .nodb 文件路径。
    if !main.state.db.to_lowercase().ends_with(".nodb") {
        return Err(anyhow!("state.db 必须是 .nodb 文件路径"));
    }
    // gzip 默认值检查。
    validate_gzip_mode(&main.defaults.gzip).with_context(|| "defaults.gzip 不合法")?;
    // lets_encrypt 模式检查。
    let acme_modes = ["production", "staging"];
    if !acme_modes.contains(&main.lets_encrypt.mode.as_str()) {
        return Err(anyhow!("lets_encrypt.mode 不合法: {}", main.lets_encrypt.mode));
    }
    Ok(())
}

/// 加载 conf.d 目录中的站点片段（按文件名排序）。
fn load_site_fragments(conf_d: &Path) -> Result<Vec<SiteConfig>> {
    // conf.d 不存在时视为空配置，便于首次启动。
    if !conf_d.exists() {
        return Ok(Vec::new());
    }
    // 收集并排序 .toml 文件。
    let mut files: Vec<PathBuf> = fs::read_dir(conf_d)
        .with_context(|| format!("读取 conf.d 失败: {}", conf_d.display()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("toml"))
        .collect();
    files.sort();

    // 逐个解析并合并站点。
    let mut sites = Vec::new();
    for file in files {
        let raw = fs::read_to_string(&file).with_context(|| format!("读取站点片段失败: {}", file.display()))?;
        let parsed: SiteFile = toml::from_str(&raw).with_context(|| format!("解析站点片段失败: {}", file.display()))?;
        for site in parsed.site {
            // 记录来源信息可后续扩展；当前先保留站点本身。
            sites.push(site);
        }
    }
    Ok(sites)
}

/// 校验站点配置集合。
fn validate_sites(sites: &[SiteConfig]) -> Result<()> {
    // 检查站点名称唯一。
    let mut names = HashSet::new();
    for site in sites {
        if !names.insert(site.name.clone()) {
            return Err(anyhow!("站点名称重复: {}", site.name));
        }
        validate_site(site).with_context(|| format!("站点配置不合法: {}", site.name))?;
    }
    Ok(())
}

/// 校验单个站点配置。
fn validate_site(site: &SiteConfig) -> Result<()> {
    // name 不能为空。
    if site.name.trim().is_empty() {
        return Err(anyhow!("site.name 不能为空"));
    }
    // host 规则必须且只能有一个。
    let host_count = [site.match_rule.host.is_some(), site.match_rule.host_wildcard.is_some(), site.match_rule.host_regex.is_some()]
        .into_iter()
        .filter(|v| *v)
        .count();
    if host_count != 1 {
        return Err(anyhow!("match.host / host_wildcard / host_regex 必须且只能填写一个"));
    }
    // path 规则最多一个；为空时默认前缀 "/"。
    let path_count = [site.match_rule.path_prefix.is_some(), site.match_rule.path_wildcard.is_some(), site.match_rule.path_regex.is_some()]
        .into_iter()
        .filter(|v| *v)
        .count();
    if path_count > 1 {
        return Err(anyhow!("match.path_prefix / path_wildcard / path_regex 最多填写一个"));
    }
    // 校验正则可编译。
    if let Some(re) = &site.match_rule.host_regex {
        Regex::new(re).with_context(|| "host_regex 不是合法正则")?;
    }
    if let Some(re) = &site.match_rule.path_regex {
        Regex::new(re).with_context(|| "path_regex 不是合法正则")?;
    }
    // 校验上游 URL（允许内置默认页）。
    if site.to.url.trim() != "builtin:default" {
        let upstream = site.to.url.parse::<hyper::Uri>().with_context(|| "site.to.url 不是合法 URL")?;
        let scheme = upstream.scheme_str().unwrap_or_default();
        if scheme != "http" && scheme != "https" {
            return Err(anyhow!("site.to.url 仅支持 http/https"));
        }
        if upstream.host().is_none() {
            return Err(anyhow!("site.to.url 缺少主机名"));
        }
    }
    // 校验 https 模式。
    let modes = ["acme", "manual", "off"];
    if !modes.contains(&site.https.mode.as_str()) {
        return Err(anyhow!("site.https.mode 不合法: {}", site.https.mode));
    }
    if site.https.mode == "manual" {
        if site.https.cert_name.as_deref().unwrap_or("").trim().is_empty() {
            return Err(anyhow!("https.mode=manual 时必须提供 cert_name（证书需先导入 .nodb）"));
        }
    }
    // 校验站点级 gzip。
    if let Some(gzip) = &site.options.gzip {
        validate_gzip_mode(gzip).with_context(|| "site.options.gzip 不合法")?;
    }
    Ok(())
}

/// 校验 gzip 模式值。
fn validate_gzip_mode(mode: &str) -> Result<()> {
    let allowed = ["off", "on", "auto"];
    if !allowed.contains(&mode) {
        return Err(anyhow!("gzip 模式仅支持 off/on/auto，当前: {}", mode));
    }
    Ok(())
}

/// 生产交付默认配置：若主配置不存在则自动生成（不覆盖已有文件）。
pub fn ensure_default_runtime_files(config_path: &Path) -> Result<()> {
    let base_dir = config_path
        .parent()
        .map(|p| if p.as_os_str().is_empty() { Path::new(".") } else { p })
        .unwrap_or(Path::new("."));

    // 先确保基础目录存在。
    if !base_dir.exists() {
        fs::create_dir_all(base_dir).with_context(|| format!("创建配置目录失败: {}", base_dir.display()))?;
    }

    // 自动生成 inlet.toml（仅当不存在）。
    if !config_path.exists() {
        fs::write(config_path, default_main_config_toml()).with_context(|| format!("生成默认配置失败: {}", config_path.display()))?;
    }

    // 自动生成 conf.d/00-default.toml（仅当 conf.d 中没有任何 toml 时）。
    let conf_dir = base_dir.join("conf.d");
    fs::create_dir_all(&conf_dir).with_context(|| format!("创建 conf.d 失败: {}", conf_dir.display()))?;
    let default_site = conf_dir.join("00-default.toml");
    let has_any_toml = fs::read_dir(&conf_dir)
        .with_context(|| format!("读取 conf.d 失败: {}", conf_dir.display()))?
        .filter_map(|e| e.ok())
        .any(|e| e.path().extension().and_then(|s| s.to_str()) == Some("toml"));
    if !default_site.exists() && !has_any_toml {
        fs::write(&default_site, default_site_toml()).with_context(|| format!("生成默认站点失败: {}", default_site.display()))?;
    }

    // 自动创建默认数据目录（与默认配置一致）。
    let data_dir = base_dir.join(".inlet-data");
    fs::create_dir_all(data_dir.join("data")).ok();
    fs::create_dir_all(data_dir.join("certs")).ok();
    fs::create_dir_all(data_dir.join("acme")).ok();
    Ok(())
}

/// 默认主配置模板（生产交付可直接启动）。
fn default_main_config_toml() -> &'static str {
    r#"# Inlet 运行配置（自动生成）
version = 1

[service]
data_dir = "./.inlet-data"
log = "info"

[ports]
# 生产默认监听 80/443；管理面板默认 88
http = 80
https = 443
admin = 88

[admin]
enabled = true
# 管理面板默认监听 0.0.0.0:88；未初始化管理员前会被锁定
listen = "0.0.0.0:88"
allow_first_setup = true
# 对外暴露时建议通过 HTTPS 访问面板（可由 Inlet 站点反代）
require_https = false
trusted_proxies = ["127.0.0.1/32", "::1/128"]

[state]
# 唯一数据库（nosqlite/nodblite .nodb）
db = "./.inlet-data/data/inlet.nodb"

[lets_encrypt]
# 填写邮箱并启用后可自动签发证书（HTTP-01）
enabled = false
email = ""
mode = "production"
certs_dir = "./.inlet-data/certs"
accounts_dir = "./.inlet-data/acme"
renew_before_days = 30

[defaults]
connect_timeout_secs = 5
upstream_timeout_secs = 30
max_body_mb = 10
websocket = true
gzip = "auto"
forward_headers = true
redirect_http_to_https = false
"#
}

/// 默认站点模板（启用；未配置上游时返回内置默认页）。
fn default_site_toml() -> &'static str {
    r#"# 默认站点（自动生成，可直接修改）
[[site]]
name = "default"
enabled = true

[site.match]
# 兜底匹配所有 Host（接入业务时改成你的域名与路径规则）
host_wildcard = "*"
path_prefix = "/"

[site.to]
# 先使用 Inlet 内置默认页；接入业务时改成你的上游地址，例如 http://127.0.0.1:3000
url = "builtin:default"

[site.https]
mode = "off"
redirect_http = false

[site.options]
websocket = true
gzip = "auto"
forward_headers = true
"#
}
