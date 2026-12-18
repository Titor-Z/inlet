use anyhow::{Context, Result, anyhow};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

/// 运行时完整配置（主配置 + 站点片段合并后的结果）。
#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    /// 主配置。
    pub main: MainConfig,
    /// 合并后的站点列表（按 conf.d 文件名顺序）。
    pub sites: Vec<SiteConfig>,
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
    /// 访问洞察采集配置。
    #[serde(default)]
    pub observability: ObservabilityConfig,
    /// IP 访问控制配置。
    #[serde(default)]
    pub security: SecurityConfig,
}

/// IP 访问控制配置（白名单优先于黑名单）。
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct SecurityConfig {
    /// 白名单（IP 或 CIDR，命中后跳过黑名单与临时封禁）。
    #[serde(default)]
    pub ip_whitelist: Vec<String>,
    /// 黑名单（IP 或 CIDR）。
    #[serde(default)]
    pub ip_blacklist: Vec<String>,
    /// 命中可疑规则后的自动封禁秒数（0 表示关闭）。
    #[serde(default)]
    pub auto_ban_secs: u64,
}

/// 访问洞察采集配置（带默认值以兼容既有配置文件）。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ObservabilityConfig {
    /// 是否抓取请求体（此版本保留字段，不实现；面板显示未采集）。
    #[serde(default)]
    pub capture_body: bool,
    /// 内存环形缓冲容量（条）。
    #[serde(default = "default_memory_events")]
    pub memory_events: usize,
    /// 404 爆发统计窗口（秒）。
    #[serde(default = "default_404_window")]
    pub suspicious_404_window_secs: u64,
    /// 404 爆发阈值（窗口内次数）。
    #[serde(default = "default_404_threshold")]
    pub suspicious_404_threshold: usize,
    /// 归档保留天数。
    #[serde(default = "default_retention_days")]
    pub retention_days: u64,
    /// 单个归档文件上限（MB，超出后轮转）。
    #[serde(default = "default_max_file_mb")]
    pub max_file_mb: u64,
}

/// 默认内存缓冲容量。
fn default_memory_events() -> usize {
    5000
}

/// 默认 404 爆发统计窗口。
fn default_404_window() -> u64 {
    60
}

/// 默认 404 爆发阈值。
fn default_404_threshold() -> usize {
    20
}

/// 默认归档保留天数。
fn default_retention_days() -> u64 {
    30
}

/// 默认归档单文件上限（MB）。
fn default_max_file_mb() -> u64 {
    100
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            capture_body: false,
            memory_events: default_memory_events(),
            suspicious_404_window_secs: default_404_window(),
            suspicious_404_threshold: default_404_threshold(),
            retention_days: default_retention_days(),
            max_file_mb: default_max_file_mb(),
        }
    }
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
}

/// 可在运行时热替换的配置句柄（代理与面板共享）。
#[derive(Clone)]
pub struct SharedConfig {
    /// 内部为可读写锁包裹的配置快照。
    inner: Arc<RwLock<Arc<RuntimeConfig>>>,
}

impl SharedConfig {
    /// 用初始配置创建共享句柄。
    pub fn new(cfg: RuntimeConfig) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Arc::new(cfg))),
        }
    }

    /// 读取当前配置快照（Arc 克隆，读取代价低）。
    pub fn get(&self) -> Arc<RuntimeConfig> {
        match self.inner.read() {
            Ok(guard) => guard.clone(),
            Err(poison) => poison.into_inner().clone(),
        }
    }

    /// 替换配置快照（仅在校验通过后调用）。
    pub fn replace(&self, cfg: RuntimeConfig) {
        match self.inner.write() {
            Ok(mut guard) => *guard = Arc::new(cfg),
            Err(poison) => *poison.into_inner() = Arc::new(cfg),
        }
    }
}

/// 面板可写的 ACME 设置（仅这四项允许从面板修改）。
#[derive(Debug, Clone, Deserialize)]
pub struct AcmeSettings {
    /// 是否启用自动签发。
    pub enabled: bool,
    /// 账号邮箱。
    pub email: String,
    /// 环境模式：production/staging。
    pub mode: String,
    /// 提前续期天数。
    pub renew_before_days: u32,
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
    /// 登录失败允许次数（滑动窗口内）。
    #[serde(default = "default_login_max_attempts")]
    pub login_max_attempts: u32,
    /// 登录失败计数窗口（秒）。
    #[serde(default = "default_login_window_secs")]
    pub login_window_secs: u64,
    /// 触发上限后的锁定时长（秒）。
    #[serde(default = "default_login_lock_secs")]
    pub login_lock_secs: u64,
}

/// 登录失败默认阈值。
fn default_login_max_attempts() -> u32 {
    5
}

/// 登录失败计数窗口默认值（秒）。
fn default_login_window_secs() -> u64 {
    600
}

/// 锁定时长默认值（秒）。
fn default_login_lock_secs() -> u64 {
    900
}

/// 面板可写的运行设置（端口 + 默认代理行为）。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RuntimeSettings {
    /// HTTP 监听端口。
    pub http_port: u16,
    /// HTTPS 监听端口。
    pub https_port: u16,
    /// 连接上游超时（秒）。
    pub connect_timeout_secs: u64,
    /// 上游响应超时（秒）。
    pub upstream_timeout_secs: u64,
    /// 最大请求体（MB，0 表示不限制）。
    pub max_body_mb: u64,
    /// gzip 策略：off/on/auto。
    pub gzip: String,
    /// 是否默认启用 WebSocket 透传。
    pub websocket: bool,
    /// 是否默认透传转发头。
    pub forward_headers: bool,
    /// 访问洞察内存缓冲容量（条）。
    pub memory_events: usize,
    /// 404 爆发统计窗口（秒）。
    pub suspicious_404_window_secs: u64,
    /// 404 爆发阈值（窗口内次数）。
    pub suspicious_404_threshold: usize,
    /// 访问日志归档保留天数。
    pub retention_days: u64,
    /// 单个归档文件上限（MB）。
    pub max_file_mb: u64,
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
    #[serde(default, skip_serializing_if = "SiteOptionsConfig::is_empty")]
    pub options: SiteOptionsConfig,
    /// 头处理配置。
    #[serde(default, skip_serializing_if = "SiteHeadersConfig::is_empty")]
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

/// 上游配置：单 `url` 与多 `upstreams` 二选一（多上游优先）。
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct UpstreamConfig {
    /// 单上游 URL（如 http://127.0.0.1:3000）；内置默认页可用 "builtin:default"。
    #[serde(default)]
    pub url: String,
    /// 多上游列表（填写后忽略 url）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstreams: Vec<UpstreamEntry>,
}

/// 单个上游条目。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct UpstreamEntry {
    /// 上游 URL。
    pub url: String,
    /// 权重（加权轮询；>=1）。
    #[serde(default = "default_weight")]
    pub weight: u32,
    /// 是否为备份上游（主上游全部不可用时才使用）。
    #[serde(default)]
    pub backup: bool,
}

/// 解析后的转发目标（统一单/多上游两种写法）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamTarget {
    /// 上游 URL。
    pub url: String,
    /// 权重。
    pub weight: u32,
    /// 是否备份。
    pub backup: bool,
}

impl UpstreamConfig {
    /// 解析为统一目标列表；空配置返回空。
    pub fn targets(&self) -> Vec<UpstreamTarget> {
        if !self.upstreams.is_empty() {
            return self
                .upstreams
                .iter()
                .map(|u| UpstreamTarget {
                    url: u.url.trim().to_string(),
                    weight: u.weight.max(1),
                    backup: u.backup,
                })
                .collect();
        }
        let url = self.url.trim();
        if url.is_empty() {
            Vec::new()
        } else {
            vec![UpstreamTarget {
                url: url.to_string(),
                weight: 1,
                backup: false,
            }]
        }
    }

    /// 展示用摘要（单上游直接显示，多上游显示数量）。
    pub fn display(&self) -> String {
        let targets = self.targets();
        match targets.len() {
            0 => "-".to_string(),
            1 => targets[0].url.clone(),
            n => format!("{} 个上游 · {}", n, targets[0].url),
        }
    }
}

/// 默认权重。
fn default_weight() -> u32 {
    1
}

/// 站点 HTTPS 配置。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SiteHttpsConfig {
    /// 模式：acme/manual/off。
    pub mode: String,
    /// 手动证书名称（对应 .nodb 中的证书记录；mode=manual 时必填）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_name: Option<String>,
    /// 是否将 HTTP 跳转到 HTTPS。
    #[serde(default)]
    pub redirect_http: bool,
}

/// 站点行为选项。
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct SiteOptionsConfig {
    // 字段见下；提供 is_empty 以便序列化时省略空表。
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

impl SiteOptionsConfig {
    /// 是否全部继承 defaults（空表时不写入片段）。
    fn is_empty(&self) -> bool {
        self.websocket.is_none() && self.gzip.is_none() && self.forward_headers.is_none()
    }
}

impl SiteHeadersConfig {
    /// 是否没有任何头规则（空表时不写入片段）。
    fn is_empty(&self) -> bool {
        self.add_to_request.is_empty()
            && self.remove_from_request.is_empty()
            && self.add_to_response.is_empty()
            && self.remove_from_response.is_empty()
    }
}

/// 面板写入 ACME 设置：原子改写 inlet.toml，只动 [lets_encrypt] 段的四个键。
/// 失败时回滚原文件，保证不半生效。
pub fn apply_acme_settings(config_path: &Path, settings: &AcmeSettings) -> Result<RuntimeConfig> {
    let original = fs::read_to_string(config_path)
        .with_context(|| format!("读取配置文件失败: {}", config_path.display()))?;
    let updated = patch_section(&original, "[lets_encrypt]", &acme_entries(settings));
    commit_main_text(config_path, &original, &updated)
}

/// 面板写入 IP 访问规则（白名单/黑名单/自动封禁秒数）。
pub fn apply_ip_rules(
    config_path: &Path,
    whitelist: &[String],
    blacklist: &[String],
    auto_ban_secs: u64,
) -> Result<RuntimeConfig> {
    crate::security::validate_ip_rules(whitelist)?;
    crate::security::validate_ip_rules(blacklist)?;
    let original = fs::read_to_string(config_path)
        .with_context(|| format!("读取配置文件失败: {}", config_path.display()))?;
    let entries = [
        ("ip_whitelist", toml_string_array(whitelist)),
        ("ip_blacklist", toml_string_array(blacklist)),
        ("auto_ban_secs", auto_ban_secs.to_string()),
    ];
    let updated = patch_section(&original, "[security]", &entries);
    commit_main_text(config_path, &original, &updated)
}

/// 序列化字符串数组为 TOML 数组字面量。
fn toml_string_array(values: &[String]) -> String {
    let items: Vec<String> = values
        .iter()
        .map(|v| toml_string(v.trim()))
        .filter(|v| v != "\"\"")
        .collect();
    format!("[{}]", items.join(", "))
}

/// 面板写入运行设置（端口 + 默认代理行为），同样原子写与回滚。
pub fn apply_runtime_settings(
    config_path: &Path,
    settings: &RuntimeSettings,
) -> Result<RuntimeConfig> {
    let original = fs::read_to_string(config_path)
        .with_context(|| format!("读取配置文件失败: {}", config_path.display()))?;
    let admin_port = admin_listen_port(&toml::from_str::<MainConfig>(&original)?);
    validate_runtime_settings(settings, admin_port)?;
    let ports = [
        ("http", settings.http_port.to_string()),
        ("https", settings.https_port.to_string()),
    ];
    let defaults = [
        (
            "connect_timeout_secs",
            settings.connect_timeout_secs.to_string(),
        ),
        (
            "upstream_timeout_secs",
            settings.upstream_timeout_secs.to_string(),
        ),
        ("max_body_mb", settings.max_body_mb.to_string()),
        ("gzip", toml_string(settings.gzip.trim())),
        ("websocket", settings.websocket.to_string()),
        ("forward_headers", settings.forward_headers.to_string()),
    ];
    let observability = [
        ("memory_events", settings.memory_events.to_string()),
        (
            "suspicious_404_window_secs",
            settings.suspicious_404_window_secs.to_string(),
        ),
        (
            "suspicious_404_threshold",
            settings.suspicious_404_threshold.to_string(),
        ),
        ("retention_days", settings.retention_days.to_string()),
        ("max_file_mb", settings.max_file_mb.to_string()),
    ];
    let updated = patch_section(&original, "[ports]", &ports);
    let updated = patch_section(&updated, "[defaults]", &defaults);
    let updated = patch_section(&updated, "[observability]", &observability);
    commit_main_text(config_path, &original, &updated)
}

/// 取管理面板监听端口（解析失败时返回 None）。
fn admin_listen_port(main: &MainConfig) -> Option<u16> {
    main.admin
        .listen
        .rsplit(':')
        .next()
        .and_then(|port| port.parse::<u16>().ok())
}

/// 校验面板运行设置（端口冲突、超时与 gzip 取值）。
fn validate_runtime_settings(settings: &RuntimeSettings, admin_port: Option<u16>) -> Result<()> {
    if settings.http_port == 0 || settings.https_port == 0 {
        return Err(anyhow!("端口必须在 1-65535 之间"));
    }
    if settings.http_port == settings.https_port {
        return Err(anyhow!(
            "HTTP 与 HTTPS 端口不能相同: {}",
            settings.http_port
        ));
    }
    if settings.connect_timeout_secs == 0 {
        return Err(anyhow!("连接超时必须大于 0 秒"));
    }
    if settings.upstream_timeout_secs == 0 {
        return Err(anyhow!("上游超时必须大于 0 秒"));
    }
    if settings.max_body_mb > 1024 {
        return Err(anyhow!("请求体上限不能超过 1024 MB"));
    }
    if admin_port == Some(settings.http_port) || admin_port == Some(settings.https_port) {
        return Err(anyhow!(
            "端口 {} 已被管理面板占用",
            admin_port.unwrap_or_default()
        ));
    }
    validate_gzip_mode(settings.gzip.trim()).with_context(|| "gzip 取值不合法")?;
    if !(100..=100_000).contains(&settings.memory_events) {
        return Err(anyhow!("内存事件条数必须在 100-100000 之间"));
    }
    if settings.suspicious_404_window_secs == 0 {
        return Err(anyhow!("404 统计窗口必须大于 0 秒"));
    }
    if settings.suspicious_404_threshold == 0 {
        return Err(anyhow!("404 阈值必须大于 0"));
    }
    if !(1..=3650).contains(&settings.retention_days) {
        return Err(anyhow!("归档保留天数必须在 1-3650 之间"));
    }
    if !(1..=10240).contains(&settings.max_file_mb) {
        return Err(anyhow!("单个归档文件上限必须在 1-10240 MB 之间"));
    }
    Ok(())
}

/// 原子写入 inlet.toml：备份 → 临时文件 → rename → 加载复核 → 失败回滚。
fn commit_main_text(config_path: &Path, original: &str, updated: &str) -> Result<RuntimeConfig> {
    let parsed: MainConfig =
        toml::from_str(updated).with_context(|| "改写后的 inlet.toml 解析失败")?;
    validate_main(&parsed)?;

    let backup = config_path.with_extension("toml.bak");
    fs::write(&backup, original).with_context(|| format!("写入备份失败: {}", backup.display()))?;

    let tmp = config_path.with_extension("toml.tmp");
    fs::write(&tmp, updated).with_context(|| format!("写入临时配置失败: {}", tmp.display()))?;
    fs::rename(&tmp, config_path)
        .with_context(|| format!("替换配置文件失败: {}", config_path.display()))?;

    match load(config_path) {
        Ok(cfg) => Ok(cfg),
        Err(e) => {
            let _ = fs::write(config_path, original);
            Err(e.context("新配置加载失败，已回滚"))
        }
    }
}

/// 站点片段目录（与 inlet.toml 同级）。
fn conf_dir(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .map(|p| {
            if p.as_os_str().is_empty() {
                PathBuf::from(".")
            } else {
                p.to_path_buf()
            }
        })
        .unwrap_or_else(|| PathBuf::from("."))
        .join("conf.d")
}

/// 站点名转安全文件名（标识符限制为 ASCII）。
fn site_filename(name: &str) -> String {
    let safe: String = name
        .chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' | '.' => c,
            _ => '_',
        })
        .collect();
    format!("{safe}.toml")
}

/// 写入/更新单个站点片段，并做全量校验（失败自动回滚，不半生效）。
/// `previous_name` 用于改名场景：旧站点条目会被移除。
pub fn write_site(
    config_path: &Path,
    site: &SiteConfig,
    previous_name: Option<&str>,
) -> Result<RuntimeConfig> {
    validate_site(site)?;
    let dir = conf_dir(config_path);
    let current = load(config_path)?;
    // 合并预览：新站点覆盖同名条目，改名时旧名条目一并移除。
    let mut merged: Vec<SiteConfig> = current
        .sites
        .iter()
        .filter(|other| other.name != site.name)
        .filter(|other| Some(other.name.as_str()) != previous_name)
        .cloned()
        .collect();
    merged.push(site.clone());
    validate_sites(&merged)?;

    // 目标文件内容（一个站点一个文件，便于人工阅读）。
    let content = toml::to_string(&SiteFile {
        site: vec![site.clone()],
    })
    .context("序列化站点片段失败")?;
    let target = dir.join(site_filename(&site.name));

    // 改名时清理旧站点条目（可能分布在其他文件中）。
    let mut ops = remove_site_ops(&dir, previous_name.filter(|p| *p != site.name))?;
    ops.retain(|(path, _)| path != &target);
    ops.push((target, Some(content)));
    commit_fragments(config_path, ops)
}

/// 删除站点片段（含其在多站点文件中的条目）。
pub fn delete_site(config_path: &Path, name: &str) -> Result<RuntimeConfig> {
    let dir = conf_dir(config_path);
    let current = load(config_path)?;
    if !current.sites.iter().any(|s| s.name == name) {
        return Err(anyhow!("站点不存在: {}", name));
    }
    commit_fragments(config_path, remove_site_ops(&dir, Some(name))?)
}

/// 生成"移除指定站点条目"的文件操作清单（文件仅剩空站点时删除文件）。
fn remove_site_ops(dir: &Path, name: Option<&str>) -> Result<Vec<(PathBuf, Option<String>)>> {
    let Some(name) = name else {
        return Ok(Vec::new());
    };
    let mut ops = Vec::new();
    if !dir.exists() {
        return Ok(ops);
    }
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .with_context(|| format!("读取 conf.d 失败: {}", dir.display()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("toml"))
        .collect();
    files.sort();
    for file in files {
        let raw = fs::read_to_string(&file)
            .with_context(|| format!("读取站点片段失败: {}", file.display()))?;
        let Ok(mut parsed) = toml::from_str::<SiteFile>(&raw) else {
            continue;
        };
        let before = parsed.site.len();
        parsed.site.retain(|s| s.name != name);
        if parsed.site.len() == before {
            continue;
        }
        if parsed.site.is_empty() {
            ops.push((file, None));
            continue;
        }
        ops.push((
            file,
            Some(toml::to_string(&parsed).context("序列化站点片段失败")?),
        ));
    }
    Ok(ops)
}

/// 提交文件操作并复核加载；任一步失败则恢复全部被改动的文件。
fn commit_fragments(
    config_path: &Path,
    ops: Vec<(PathBuf, Option<String>)>,
) -> Result<RuntimeConfig> {
    if ops.is_empty() {
        return load(config_path);
    }
    // 先快照，回滚依赖它。
    let snapshot: Vec<(PathBuf, Option<Vec<u8>>)> = ops
        .iter()
        .map(|(path, _)| (path.clone(), fs::read(path).ok()))
        .collect();

    let dir = conf_dir(config_path);
    fs::create_dir_all(&dir).with_context(|| format!("创建目录失败: {}", dir.display()))?;
    for (path, content) in &ops {
        match content {
            None => {
                if path.exists() {
                    fs::remove_file(path)
                        .with_context(|| format!("删除站点片段失败: {}", path.display()))?;
                }
                // 备份文件随站点一起删除，避免残留。
                let _ = fs::remove_file(path.with_extension("toml.bak"));
            }
            Some(text) => {
                // 备份原文件，便于人工回滚。
                if path.exists() {
                    let _ = fs::copy(path, path.with_extension("toml.bak"));
                }
                let tmp = path.with_extension("toml.tmp");
                fs::write(&tmp, text)
                    .with_context(|| format!("写入临时文件失败: {}", tmp.display()))?;
                fs::rename(&tmp, path)
                    .with_context(|| format!("替换站点片段失败: {}", path.display()))?;
            }
        }
    }

    match load(config_path) {
        Ok(cfg) => Ok(cfg),
        Err(e) => {
            // 回滚全部改动，保证不半生效。
            for (path, original) in snapshot {
                match original {
                    Some(bytes) => {
                        let _ = fs::write(&path, bytes);
                    }
                    None => {
                        let _ = fs::remove_file(&path);
                    }
                }
            }
            Err(e.context("新站点配置校验失败，已回滚"))
        }
    }
}

/// 在文本层面替换指定配置段的键值（保留其余内容与注释）。
fn patch_section(text: &str, header: &str, entries: &[(&str, String)]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut in_section = false;
    let mut seen = vec![false; entries.len()];
    let mut found_section = false;

    for line in text.lines() {
        let trimmed = line.trim();
        let is_header = trimmed.starts_with('[');
        // 离开目标段前，补齐缺失的键。
        if in_section && is_header {
            flush_missing(&mut out, entries, &seen);
            in_section = false;
        }
        if is_header && trimmed == header {
            found_section = true;
            in_section = true;
            out.push(line.to_string());
            continue;
        }
        if in_section {
            // 去掉行内注释后判断键名。
            let code = trimmed.split('#').next().unwrap_or("").trim_end();
            if let Some(index) = entries.iter().position(|(key, _)| {
                code.strip_prefix(key)
                    .map(|rest| rest.starts_with('=') || rest.starts_with(" ="))
                    .unwrap_or(false)
            }) {
                seen[index] = true;
                // 保留原有行尾注释。
                let comment = trimmed
                    .find('#')
                    .map(|i| format!(" {}", &trimmed[i..]))
                    .unwrap_or_default();
                out.push(format!(
                    "{} = {}{}",
                    entries[index].0, entries[index].1, comment
                ));
                continue;
            }
        }
        out.push(line.to_string());
    }
    if in_section {
        flush_missing(&mut out, entries, &seen);
    }
    // 完全没有该段时追加一段。
    if !found_section {
        out.push(String::new());
        out.push(header.to_string());
        for (key, value) in entries {
            out.push(format!("{key} = {value}"));
        }
    }
    out.join("\n") + "\n"
}

/// 面板写入 ACME 设置的键值集合。
fn acme_entries(settings: &AcmeSettings) -> Vec<(&'static str, String)> {
    vec![
        ("enabled", settings.enabled.to_string()),
        ("email", toml_string(settings.email.trim())),
        ("mode", toml_string(&settings.mode)),
        ("renew_before_days", settings.renew_before_days.to_string()),
    ]
}

/// 把尚未出现的键追加到当前段末尾。
fn flush_missing(out: &mut Vec<String>, entries: &[(&str, String)], seen: &[bool]) {
    for (index, (key, value)) in entries.iter().enumerate() {
        if !seen[index] {
            out.push(format!("{key} = {value}"));
        }
    }
}

/// 生成 TOML 基本字符串字面量（转义反斜杠与双引号）。
fn toml_string(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

/// 默认 true 辅助函数（serde 默认值）。
fn default_true() -> bool {
    true
}

/// 加载并校验运行配置（主配置 + conf.d 片段）。
pub fn load(path: &Path) -> Result<RuntimeConfig> {
    // 读取主配置文件。
    let raw = fs::read_to_string(path)
        .with_context(|| format!("读取配置文件失败: {}", path.display()))?;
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
    Ok(RuntimeConfig { main, sites })
}

/// 校验主配置。
fn validate_main(main: &MainConfig) -> Result<()> {
    // 版本号检查。
    if main.version != 1 {
        return Err(anyhow!(
            "不支持的配置版本: {}（当前仅支持 1）",
            main.version
        ));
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
        .with_context(|| "admin.listen 不是合法的监听地址（例如 0.0.0.0:81）")?;
    // state.db 必须是 .nodb 文件路径。
    if !main.state.db.to_lowercase().ends_with(".nodb") {
        return Err(anyhow!("state.db 必须是 .nodb 文件路径"));
    }
    // gzip 默认值检查。
    validate_gzip_mode(&main.defaults.gzip).with_context(|| "defaults.gzip 不合法")?;
    // lets_encrypt 校验。
    validate_acme(&main.lets_encrypt)?;
    // IP 规则校验。
    crate::security::validate_ip_rules(&main.security.ip_whitelist)
        .with_context(|| "security.ip_whitelist 不合法")?;
    crate::security::validate_ip_rules(&main.security.ip_blacklist)
        .with_context(|| "security.ip_blacklist 不合法")?;
    Ok(())
}

/// 校验 ACME 配置（启用时必须提供合法邮箱，避免静默不生效）。
fn validate_acme(acme: &LetsEncryptConfig) -> Result<()> {
    let modes = ["production", "staging"];
    if !modes.contains(&acme.mode.as_str()) {
        return Err(anyhow!("lets_encrypt.mode 不合法: {}", acme.mode));
    }
    let email = acme.email.trim();
    if email.is_empty() {
        return if acme.enabled {
            Err(anyhow!("lets_encrypt.enabled = true 时必须填写 email"))
        } else {
            Ok(())
        };
    }
    if email.len() > 254 || !email.contains('@') || email.starts_with('@') || email.ends_with('@') {
        return Err(anyhow!("lets_encrypt.email 不是合法邮箱: {}", email));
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
        let raw = fs::read_to_string(&file)
            .with_context(|| format!("读取站点片段失败: {}", file.display()))?;
        let parsed: SiteFile = toml::from_str(&raw)
            .with_context(|| format!("解析站点片段失败: {}", file.display()))?;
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
    let host_count = [
        site.match_rule.host.is_some(),
        site.match_rule.host_wildcard.is_some(),
        site.match_rule.host_regex.is_some(),
    ]
    .into_iter()
    .filter(|v| *v)
    .count();
    if host_count != 1 {
        return Err(anyhow!(
            "match.host / host_wildcard / host_regex 必须且只能填写一个"
        ));
    }
    // path 规则最多一个；为空时默认前缀 "/"。
    let path_count = [
        site.match_rule.path_prefix.is_some(),
        site.match_rule.path_wildcard.is_some(),
        site.match_rule.path_regex.is_some(),
    ]
    .into_iter()
    .filter(|v| *v)
    .count();
    if path_count > 1 {
        return Err(anyhow!(
            "match.path_prefix / path_wildcard / path_regex 最多填写一个"
        ));
    }
    // 校验正则可编译。
    if let Some(re) = &site.match_rule.host_regex {
        Regex::new(re).with_context(|| "host_regex 不是合法正则")?;
    }
    if let Some(re) = &site.match_rule.path_regex {
        Regex::new(re).with_context(|| "path_regex 不是合法正则")?;
    }
    // 校验上游（单 url 或多 upstreams，至少一个）。
    let targets = site.to.targets();
    if targets.is_empty() {
        return Err(anyhow!("site.to 必须提供 url 或 upstreams"));
    }
    if targets.len() > 1 && targets.iter().any(|t| t.url == "builtin:default") {
        return Err(anyhow!("builtin:default 只能作为唯一上游"));
    }
    let mut seen = HashSet::new();
    for target in &targets {
        if target.weight == 0 {
            return Err(anyhow!("upstreams.weight 必须 >= 1: {}", target.url));
        }
        if !seen.insert(target.url.clone()) {
            return Err(anyhow!("上游地址重复: {}", target.url));
        }
        if target.url == "builtin:default" {
            continue;
        }
        let upstream = target
            .url
            .parse::<hyper::Uri>()
            .with_context(|| format!("上游地址不是合法 URL: {}", target.url))?;
        let scheme = upstream.scheme_str().unwrap_or_default();
        if scheme != "http" && scheme != "https" {
            return Err(anyhow!("上游仅支持 http/https: {}", target.url));
        }
        if upstream.host().is_none() {
            return Err(anyhow!("上游地址缺少主机名: {}", target.url));
        }
    }
    // 校验 https 模式。
    let modes = ["acme", "manual", "off"];
    if !modes.contains(&site.https.mode.as_str()) {
        return Err(anyhow!("site.https.mode 不合法: {}", site.https.mode));
    }
    let manual_without_cert = site.https.mode == "manual"
        && site
            .https
            .cert_name
            .as_deref()
            .unwrap_or("")
            .trim()
            .is_empty();
    if manual_without_cert {
        return Err(anyhow!(
            "https.mode=manual 时必须提供 cert_name（证书需先导入 .nodb）"
        ));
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
        .map(|p| {
            if p.as_os_str().is_empty() {
                Path::new(".")
            } else {
                p
            }
        })
        .unwrap_or(Path::new("."));

    // 先确保基础目录存在。
    if !base_dir.exists() {
        fs::create_dir_all(base_dir)
            .with_context(|| format!("创建配置目录失败: {}", base_dir.display()))?;
    }

    // 自动生成 inlet.toml（仅当不存在）。
    if !config_path.exists() {
        fs::write(config_path, default_main_config_toml())
            .with_context(|| format!("生成默认配置失败: {}", config_path.display()))?;
    }

    // 自动生成 conf.d/00-default.toml（仅当 conf.d 中没有任何 toml 时）。
    let conf_dir = base_dir.join("conf.d");
    fs::create_dir_all(&conf_dir)
        .with_context(|| format!("创建 conf.d 失败: {}", conf_dir.display()))?;
    let default_site = conf_dir.join("00-default.toml");
    let has_any_toml = fs::read_dir(&conf_dir)
        .with_context(|| format!("读取 conf.d 失败: {}", conf_dir.display()))?
        .filter_map(|e| e.ok())
        .any(|e| e.path().extension().and_then(|s| s.to_str()) == Some("toml"));
    if !default_site.exists() && !has_any_toml {
        fs::write(&default_site, default_site_toml())
            .with_context(|| format!("生成默认站点失败: {}", default_site.display()))?;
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
# 生产默认监听 80/443
http = 80
https = 443

[admin]
enabled = true
# 管理面板默认监听 0.0.0.0:81；端口被占用则启动失败；未初始化管理员前会被锁定
listen = "0.0.0.0:81"
allow_first_setup = true
# 对外暴露时建议通过 HTTPS 访问面板（可由 Inlet 站点反代）
require_https = false
trusted_proxies = ["127.0.0.1/32", "::1/128"]
# 登录限速：窗口内失败 N 次后锁定 M 秒（按用户名 + 来源 IP 计数）
login_max_attempts = 5
login_window_secs = 600
login_lock_secs = 900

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

/// 把 `host:port` 之类的简写规范化为完整上游 URL（缺协议补 http://，去尾部斜杠）。
pub fn normalize_upstream_url(input: &str) -> String {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let with_scheme = if trimmed.contains("://") || trimmed.starts_with("builtin:") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    };
    with_scheme.trim_end_matches('/').to_string()
}

/// 由域名派生站点名（`hub.gaomia.site` -> `hub-gaomia-site`）。
pub fn site_name_from_host(host: &str) -> String {
    let slug: String = host
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let slug = slug.trim_matches('-').to_string();
    if slug.is_empty() {
        "site".to_string()
    } else {
        slug
    }
}

/// 判断证书域名是否覆盖给定主机名（精确匹配，或 `*.父域` 覆盖下一级子域）。
pub fn cert_covers_domain(cert_domain: &str, host: &str) -> bool {
    let cert_domain = cert_domain.trim().to_lowercase();
    let host = host.trim().to_lowercase();
    if cert_domain == host {
        return true;
    }
    let Some(parent) = cert_domain.strip_prefix("*.") else {
        return false;
    };
    let Some(prefix) = host.strip_suffix(parent) else {
        return false;
    };
    // 通配符只覆盖一级：剩余部分必须是 "xxx."。
    prefix
        .strip_suffix('.')
        .is_some_and(|label| !label.is_empty() && !label.contains('.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 上游简写应自动补齐协议。
    #[test]
    fn normalizes_upstream_url() {
        assert_eq!(
            normalize_upstream_url("111.111.111.111:90"),
            "http://111.111.111.111:90"
        );
        assert_eq!(normalize_upstream_url("example.com"), "http://example.com");
        assert_eq!(
            normalize_upstream_url(" https://a.b:443/ "),
            "https://a.b:443"
        );
        assert_eq!(normalize_upstream_url("builtin:default"), "builtin:default");
        assert_eq!(normalize_upstream_url("   "), "");
    }

    /// 文本改写只替换目标键，保留注释、顺序与其它段。
    #[test]
    fn patches_section_in_place() {
        let text = "[ports]\n# 注释保留\nhttp = 80\nhttps = 443\n\n[defaults]\ngzip = \"auto\"\n";
        let updated = patch_section(
            text,
            "[ports]",
            &[("http", "8080".to_string()), ("https", "8443".to_string())],
        );
        assert!(updated.contains("# 注释保留"));
        assert!(updated.contains("http = 8080"));
        assert!(updated.contains("https = 8443"));
        assert!(updated.contains("[defaults]"));
        assert!(updated.contains("gzip = \"auto\""));
    }

    /// 运行设置校验：端口重复/占用与 gzip 取值。
    #[test]
    fn rejects_invalid_runtime_settings() {
        let base = RuntimeSettings {
            http_port: 80,
            https_port: 443,
            connect_timeout_secs: 5,
            upstream_timeout_secs: 30,
            max_body_mb: 10,
            gzip: "auto".into(),
            websocket: true,
            forward_headers: true,
            memory_events: 5000,
            suspicious_404_window_secs: 60,
            suspicious_404_threshold: 20,
            retention_days: 30,
            max_file_mb: 100,
        };
        assert!(validate_runtime_settings(&base, Some(81)).is_ok());
        let same = RuntimeSettings {
            https_port: 80,
            ..base.clone()
        };
        assert!(validate_runtime_settings(&same, None).is_err());
        let taken = RuntimeSettings {
            http_port: 81,
            ..base.clone()
        };
        assert!(validate_runtime_settings(&taken, Some(81)).is_err());
        let bad_gzip = RuntimeSettings {
            gzip: "sometimes".into(),
            ..base
        };
        assert!(validate_runtime_settings(&bad_gzip, None).is_err());
    }

    /// 域名派生名唯一且安全。
    #[test]
    fn derives_site_name() {
        assert_eq!(site_name_from_host("hub.gaomia.site"), "hub-gaomia-site");
        assert_eq!(site_name_from_host("A.B.com"), "a-b-com");
        assert_eq!(site_name_from_host("..."), "site");
    }

    /// 证书覆盖判定：精确、通配一级、通配不覆盖多级。
    #[test]
    fn matches_cert_domain() {
        assert!(cert_covers_domain("test.gaomia.site", "test.gaomia.site"));
        assert!(cert_covers_domain("*.gaomia.site", "hub.gaomia.site"));
        assert!(!cert_covers_domain("*.gaomia.site", "a.b.gaomia.site"));
        assert!(!cert_covers_domain("*.gaomia.site", "gaomia.site"));
        assert!(!cert_covers_domain("other.site", "hub.gaomia.site"));
    }
}
