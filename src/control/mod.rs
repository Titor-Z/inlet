use crate::acme::{AcmeStatus, ChallengeMap, SharedAcmeStatus};
use crate::config::{
    AcmeSettings, MatchConfig, RuntimeConfig, RuntimeSettings, SharedConfig, SiteConfig,
    SiteHttpsConfig, SiteOptionsConfig, UpstreamConfig, UpstreamEntry, apply_acme_settings,
    apply_ip_rules, apply_runtime_settings, cert_covers_domain, delete_site,
    normalize_upstream_url, site_name_from_host, write_site,
};
use crate::state::CertRecord;
use crate::tls;

use crate::state::{SessionRecord, StateStore, UserRecord, hash_password};
use axum::{
    Json, Router,
    extract::{ConnectInfo, Path as AxumPath, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use cookie::{Cookie, SameSite};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub mod assets;

/// 面板展示用的实际监听地址（运行时真实值，非配置值）。
#[derive(Clone, Debug, Default)]
pub struct BoundAddrs {
    /// HTTP 实际监听。
    pub http: String,
    /// HTTPS 实际监听。
    pub https: String,
    /// 管理面板实际监听。
    pub admin: String,
}

/// 面板共享状态。
#[derive(Clone)]
pub struct AdminState {
    /// 运行配置句柄（可热更新）。
    pub cfg: SharedConfig,
    /// nosqlite 状态存储。
    pub store: StateStore,
    /// 登录限速器（内存态）。
    pub login_guard: Arc<Mutex<LoginGuard>>,
    /// ACME 运行状态（面板展示）。
    pub acme_status: SharedAcmeStatus,
    /// 实际监听地址。
    pub bound: BoundAddrs,
    /// 主配置文件路径（面板写入真源）。
    pub config_path: PathBuf,
    /// HTTP-01 challenge 内存表（面板申请证书时写入）。
    pub challenges: ChallengeMap,
    /// 可热更新 TLS 证书解析器（写入新证书后立即生效）。
    pub cert_resolver: Arc<tls::ReloadableCertResolver>,
    /// 访问洞察采集器（与代理共享）。
    pub traffic: Arc<crate::observability::traffic::TrafficStore>,
    /// 临时 IP 封禁管理器（与代理共享）。
    pub bans: Arc<crate::security::IpBanStore>,
}

/// 登录限速器（进程内滑动窗口，重启清零）。
#[derive(Default)]
pub struct LoginGuard {
    /// 失败记录：key -> (窗口内失败次数, 窗口起点, 锁定截止)。
    records: HashMap<String, (u32, Instant, Option<Instant>)>,
}

/// 限速策略（来自 `[admin]` 配置）。
#[derive(Debug, Clone, Copy)]
pub struct LoginPolicy {
    /// 窗口内允许的失败次数。
    max_attempts: u32,
    /// 计数窗口。
    window: Duration,
    /// 触发上限后的锁定时长。
    lock: Duration,
}

impl LoginPolicy {
    /// 从运行配置构造。
    fn from_config(cfg: &RuntimeConfig) -> Self {
        Self {
            max_attempts: cfg.main.admin.login_max_attempts.max(1),
            window: Duration::from_secs(cfg.main.admin.login_window_secs.max(1)),
            lock: Duration::from_secs(cfg.main.admin.login_lock_secs.max(1)),
        }
    }
}

/// 登录请求体。
#[derive(Debug, Deserialize)]
pub struct LoginForm {
    /// 用户名。
    pub username: String,
    /// 密码。
    pub password: String,
}

/// 初始化管理员请求体。
#[derive(Debug, Deserialize)]
pub struct SetupForm {
    /// 用户名。
    pub username: String,
    /// 密码。
    pub password: String,
}

/// 新建用户请求体。
#[derive(Debug, Deserialize)]
pub struct UserCreateForm {
    /// 用户名。
    pub username: String,
    /// 初始密码（至少 8 位）。
    pub password: String,
    /// 角色（admin/editor/viewer，缺省 viewer）。
    pub role: Option<String>,
}

/// 修改用户请求体（字段留空表示不改）。
#[derive(Debug, Deserialize)]
pub struct UserPatchForm {
    /// 新密码。
    pub password: Option<String>,
    /// 新角色。
    pub role: Option<String>,
    /// 启用/禁用。
    pub enabled: Option<bool>,
}

/// 修改自己的密码请求体。
#[derive(Debug, Deserialize)]
pub struct PasswordForm {
    /// 当前密码。
    pub current: String,
    /// 新密码。
    pub new: String,
}

/// 站点写入请求体（面板表单的扁平结构）。
#[derive(Debug, Deserialize)]
pub struct SiteInput {
    /// 站点名（唯一）。
    pub name: String,
    /// 是否启用。
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// 精确主机。
    pub host: Option<String>,
    /// 通配符主机。
    pub host_wildcard: Option<String>,
    /// 正则主机。
    pub host_regex: Option<String>,
    /// 路径前缀。
    pub path_prefix: Option<String>,
    /// 路径通配符。
    pub path_wildcard: Option<String>,
    /// 路径正则。
    pub path_regex: Option<String>,
    /// 单上游地址。
    #[serde(default)]
    pub url: String,
    /// 多上游列表。
    #[serde(default)]
    pub upstreams: Vec<UpstreamEntry>,
    /// HTTPS 模式：acme/manual/off。
    pub https_mode: String,
    /// 手动证书名。
    pub cert_name: Option<String>,
    /// HTTP 跳转 HTTPS。
    #[serde(default)]
    pub redirect_http: bool,
    /// WebSocket 开关。
    #[serde(default)]
    pub websocket: bool,
    /// gzip 策略（off/on/auto）。
    #[serde(default)]
    pub gzip: Option<String>,
}

/// serde 默认 true。
fn default_true() -> bool {
    true
}

/// 证书导入请求体（PEM 文本）。
#[derive(Debug, Deserialize)]
pub struct CertImportForm {
    /// 证书名（.nodb 主键）。
    pub name: String,
    /// 域名（面板展示）。
    pub domain: String,
    /// 证书链 PEM。
    pub cert_pem: String,
    /// 私钥 PEM。
    pub key_pem: String,
}

/// 成功响应包体。
fn ok_body(data: Value) -> Response {
    Json(json!({ "ok": true, "data": data })).into_response()
}

/// 失败响应包体。
fn fail(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "ok": false, "message": message }))).into_response()
}

/// 429 响应（带 Retry-After，便于客户端按秒重试）。
fn too_many(retry_after: u64, message: &str) -> Response {
    let mut resp = fail(StatusCode::TOO_MANY_REQUESTS, message);
    if let Ok(value) = HeaderValue::from_str(&retry_after.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, value);
    }
    resp
}

/// 创建管理面板路由（仅 API + 内嵌 SPA 静态资源）。
/// 参数是各运行态句柄的注入点，保持显式传参便于追踪依赖来源。
#[allow(clippy::too_many_arguments)]
pub fn router(
    cfg: SharedConfig,
    store: StateStore,
    acme_status: SharedAcmeStatus,
    bound: BoundAddrs,
    config_path: PathBuf,
    challenges: ChallengeMap,
    cert_resolver: Arc<tls::ReloadableCertResolver>,
    traffic: Arc<crate::observability::traffic::TrafficStore>,
    bans: Arc<crate::security::IpBanStore>,
) -> Router {
    let state = AdminState {
        cfg,
        store,
        login_guard: Arc::new(Mutex::new(LoginGuard::default())),
        acme_status,
        bound,
        config_path,
        challenges,
        cert_resolver,
        traffic,
        bans,
    };
    let api = Router::new()
        .route("/auth/setup", post(setup_admin))
        .route("/auth/login", post(login))
        .route("/auth/logout", post(logout))
        .route("/auth/me", get(auth_me))
        .route("/auth/password", post(change_password))
        .route("/auth/sessions", get(api_my_sessions))
        .route("/auth/logout-all", post(logout_all))
        .route("/status", get(api_status))
        .route("/sites", get(api_sites).post(create_site))
        .route(
            "/sites/{name}",
            get(api_site_detail).put(update_site).delete(remove_site),
        )
        .route("/users", get(api_users).post(create_user))
        .route(
            "/users/{id}",
            axum::routing::patch(update_user).delete(delete_user),
        )
        .route("/audits", get(api_audits))
        .route("/traffic/stream", get(api_traffic_stream))
        .route("/traffic/query", get(api_traffic_query))
        .route("/traffic/stats", get(api_traffic_stats))
        .route("/traffic/events", get(api_traffic_events))
        .route("/traffic/storage", get(api_traffic_storage))
        .route("/traffic/export", get(api_traffic_export))
        .route("/traffic/clear", post(api_traffic_clear))
        .route("/traffic/clear-archive", post(api_traffic_clear_archive))
        .route("/security/ip", get(api_security_ip))
        .route("/security/ip/rules", post(save_ip_rules))
        .route("/security/ip/bans", post(create_ip_ban))
        .route(
            "/security/ip/bans/{ip}",
            axum::routing::delete(remove_ip_ban),
        )
        .route("/certs", get(api_certs).post(import_cert))
        .route("/certs/apply", post(apply_cert))
        .route("/certs/{name}", axum::routing::delete(remove_cert))
        .route("/certs/{name}/renew", post(renew_cert))
        .route("/settings", get(api_settings).post(save_settings))
        .route("/settings/acme", post(save_acme_settings))
        .with_state(state);
    Router::new().nest("/api", api).fallback(assets::serve)
}

// ---------------------------------------------------------------------------
// 站点 CRUD
// ---------------------------------------------------------------------------

/// 校验 CSRF 头（写操作统一入口）。
fn require_csrf(
    state: &AdminState,
    headers: &HeaderMap,
    session: &SessionRecord,
) -> Result<(), Response> {
    let token = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !token.is_empty() && token == session.csrf {
        return Ok(());
    }
    let _ = state
        .store
        .audit(&session.username, "csrf.reject", "CSRF 校验失败");
    Err(fail(StatusCode::FORBIDDEN, "CSRF 校验失败，请刷新页面重试"))
}

impl SiteInput {
    /// 以指定名称构造站点（名称由调用方派生或沿用）。
    fn to_site_with_name(&self, name: &str) -> SiteConfig {
        /// 空字符串归一为 None。
        fn norm(value: &Option<String>) -> Option<String> {
            value
                .as_ref()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        }
        // 多上游逐条归一化。
        let upstreams: Vec<UpstreamEntry> = self
            .upstreams
            .iter()
            .map(|u| UpstreamEntry {
                url: normalize_upstream_url(&u.url),
                weight: u.weight,
                backup: u.backup,
            })
            .filter(|u| !u.url.is_empty())
            .collect();
        SiteConfig {
            name: name.to_string(),
            enabled: self.enabled,
            match_rule: MatchConfig {
                host: norm(&self.host),
                host_wildcard: norm(&self.host_wildcard),
                host_regex: norm(&self.host_regex),
                path_prefix: norm(&self.path_prefix),
                path_wildcard: norm(&self.path_wildcard),
                path_regex: norm(&self.path_regex),
            },
            to: UpstreamConfig {
                url: normalize_upstream_url(&self.url),
                upstreams,
            },
            https: SiteHttpsConfig {
                mode: self.https_mode.trim().to_string(),
                cert_name: norm(&self.cert_name),
                redirect_http: self.redirect_http,
            },
            options: SiteOptionsConfig {
                websocket: Some(self.websocket),
                gzip: norm(&self.gzip),
                forward_headers: None,
            },
            headers: Default::default(),
        }
    }
}

/// 证书申请请求体。
#[derive(Debug, Deserialize)]
pub struct ApplyCertForm {
    /// 需要签发的单域名（不支持泛域名）。
    pub domain: String,
}

/// 归一化并校验站点：自动补名称、校验证书存在且覆盖域名。
fn prepare_site(
    state: &AdminState,
    form: &SiteInput,
    previous: Option<&str>,
) -> std::result::Result<SiteConfig, String> {
    /// 名称是否已被其它站点占用。
    fn taken(cfg: &RuntimeConfig, name: &str, previous: Option<&str>) -> bool {
        cfg.sites
            .iter()
            .any(|s| s.name == name && Some(s.name.as_str()) != previous)
    }
    let cfg = state.cfg.get();
    let explicit = !form.name.trim().is_empty();
    let mut site = form.to_site_with_name(form.name.trim());
    if !explicit {
        // 未填名称时由域名派生，冲突则追加序号。
        let base = site_name_from_host(form.host.as_deref().unwrap_or_default());
        site.name = base.clone();
        let mut index = 2;
        while taken(&cfg, &site.name, previous) {
            site.name = format!("{base}-{index}");
            index += 1;
        }
    } else if taken(&cfg, &site.name, previous) {
        return Err(format!("站点名称已存在: {}", site.name));
    }
    // 手动证书必须已存在，且覆盖该站点域名。
    if site.https.mode == "manual" {
        let cert_name = site.https.cert_name.clone().unwrap_or_default();
        let Some(cert) = state
            .store
            .get_cert(&cert_name)
            .map_err(|e| format!("读取证书失败: {e}"))?
        else {
            return Err(format!("证书不存在: {cert_name}"));
        };
        if let Some(host) = &site.match_rule.host {
            if !cert_covers_domain(&cert.domain, host) {
                return Err(format!(
                    "证书 {} 的域名 {} 不覆盖站点域名 {}",
                    cert_name, cert.domain, host
                ));
            }
        }
    }
    Ok(site)
}

/// 新建站点（写 conf.d 片段 + 热生效）。
async fn create_site(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(form): Json<SiteInput>,
) -> Response {
    let session = match require_role(&state, &headers, Role::Editor) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_csrf(&state, &headers, &session) {
        return resp;
    }
    let site = match prepare_site(&state, &form, None) {
        Ok(site) => site,
        Err(msg) => {
            let _ = state
                .store
                .audit(&session.username, "site.create.invalid", &msg);
            return fail(StatusCode::BAD_REQUEST, &msg);
        }
    };
    match write_site(&state.config_path, &site, None) {
        Ok(cfg) => {
            state.cfg.replace(cfg.clone());
            let _ = crate::acme::reconcile_tls(&cfg, &state.store, &state.cert_resolver);
            let _ = state
                .store
                .audit(&session.username, "site.create", &site.name);
            ok_body(json!({ "site": site.name }))
        }
        Err(e) => {
            let msg = format!("{e:#}");
            let _ = state
                .store
                .audit(&session.username, "site.create.invalid", &msg);
            fail(StatusCode::BAD_REQUEST, &msg)
        }
    }
}

/// 修改站点（支持改名：删除旧片段条目）。
async fn update_site(
    State(state): State<AdminState>,
    AxumPath(name): AxumPath<String>,
    headers: HeaderMap,
    Json(form): Json<SiteInput>,
) -> Response {
    let session = match require_role(&state, &headers, Role::Editor) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_csrf(&state, &headers, &session) {
        return resp;
    }
    let site = match prepare_site(&state, &form, Some(&name)) {
        Ok(site) => site,
        Err(msg) => {
            let _ = state
                .store
                .audit(&session.username, "site.update.invalid", &msg);
            return fail(StatusCode::BAD_REQUEST, &msg);
        }
    };
    match write_site(&state.config_path, &site, Some(&name)) {
        Ok(cfg) => {
            state.cfg.replace(cfg.clone());
            let _ = crate::acme::reconcile_tls(&cfg, &state.store, &state.cert_resolver);
            let _ = state
                .store
                .audit(&session.username, "site.update", &site.name);
            ok_body(json!({ "site": site.name }))
        }
        Err(e) => {
            let msg = format!("{e:#}");
            let _ = state
                .store
                .audit(&session.username, "site.update.invalid", &msg);
            fail(StatusCode::BAD_REQUEST, &msg)
        }
    }
}

/// 删除站点（同时移除 conf.d 中的条目）。
async fn remove_site(
    State(state): State<AdminState>,
    AxumPath(name): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let session = match require_role(&state, &headers, Role::Editor) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_csrf(&state, &headers, &session) {
        return resp;
    }
    match delete_site(&state.config_path, &name) {
        Ok(cfg) => {
            state.cfg.replace(cfg.clone());
            let _ = crate::acme::reconcile_tls(&cfg, &state.store, &state.cert_resolver);
            let _ = state.store.audit(&session.username, "site.delete", &name);
            ok_body(json!({ "deleted": name }))
        }
        Err(e) => {
            let msg = format!("{e:#}");
            let _ = state
                .store
                .audit(&session.username, "site.delete.invalid", &msg);
            fail(StatusCode::BAD_REQUEST, &msg)
        }
    }
}

/// 单个站点详情（编辑表单回填）。
async fn api_site_detail(
    State(state): State<AdminState>,
    AxumPath(name): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    let cfg = state.cfg.get();
    let Some(site) = cfg.sites.iter().find(|s| s.name == name) else {
        return fail(StatusCode::NOT_FOUND, "站点不存在");
    };
    ok_body(json!({
        "name": site.name,
        "enabled": site.enabled,
        "host": site.match_rule.host,
        "host_wildcard": site.match_rule.host_wildcard,
        "host_regex": site.match_rule.host_regex,
        "path_prefix": site.match_rule.path_prefix,
        "path_wildcard": site.match_rule.path_wildcard,
        "path_regex": site.match_rule.path_regex,
        "url": site.to.url,
        "upstreams": site.to.upstreams,
        "https_mode": site.https.mode,
        "cert_name": site.https.cert_name,
        "redirect_http": site.https.redirect_http,
        "websocket": site.options.websocket.unwrap_or(cfg.main.defaults.websocket),
        "gzip": site.options.gzip,
    }))
}

// ---------------------------------------------------------------------------
// 证书
// ---------------------------------------------------------------------------

/// 引用了某证书的站点名列表。
fn cert_references(cfg: &RuntimeConfig, cert_name: &str) -> Vec<String> {
    cfg.sites
        .iter()
        .filter(|s| {
            s.https.cert_name.as_deref() == Some(cert_name)
                || (s.https.mode == "acme" && cert_name == format!("acme__{}", s.name))
        })
        .map(|s| s.name.clone())
        .collect()
}

/// 证书列表（.nodb 真源 + 引用关系）。
async fn api_certs(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    let cfg = state.cfg.get();
    let certs = match state.store.list_certs() {
        Ok(list) => list,
        Err(e) => {
            return fail(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("读取证书失败: {e}"),
            );
        }
    };
    let items: Vec<Value> = certs
        .iter()
        .map(|c| {
            json!({
                "name": c.name,
                "domain": c.domain,
                "source": c.source,
                "status": c.status,
                "not_before": c.not_before,
                "not_after": c.not_after,
                "days_left": days_left(&c.not_after),
                "last_error": c.last_error,
                "referenced_by": cert_references(&cfg, &c.name),
            })
        })
        .collect();
    ok_body(json!({ "certs": items }))
}

/// 导入证书（文件 -> .nodb 的唯一入口之一：面板上传）。
async fn import_cert(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(form): Json<CertImportForm>,
) -> Response {
    let session = match require_role(&state, &headers, Role::Editor) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_csrf(&state, &headers, &session) {
        return resp;
    }
    let name = form.name.trim().to_string();
    if name.is_empty() {
        return fail(StatusCode::BAD_REQUEST, "证书名不能为空");
    }
    // 有效期解析失败说明 PEM 不可用，直接拒绝。
    let (not_before, not_after) = match tls::cert_validity(form.cert_pem.as_bytes()) {
        Ok(v) => v,
        Err(e) => return fail(StatusCode::BAD_REQUEST, &format!("证书解析失败: {e:#}")),
    };
    if let Err(e) = tls::load_pem_from_bytes(form.cert_pem.as_bytes(), form.key_pem.as_bytes()) {
        return fail(StatusCode::BAD_REQUEST, &format!("证书/私钥不匹配: {e:#}"));
    }
    let cfg = state.cfg.get();
    let now = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| String::new());
    let record = CertRecord {
        name: name.clone(),
        domain: form.domain.trim().to_string(),
        source: "manual_upload".to_string(),
        cert_pem: form.cert_pem,
        key_pem: form.key_pem,
        chain_pem: String::new(),
        not_before,
        not_after,
        status: "active".to_string(),
        last_error: String::new(),
        created_at: now.clone(),
        updated_at: now,
    };
    if let Err(e) = state.store.upsert_cert(&record) {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("写入证书失败: {e}"),
        );
    }
    // 派生 PEM（可失败：真源已落库，运行态从 DB 读取）。
    let _ = tls::materialize_cert_files(
        &cfg.main.lets_encrypt.certs_dir,
        &record.name,
        &record.cert_pem,
        &record.key_pem,
    );
    // 立即把新证书绑到引用它的站点（无需重启）。
    let _ = crate::acme::reconcile_tls(&cfg, &state.store, &state.cert_resolver);
    let _ = state
        .store
        .audit(&session.username, "cert.import", &record.domain);
    ok_body(json!({ "name": record.name }))
}

/// 删除证书（被站点引用时拒绝）。
async fn remove_cert(
    State(state): State<AdminState>,
    AxumPath(name): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let session = match require_role(&state, &headers, Role::Editor) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_csrf(&state, &headers, &session) {
        return resp;
    }
    let cfg = state.cfg.get();
    let refs = cert_references(&cfg, &name);
    if !refs.is_empty() {
        return fail(
            StatusCode::CONFLICT,
            &format!("证书仍被站点引用: {}", refs.join(", ")),
        );
    }
    match state.store.delete_cert(&name) {
        Ok(()) => {
            let _ = state.store.audit(&session.username, "cert.delete", &name);
            ok_body(json!({ "deleted": name }))
        }
        Err(e) => fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("删除证书失败: {e}"),
        ),
    }
}

/// 立即续期：按证书记录的域名重新走一次 HTTP-01 签发。
async fn renew_cert(
    State(state): State<AdminState>,
    AxumPath(name): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let session = match require_role(&state, &headers, Role::Editor) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_csrf(&state, &headers, &session) {
        return resp;
    }
    let record = match state.store.get_cert(&name) {
        Ok(Some(cert)) => cert,
        Ok(None) => return fail(StatusCode::NOT_FOUND, "证书不存在"),
        Err(e) => {
            return fail(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("读取证书失败: {e}"),
            );
        }
    };
    if record.source != "acme" {
        return fail(StatusCode::BAD_REQUEST, "只有自动签发的证书支持续期");
    }
    let domain = record.domain.trim().to_string();
    if domain.is_empty() {
        return fail(StatusCode::BAD_REQUEST, "证书记录缺少域名");
    }
    let cfg = state.cfg.get();
    if let Err(reason) = crate::acme::ready_reason(&cfg) {
        return fail(StatusCode::BAD_REQUEST, &reason);
    }
    let issue = crate::acme::issue_cert(
        &cfg,
        &state.store,
        &state.challenges,
        &state.cert_resolver,
        &domain,
        &name,
        &name,
    );
    match tokio::time::timeout(Duration::from_secs(150), issue).await {
        Ok(Ok(())) => {
            let _ = state.store.audit(&session.username, "cert.renew", &name);
            ok_body(cert_json(&state, &name))
        }
        Ok(Err(e)) => {
            let msg = format!("续期失败: {e:#}");
            let _ = state
                .store
                .audit(&session.username, "cert.renew.error", &msg);
            fail(StatusCode::BAD_GATEWAY, &msg)
        }
        Err(_) => fail(
            StatusCode::GATEWAY_TIMEOUT,
            "续期超时，请稍后在证书列表查看状态",
        ),
    }
}

/// 面板申请单域名证书（HTTP-01，独立于站点）。
async fn apply_cert(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(form): Json<ApplyCertForm>,
) -> Response {
    let session = match require_role(&state, &headers, Role::Editor) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_csrf(&state, &headers, &session) {
        return resp;
    }
    let domain = form.domain.trim().to_lowercase();
    if domain.is_empty() {
        return fail(StatusCode::BAD_REQUEST, "域名不能为空");
    }
    if domain.contains('*') {
        return fail(
            StatusCode::BAD_REQUEST,
            "泛域名证书需要 DNS-01 验证，当前版本不支持；请为每个子域名单独申请",
        );
    }
    if domain.parse::<std::net::IpAddr>().is_ok() || !domain.contains('.') {
        return fail(
            StatusCode::BAD_REQUEST,
            "请填写完整域名，例如 test.example.com",
        );
    }
    if domain.contains('/') || domain.contains(char::is_whitespace) {
        return fail(StatusCode::BAD_REQUEST, "域名格式不合法");
    }
    let cfg = state.cfg.get();
    if let Err(reason) = crate::acme::ready_reason(&cfg) {
        return fail(StatusCode::BAD_REQUEST, &reason);
    }
    let cert_name = crate::acme::cert_name_for_domain(&domain);
    let issue = crate::acme::issue_cert(
        &cfg,
        &state.store,
        &state.challenges,
        &state.cert_resolver,
        &domain,
        &cert_name,
        &domain,
    );
    match tokio::time::timeout(Duration::from_secs(150), issue).await {
        Ok(Ok(())) => {
            let _ = state.store.audit(&session.username, "cert.apply", &domain);
            ok_body(cert_json(&state, &cert_name))
        }
        Ok(Err(e)) => {
            let msg = format!("签发失败: {e:#}");
            let _ = state
                .store
                .audit(&session.username, "cert.apply.error", &msg);
            fail(StatusCode::BAD_GATEWAY, &msg)
        }
        Err(_) => fail(
            StatusCode::GATEWAY_TIMEOUT,
            "签发超时：请确认域名已解析到本机，且公网 80 端口可达",
        ),
    }
}

/// 证书摘要 JSON（申请/续期成功后回传）。
fn cert_json(state: &AdminState, name: &str) -> Value {
    let record = state.store.get_cert(name).ok().flatten();
    match record {
        Some(cert) => json!({
            "name": cert.name,
            "domain": cert.domain,
            "source": cert.source,
            "status": cert.status,
            "not_before": cert.not_before,
            "not_after": cert.not_after,
            "days_left": days_left(&cert.not_after),
        }),
        None => json!({ "name": name }),
    }
}

/// 当前会话信息（SPA 启动时调用，判断初始化/登录/CSRF）。
async fn auth_me(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let initialized = match state.store.has_admin() {
        Ok(v) => v,
        Err(e) => {
            return fail(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("读取状态失败: {e}"),
            );
        }
    };
    let session = if initialized {
        current_user(&state, &headers)
    } else {
        None
    };
    ok_body(json!({
        "initialized": initialized,
        "version": env!("CARGO_PKG_VERSION"),
        "user": session.as_ref().map(|s| json!({
            "username": s.username,
            "role": s.role,
            "csrf": s.csrf,
        })),
    }))
}

/// 初始化管理员（仅首次允许）。
async fn setup_admin(State(state): State<AdminState>, Json(form): Json<SetupForm>) -> Response {
    match state.store.has_admin() {
        Ok(true) => return fail(StatusCode::FORBIDDEN, "管理员已存在，初始化接口已关闭"),
        Ok(false) => {}
        Err(e) => {
            return fail(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("读取状态失败: {e}"),
            );
        }
    }
    if form.username.trim().is_empty() || form.password.len() < 8 {
        return fail(StatusCode::BAD_REQUEST, "用户名不能为空，密码至少 8 位");
    }
    if let Err(e) = state.store.ensure_admin(&form.username, &form.password) {
        return fail(StatusCode::BAD_REQUEST, &format!("初始化失败: {e}"));
    }
    let _ = state
        .store
        .audit(&form.username, "auth.setup", "初始化管理员");
    ok_body(json!({ "initialized": true }))
}

/// 登录并写入会话 Cookie。
async fn login(
    State(state): State<AdminState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(form): Json<LoginForm>,
) -> Response {
    match state.store.has_admin() {
        Ok(false) => return fail(StatusCode::FORBIDDEN, "系统未初始化，请先创建管理员"),
        Ok(true) => {}
        Err(e) => {
            return fail(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("读取状态失败: {e}"),
            );
        }
    }

    // 登录限速：按「用户名 + 来源 IP」统计，阈值来自 [admin] 配置。
    let policy = LoginPolicy::from_config(&state.cfg.get());
    let key = format!("{}|{}", form.username.trim().to_lowercase(), peer.ip());
    if let Err(retry_after) = state
        .login_guard
        .lock()
        .unwrap()
        .check_and_touch(&key, &policy)
    {
        let msg = format!("登录尝试过于频繁，请在 {retry_after} 秒后重试");
        let _ = state.store.audit(&form.username, "auth.locked", &msg);
        return too_many(retry_after, &msg);
    }

    let user = match state.store.verify_login(&form.username, &form.password) {
        Ok(Some(u)) => u,
        Ok(None) => {
            let locked = state
                .login_guard
                .lock()
                .unwrap()
                .record_failure(&key, &policy);
            let _ = state
                .store
                .audit(&form.username, "auth.login.failed", "用户名或密码错误");
            if locked {
                let secs = policy.lock.as_secs();
                let _ = state.store.audit(
                    &form.username,
                    "auth.locked",
                    &format!("连续失败达到上限，锁定 {secs} 秒"),
                );
            }
            return fail(StatusCode::UNAUTHORIZED, "用户名或密码错误");
        }
        Err(e) => return fail(StatusCode::INTERNAL_SERVER_ERROR, &format!("登录失败: {e}")),
    };

    state.login_guard.lock().unwrap().clear(&key);
    let session = match state.store.create_session(&user, 24) {
        Ok(s) => s,
        Err(e) => {
            return fail(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("创建会话失败: {e}"),
            );
        }
    };
    let _ = state
        .store
        .audit(&user.username, "auth.login.success", "登录成功");

    let mut cookie = Cookie::new("inlet_session", session.token.clone());
    cookie.set_path("/");
    cookie.set_http_only(true);
    cookie.set_same_site(SameSite::Lax);
    if state.cfg.get().main.admin.require_https {
        cookie.set_secure(true);
    }

    let mut resp = ok_body(json!({
        "user": { "username": user.username, "role": user.role, "csrf": session.csrf }
    }));
    if let Ok(value) = axum::http::HeaderValue::from_str(&cookie.to_string()) {
        resp.headers_mut().insert(header::SET_COOKIE, value);
    }
    resp
}

/// 退出登录：服务端删除会话 + 清理 Cookie。
async fn logout(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if let Some(token) = session_token(&headers) {
        let _ = state.store.delete_session(&token);
    }
    let mut cookie = Cookie::new("inlet_session", "");
    cookie.set_path("/");
    cookie.set_http_only(true);
    cookie.set_same_site(SameSite::Lax);
    cookie.set_max_age(cookie::time::Duration::seconds(0));
    let mut resp = ok_body(json!({ "loggedOut": true }));
    if let Ok(value) = axum::http::HeaderValue::from_str(&cookie.to_string()) {
        resp.headers_mut().insert(header::SET_COOKIE, value);
    }
    resp
}

/// 状态接口（需登录）。
async fn api_status(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    let cfg = state.cfg.get();
    ok_body(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "listen": {
            "http": state.bound.http,
            "https": state.bound.https,
            "admin": state.bound.admin,
        },
        "config": {
            "http": cfg.main.ports.http,
            "https": cfg.main.ports.https,
            "admin": cfg.main.admin.listen,
        },
        "acme": {
            "enabled": cfg.main.lets_encrypt.enabled,
            "email": cfg.main.lets_encrypt.email,
            "mode": cfg.main.lets_encrypt.mode,
            "renew_before_days": cfg.main.lets_encrypt.renew_before_days,
            "status": acme_status(&state),
        },
        "certs": cert_summaries(&state, &cfg),
        "sites": site_summaries(&cfg),
        "db": cfg.main.state.db,
    }))
}

/// 站点列表接口（需登录）。
async fn api_sites(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    ok_body(json!({ "sites": site_summaries(&state.cfg.get()) }))
}

/// 用户列表接口（需管理员）。
async fn api_users(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_admin(&state, &headers) {
        return resp;
    }
    match state.store.list_users() {
        Ok(users) => {
            let safe: Vec<Value> = users
                .into_iter()
                .map(|u| {
                    json!({
                        "id": u.id,
                        "username": u.username,
                        "role": u.role,
                        "enabled": u.enabled,
                        "created_at": u.created_at,
                    })
                })
                .collect();
            ok_body(json!({ "users": safe }))
        }
        Err(e) => fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("读取用户失败: {e}"),
        ),
    }
}

/// 用户对外视图（剔除密码哈希）。
fn user_view(user: &UserRecord) -> Value {
    json!({
        "id": user.id,
        "username": user.username,
        "role": user.role,
        "enabled": user.enabled,
        "created_at": user.created_at,
    })
}

/// 新建用户（需管理员）。
async fn create_user(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(form): Json<UserCreateForm>,
) -> Response {
    let session = match require_admin(&state, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_csrf(&state, &headers, &session) {
        return resp;
    }
    let username = form.username.trim();
    if username.is_empty() || username.len() > 64 {
        return fail(StatusCode::BAD_REQUEST, "用户名长度需在 1-64 之间");
    }
    if form.password.len() < 8 {
        return fail(StatusCode::BAD_REQUEST, "密码至少 8 位");
    }
    let role = match form.role.as_deref().map(Role::parse) {
        None => Role::Viewer,
        Some(Some(role)) => role,
        Some(None) => return fail(StatusCode::BAD_REQUEST, "角色只能是 admin/editor/viewer"),
    };
    let password_hash = match hash_password(&form.password) {
        Ok(hash) => hash,
        Err(e) => return fail(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    };
    let user = UserRecord {
        id: uuid::Uuid::new_v4().to_string(),
        username: username.to_string(),
        password_hash,
        role: role.as_str().to_string(),
        enabled: true,
        created_at: time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default(),
    };
    match state.store.insert_user(&user) {
        Ok(()) => {
            let _ = state.store.audit(
                &session.username,
                "user.create",
                &format!("创建用户 {} 角色 {}", user.username, user.role),
            );
            ok_body(json!({ "user": user_view(&user) }))
        }
        Err(e) => fail(StatusCode::CONFLICT, &format!("{e:#}")),
    }
}

/// 修改用户：密码/角色/启停；禁止自我修改与移除最后一个管理员。
async fn update_user(
    State(state): State<AdminState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(form): Json<UserPatchForm>,
) -> Response {
    let session = match require_admin(&state, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_csrf(&state, &headers, &session) {
        return resp;
    }
    let Some(target) = state.store.get_user(&id).unwrap_or(None) else {
        return fail(StatusCode::NOT_FOUND, "用户不存在");
    };
    if target.id == session.user_id {
        return fail(
            StatusCode::CONFLICT,
            "不能通过用户管理修改自己，请使用「我的帐号」",
        );
    }
    let role = match form.role.as_deref().map(Role::parse) {
        None => None,
        Some(Some(role)) => Some(role),
        Some(None) => return fail(StatusCode::BAD_REQUEST, "角色只能是 admin/editor/viewer"),
    };
    // 降级或禁用会减少可用管理员数量，必须保留至少一个。
    let loses_admin = target.role == Role::Admin.as_str()
        && target.enabled
        && (role.is_some_and(|r| r != Role::Admin) || form.enabled == Some(false));
    if loses_admin {
        match state.store.count_enabled_admins() {
            Ok(count) if count <= 1 => {
                return fail(StatusCode::CONFLICT, "必须保留至少一个启用的管理员");
            }
            Ok(_) => {}
            Err(e) => return fail(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
        }
    }
    if let Some(password) = &form.password {
        if password.len() < 8 {
            return fail(StatusCode::BAD_REQUEST, "密码至少 8 位");
        }
    }
    // 会话里冗余了角色，角色/密码/启停变化都必须让旧会话失效。
    let invalidate = form.password.is_some() || role.is_some() || form.enabled.is_some();
    match state.store.update_user(
        &id,
        form.password.as_deref(),
        role.map(Role::as_str),
        form.enabled,
    ) {
        Ok(updated) => {
            if invalidate {
                let _ = state.store.delete_sessions_for_user(&updated.id, None);
            }
            let _ = state.store.audit(
                &session.username,
                "user.update",
                &format!(
                    "更新用户 {} role={:?} enabled={:?} password={}",
                    updated.username,
                    role.map(Role::as_str),
                    form.enabled,
                    if form.password.is_some() {
                        "changed"
                    } else {
                        "unchanged"
                    }
                ),
            );
            ok_body(json!({ "user": user_view(&updated) }))
        }
        Err(e) => fail(StatusCode::BAD_REQUEST, &format!("{e:#}")),
    }
}

/// 删除用户（禁止删除自己与最后一个管理员）。
async fn delete_user(
    State(state): State<AdminState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let session = match require_admin(&state, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_csrf(&state, &headers, &session) {
        return resp;
    }
    let Some(target) = state.store.get_user(&id).unwrap_or(None) else {
        return fail(StatusCode::NOT_FOUND, "用户不存在");
    };
    if target.id == session.user_id {
        return fail(StatusCode::CONFLICT, "不能删除自己");
    }
    if target.role == Role::Admin.as_str() && target.enabled {
        match state.store.count_enabled_admins() {
            Ok(count) if count <= 1 => {
                return fail(StatusCode::CONFLICT, "必须保留至少一个启用的管理员");
            }
            Ok(_) => {}
            Err(e) => return fail(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
        }
    }
    let _ = state.store.delete_sessions_for_user(&target.id, None);
    match state.store.delete_user(&target.id) {
        Ok(()) => {
            let _ = state.store.audit(
                &session.username,
                "user.delete",
                &format!("删除用户 {}", target.username),
            );
            ok_body(json!({ "deleted": target.username }))
        }
        Err(e) => fail(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    }
}

/// 修改自己的密码：校验旧密码，失效其它会话，轮换当前会话。
async fn change_password(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(form): Json<PasswordForm>,
) -> Response {
    let session = match require_auth(&state, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_csrf(&state, &headers, &session) {
        return resp;
    }
    match state.store.verify_login(&session.username, &form.current) {
        Ok(Some(_)) => {}
        Ok(None) => return fail(StatusCode::UNAUTHORIZED, "当前密码不正确"),
        Err(e) => return fail(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    }
    if form.new.len() < 8 {
        return fail(StatusCode::BAD_REQUEST, "新密码至少 8 位");
    }
    if form.new == form.current {
        return fail(StatusCode::BAD_REQUEST, "新密码不能与当前密码相同");
    }
    let user = match state
        .store
        .update_user(&session.user_id, Some(&form.new), None, None)
    {
        Ok(user) => user,
        Err(e) => return fail(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    };
    // 保留当前会话，其余全部失效。
    let _ = state
        .store
        .delete_sessions_for_user(&user.id, Some(&session.token));
    // 轮换当前会话 token，旧 token 立即作废。
    let _ = state.store.delete_session(&session.token);
    let fresh = match state.store.create_session(&user, 24) {
        Ok(s) => s,
        Err(e) => return fail(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    };
    let _ = state.store.audit(
        &user.username,
        "user.password",
        "修改自己的密码，其它会话已失效",
    );
    let mut resp = ok_body(json!({
        "user": { "username": user.username, "role": user.role, "csrf": fresh.csrf }
    }));
    attach_session_cookie(&state, &mut resp, &fresh.token);
    resp
}

/// 退出所有设备。
async fn logout_all(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let session = match require_auth(&state, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_csrf(&state, &headers, &session) {
        return resp;
    }
    let removed = state
        .store
        .delete_sessions_for_user(&session.user_id, None)
        .unwrap_or(0);
    let _ = state.store.audit(
        &session.username,
        "auth.logout_all",
        &format!("退出所有设备，失效会话 {removed} 个"),
    );
    let mut resp = ok_body(json!({ "removed": removed }));
    attach_session_cookie(&state, &mut resp, "");
    resp
}

/// 当前用户的会话列表（token 打码）。
async fn api_my_sessions(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let session = match require_auth(&state, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let sessions = match state.store.list_sessions_for_user(&session.user_id) {
        Ok(list) => list,
        Err(e) => return fail(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    };
    let items: Vec<Value> = sessions
        .iter()
        .map(|s| {
            let tail = s.token.len().saturating_sub(6);
            json!({
                "id": format!("…{}", &s.token[tail..]),
                "created_at": s.created_at,
                "expires_at": s.expires_at,
                "current": s.token == session.token,
            })
        })
        .collect();
    ok_body(json!({ "sessions": items }))
}

/// 写入会话 Cookie（`token` 为空表示清除）。
fn attach_session_cookie(state: &AdminState, resp: &mut Response, token: &str) {
    let mut cookie = Cookie::new("inlet_session", token.to_string());
    cookie.set_path("/");
    cookie.set_http_only(true);
    cookie.set_same_site(SameSite::Lax);
    match token.is_empty() {
        true => cookie.set_max_age(cookie::time::Duration::seconds(0)),
        false => {
            if state.cfg.get().main.admin.require_https {
                cookie.set_secure(true);
            }
        }
    }
    if let Ok(value) = HeaderValue::from_str(&cookie.to_string()) {
        resp.headers_mut().insert(header::SET_COOKIE, value);
    }
}

/// 读取运行设置（端口 + 默认代理行为）。
async fn api_settings(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_admin(&state, &headers) {
        return resp;
    }
    let cfg = state.cfg.get();
    ok_body(json!({
        "settings": runtime_settings_view(&cfg, &state.bound),
    }))
}

/// 保存运行设置（defaults 立即生效，端口改动需重启）。
async fn save_settings(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(settings): Json<RuntimeSettings>,
) -> Response {
    let session = match require_admin(&state, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_csrf(&state, &headers, &session) {
        return resp;
    }
    let before = state.cfg.get();
    let ports_changed = before.main.ports.http != settings.http_port
        || before.main.ports.https != settings.https_port;
    match apply_runtime_settings(&state.config_path, &settings) {
        Ok(cfg) => {
            state.cfg.replace(cfg.clone());
            state.traffic.reconfigure(&cfg.main.observability);
            let _ = state.store.audit(
                &session.username,
                "settings.update",
                &format!(
                    "http={} https={} connect_timeout={}s upstream_timeout={}s max_body={}MB gzip={} websocket={} forward_headers={} memory_events={} retention_days={} max_file_mb={}",
                    settings.http_port,
                    settings.https_port,
                    settings.connect_timeout_secs,
                    settings.upstream_timeout_secs,
                    settings.max_body_mb,
                    settings.gzip,
                    settings.websocket,
                    settings.forward_headers,
                    settings.memory_events,
                    settings.retention_days,
                    settings.max_file_mb
                ),
            );
            if ports_changed {
                let _ = state.store.audit(
                    &session.username,
                    "settings.restart_required",
                    "端口已变更，需重启进程后生效",
                );
            }
            ok_body(json!({
                "settings": runtime_settings_view(&cfg, &state.bound),
                "restart_required": ports_changed,
            }))
        }
        Err(e) => {
            let msg = format!("{e:#}");
            let _ = state
                .store
                .audit(&session.username, "settings.update.invalid", &msg);
            fail(StatusCode::BAD_REQUEST, &msg)
        }
    }
}

/// 运行设置的展示视图。
fn runtime_settings_view(cfg: &RuntimeConfig, bound: &BoundAddrs) -> Value {
    json!({
        "http_port": cfg.main.ports.http,
        "https_port": cfg.main.ports.https,
        "connect_timeout_secs": cfg.main.defaults.connect_timeout_secs,
        "upstream_timeout_secs": cfg.main.defaults.upstream_timeout_secs,
        "max_body_mb": cfg.main.defaults.max_body_mb,
        "gzip": cfg.main.defaults.gzip,
        "websocket": cfg.main.defaults.websocket,
        "forward_headers": cfg.main.defaults.forward_headers,
        "memory_events": cfg.main.observability.memory_events,
        "suspicious_404_window_secs": cfg.main.observability.suspicious_404_window_secs,
        "suspicious_404_threshold": cfg.main.observability.suspicious_404_threshold,
        "retention_days": cfg.main.observability.retention_days,
        "max_file_mb": cfg.main.observability.max_file_mb,
        "listen": { "http": bound.http, "https": bound.https, "admin": bound.admin },
    })
}

/// 审计分页查询参数。
#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    /// 每页条数（默认 50，上限 200）。
    pub limit: Option<usize>,
    /// 偏移量（默认 0）。
    pub offset: Option<usize>,
    /// 动作类型前缀过滤（如 site、cert、auth）。
    pub kind: Option<String>,
}

/// 审计列表接口（需管理员，支持分页与类型过滤）。
async fn api_audits(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Response {
    if let Err(resp) = require_admin(&state, &headers) {
        return resp;
    }
    let audits = match state.store.list_audits() {
        Ok(list) => list,
        Err(e) => {
            return fail(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("读取审计失败: {e}"),
            );
        }
    };
    let kind = query.kind.unwrap_or_default();
    let filtered: Vec<_> = audits
        .into_iter()
        .filter(|a| kind.is_empty() || a.action.starts_with(&kind))
        .collect();
    let total = filtered.len();
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0);
    let items: Vec<_> = filtered.into_iter().skip(offset).take(limit).collect();
    ok_body(json!({ "items": items, "total": total, "limit": limit, "offset": offset }))
}

// ---------------------------------------------------------------------------
// 访问洞察
// ---------------------------------------------------------------------------

/// 访问洞察增量流查询参数。
#[derive(Debug, Deserialize)]
pub struct TrafficStreamQuery {
    /// 上次看到的序号（只返回更大的事件）。
    pub since: Option<u64>,
    /// 返回条数（默认 100，上限 500）。
    pub limit: Option<usize>,
}

/// 实时访问事件流（需管理员）。
async fn api_traffic_stream(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Query(query): Query<TrafficStreamQuery>,
) -> Response {
    if let Err(resp) = require_admin(&state, &headers) {
        return resp;
    }
    let items = state
        .traffic
        .stream(query.since.unwrap_or(0), query.limit.unwrap_or(100));
    ok_body(json!({ "items": items }))
}

/// 历史查询参数（与 TrafficQuery 字段一致）。
#[derive(Debug, Deserialize)]
pub struct TrafficQueryParams {
    /// 归档日期（空表示当天）。
    pub date: Option<String>,
    /// IP 子串。
    pub ip: Option<String>,
    /// Host 子串。
    pub host: Option<String>,
    /// 路径子串。
    pub path: Option<String>,
    /// 状态码。
    pub status: Option<u16>,
    /// 站点子串。
    pub site: Option<String>,
    /// 规则名。
    pub rule: Option<String>,
    /// 条数。
    pub limit: Option<usize>,
    /// 偏移。
    pub offset: Option<usize>,
    /// 导出格式（csv/json，仅导出接口使用）。
    pub format: Option<String>,
}

/// 历史访问查询（需管理员，返回分页信息）。
async fn api_traffic_query(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Query(params): Query<TrafficQueryParams>,
) -> Response {
    if let Err(resp) = require_admin(&state, &headers) {
        return resp;
    }
    let query = traffic_query_from(&params);
    match state.traffic.query(&query) {
        Ok(result) => ok_body(json!(result)),
        Err(e) => fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("查询访问日志失败: {e}"),
        ),
    }
}

/// 将查询参数转为内部查询条件（limit 默认 100）。
fn traffic_query_from(params: &TrafficQueryParams) -> crate::observability::traffic::TrafficQuery {
    crate::observability::traffic::TrafficQuery {
        date: params.date.clone().unwrap_or_default(),
        ip: params.ip.clone().unwrap_or_default(),
        host: params.host.clone().unwrap_or_default(),
        path: params.path.clone().unwrap_or_default(),
        status: params.status,
        site: params.site.clone().unwrap_or_default(),
        rule: params.rule.clone().unwrap_or_default(),
        limit: params.limit.unwrap_or(100),
        offset: params.offset.unwrap_or(0),
    }
}

/// 归档存储概览（需管理员）。
async fn api_traffic_storage(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_admin(&state, &headers) {
        return resp;
    }
    ok_body(json!(state.traffic.storage()))
}

/// 导出命中事件（CSV/JSON，需管理员；GET 不需 CSRF）。
async fn api_traffic_export(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Query(params): Query<TrafficQueryParams>,
) -> Response {
    if let Err(resp) = require_admin(&state, &headers) {
        return resp;
    }
    let query = traffic_query_from(&params);
    let events = match state.traffic.query_export(&query) {
        Ok(events) => events,
        Err(e) => {
            return fail(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("导出访问日志失败: {e}"),
            );
        }
    };
    let format = params.format.unwrap_or_else(|| "csv".to_string());
    let date = if query.date.is_empty() {
        "today".to_string()
    } else {
        query.date.clone()
    };
    if format == "json" {
        let body = serde_json::to_string_pretty(&events).unwrap_or_else(|_| "[]".to_string());
        return download_response(
            "application/json; charset=utf-8",
            &format!("access-{date}.json"),
            body,
        );
    }
    let mut csv =
        String::from("at,ip,via,host,method,path,status,duration_ms,site,upstream,ua,tls,rules\n");
    for e in &events {
        let fields = [
            e.at.clone(),
            e.ip.clone(),
            e.via.clone(),
            e.host.clone(),
            e.method.clone(),
            e.path.clone(),
            e.status.to_string(),
            e.duration_ms.to_string(),
            e.site.clone(),
            e.upstream.clone(),
            e.ua.clone(),
            e.tls.to_string(),
            e.rules.join("|"),
        ];
        let line: Vec<String> = fields.iter().map(|f| csv_field(f)).collect();
        csv.push_str(&line.join(","));
        csv.push('\n');
    }
    download_response(
        "text/csv; charset=utf-8",
        &format!("access-{date}.csv"),
        csv,
    )
}

/// 构造带下载头的文本响应。
fn download_response(content_type: &str, filename: &str, body: String) -> Response {
    let mut resp = body.into_response();
    if let Ok(value) = HeaderValue::from_str(content_type) {
        resp.headers_mut().insert(header::CONTENT_TYPE, value);
    }
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        resp.headers_mut()
            .insert(header::CONTENT_DISPOSITION, value);
    }
    resp
}

/// CSV 字段转义（含逗号/引号/换行时加引号并双写引号）。
fn csv_field(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

/// 访问概览统计（需管理员）。
async fn api_traffic_stats(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_admin(&state, &headers) {
        return resp;
    }
    ok_body(json!(state.traffic.stats()))
}

/// 可疑事件列表（需管理员）。
async fn api_traffic_events(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Query(params): Query<TrafficStreamQuery>,
) -> Response {
    if let Err(resp) = require_admin(&state, &headers) {
        return resp;
    }
    let limit = params.limit.unwrap_or(100);
    let items = state.traffic.suspicious_events(limit);
    ok_body(json!({ "items": items }))
}

/// 清空内存访问缓冲（需管理员 + CSRF；不删除磁盘归档）。
async fn api_traffic_clear(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let session = match require_admin(&state, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_csrf(&state, &headers, &session) {
        return resp;
    }
    state.traffic.clear();
    let _ = state
        .store
        .audit(&session.username, "traffic.clear", "清空访问洞察内存缓冲");
    ok_body(json!({ "cleared": true }))
}

/// 清空归档文件（需管理员 + CSRF；删除磁盘 JSONL，不重置当天聚合）。
async fn api_traffic_clear_archive(
    State(state): State<AdminState>,
    headers: HeaderMap,
) -> Response {
    let session = match require_admin(&state, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_csrf(&state, &headers, &session) {
        return resp;
    }
    let removed = state.traffic.purge_archives();
    let _ = state.store.audit(
        &session.username,
        "traffic.clear_archive",
        &format!("删除访问归档文件 {removed} 个"),
    );
    ok_body(json!({ "removed": removed }))
}

// ---------------------------------------------------------------------------
// IP 访问控制（白名单/黑名单/临时封禁）
// ---------------------------------------------------------------------------

/// IP 规则保存请求。
#[derive(Debug, Deserialize)]
pub struct IpRulesInput {
    /// 白名单（IP/CIDR）。
    pub whitelist: Vec<String>,
    /// 黑名单（IP/CIDR）。
    pub blacklist: Vec<String>,
    /// 命中可疑规则后的自动封禁秒数（0 关闭）。
    #[serde(default)]
    pub auto_ban_secs: u64,
}

/// 手动临时封禁请求。
#[derive(Debug, Deserialize)]
pub struct IpBanInput {
    /// 目标 IP。
    pub ip: String,
    /// 封禁秒数（默认 1 小时；0 表示永久）。
    pub secs: Option<u64>,
    /// 封禁原因。
    pub reason: Option<String>,
}

/// 构造 IP 访问控制视图。
fn security_ip_view(state: &AdminState) -> Value {
    let cfg = state.cfg.get();
    json!({
        "whitelist": cfg.main.security.ip_whitelist,
        "blacklist": cfg.main.security.ip_blacklist,
        "auto_ban_secs": cfg.main.security.auto_ban_secs,
        "bans": state.bans.list(),
    })
}

/// 读取 IP 访问控制现状（需管理员）。
async fn api_security_ip(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_admin(&state, &headers) {
        return resp;
    }
    ok_body(security_ip_view(&state))
}

/// 保存 IP 白名单/黑名单/自动封禁秒数（需管理员 + CSRF）。
async fn save_ip_rules(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(input): Json<IpRulesInput>,
) -> Response {
    let session = match require_admin(&state, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_csrf(&state, &headers, &session) {
        return resp;
    }
    let whitelist: Vec<String> = input
        .whitelist
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let blacklist: Vec<String> = input
        .blacklist
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    match apply_ip_rules(
        &state.config_path,
        &whitelist,
        &blacklist,
        input.auto_ban_secs,
    ) {
        Ok(cfg) => {
            state.cfg.replace(cfg);
            let _ = state.store.audit(
                &session.username,
                "security.ip_rules",
                &format!(
                    "白名单 {} 条，黑名单 {} 条，自动封禁 {}s",
                    whitelist.len(),
                    blacklist.len(),
                    input.auto_ban_secs
                ),
            );
            ok_body(security_ip_view(&state))
        }
        Err(e) => {
            let msg = format!("{e:#}");
            let _ = state
                .store
                .audit(&session.username, "security.ip_rules.invalid", &msg);
            fail(StatusCode::BAD_REQUEST, &msg)
        }
    }
}

/// 新增临时封禁（需管理员 + CSRF）。
async fn create_ip_ban(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(input): Json<IpBanInput>,
) -> Response {
    let session = match require_admin(&state, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_csrf(&state, &headers, &session) {
        return resp;
    }
    let secs = input.secs.unwrap_or(3600);
    let reason = input.reason.unwrap_or_else(|| "面板手动封禁".to_string());
    match state.bans.ban(&input.ip, secs, &reason) {
        Ok(record) => {
            let _ = state.store.audit(
                &session.username,
                "security.ip_ban",
                &format!("封禁 {}（{} 秒）：{}", record.ip, secs, reason),
            );
            ok_body(security_ip_view(&state))
        }
        Err(e) => fail(StatusCode::BAD_REQUEST, &format!("{e}")),
    }
}

/// 解除临时封禁（需管理员 + CSRF）。
async fn remove_ip_ban(
    State(state): State<AdminState>,
    AxumPath(ip): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let session = match require_admin(&state, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_csrf(&state, &headers, &session) {
        return resp;
    }
    match state.bans.unban(&ip) {
        Ok(()) => {
            let _ = state.store.audit(
                &session.username,
                "security.ip_unban",
                &format!("解除封禁 {ip}"),
            );
            ok_body(security_ip_view(&state))
        }
        Err(e) => fail(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
    }
}

/// 保存 ACME 设置（需管理员 + CSRF 头）。
async fn save_acme_settings(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(settings): Json<AcmeSettings>,
) -> Response {
    let session = match require_admin(&state, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    // CSRF 校验（不匹配即拒绝并审计）。
    let token = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if token.is_empty() || token != session.csrf {
        let _ = state.store.audit(
            &session.username,
            "settings.acme.csrf_reject",
            "CSRF 校验失败",
        );
        return fail(StatusCode::FORBIDDEN, "CSRF 校验失败，请刷新页面重试");
    }

    match apply_acme_settings(&state.config_path, &settings) {
        Ok(new_cfg) => {
            // 热替换：代理与 ACME 循环下一轮即生效（端口类变更仍需重启）。
            state.cfg.replace(new_cfg);
            let _ = state.store.audit(
                &session.username,
                "settings.acme.update",
                &format!(
                    "enabled={} mode={} email={} renew_before_days={}",
                    settings.enabled, settings.mode, settings.email, settings.renew_before_days
                ),
            );
            ok_body(json!({
                "acme": {
                    "enabled": settings.enabled,
                    "email": settings.email,
                    "mode": settings.mode,
                    "renew_before_days": settings.renew_before_days,
                }
            }))
        }
        Err(e) => {
            let msg = format!("{e:#}");
            let _ = state
                .store
                .audit(&session.username, "settings.acme.invalid", &msg);
            fail(StatusCode::BAD_REQUEST, &msg)
        }
    }
}

/// 读取 ACME 状态副本。
fn acme_status(state: &AdminState) -> AcmeStatus {
    state
        .acme_status
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default()
}

/// 证书摘要（来自 .nodb 真源，用于面板展示剩余天数）。
fn cert_summaries(state: &AdminState, cfg: &crate::config::RuntimeConfig) -> Vec<Value> {
    let mut out = Vec::new();
    for site in cfg
        .sites
        .iter()
        .filter(|s| s.enabled && s.https.mode != "off")
    {
        // manual 用站点声明名；acme 用约定名。
        let cert_name = if site.https.mode == "manual" {
            site.https.cert_name.clone()
        } else {
            Some(format!("acme__{}", site.name))
        };
        let Some(cert_name) = cert_name else { continue };
        let Ok(Some(cert)) = state.store.get_cert(&cert_name) else {
            continue;
        };
        out.push(json!({
            "site": site.name,
            "domain": cert.domain,
            "source": cert.source,
            "status": cert.status,
            "not_after": cert.not_after,
            "days_left": days_left(&cert.not_after),
            "last_error": cert.last_error,
        }));
    }
    out
}

/// 证书剩余天数（无法解析返回 null）。
fn days_left(not_after: &str) -> Option<i64> {
    let not_after = time::OffsetDateTime::parse(
        not_after.trim(),
        &time::format_description::well_known::Rfc3339,
    )
    .ok()?;
    Some((not_after - time::OffsetDateTime::now_utc()).whole_days())
}

/// 站点摘要（不含上游细节以外的敏感信息）。
fn site_summaries(cfg: &crate::config::RuntimeConfig) -> Vec<Value> {
    cfg.sites
        .iter()
        .map(|s| {
            json!({
                "name": s.name,
                "enabled": s.enabled,
                "host": s.match_rule.host,
                "host_wildcard": s.match_rule.host_wildcard,
                "host_regex": s.match_rule.host_regex,
                "path_prefix": s.match_rule.path_prefix,
                "path_wildcard": s.match_rule.path_wildcard,
                "path_regex": s.match_rule.path_regex,
                "upstream": s.to.display(),
                "upstreams": s.to.targets().iter().map(|t| json!({
                    "url": t.url,
                    "weight": t.weight,
                    "backup": t.backup,
                })).collect::<Vec<_>>(),
                "websocket": s.options.websocket.unwrap_or(cfg.main.defaults.websocket),
                "gzip": s.options.gzip.clone().unwrap_or_else(|| cfg.main.defaults.gzip.clone()),
                "https_mode": s.https.mode,
                "cert_name": s.https.cert_name,
                "redirect_http": s.https.redirect_http,
            })
        })
        .collect()
}

/// 校验登录状态并返回当前会话。
fn require_auth(state: &AdminState, headers: &HeaderMap) -> Result<SessionRecord, Response> {
    match state.store.has_admin() {
        Ok(false) => return Err(fail(StatusCode::FORBIDDEN, "系统未初始化，请先创建管理员")),
        Ok(true) => {}
        Err(e) => {
            return Err(fail(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("读取状态失败: {e}"),
            ));
        }
    }
    let Some(session) = current_user(state, headers) else {
        return Err(fail(StatusCode::UNAUTHORIZED, "未登录"));
    };
    Ok(session)
}

/// 面板角色（权限由低到高）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    /// 只读。
    Viewer,
    /// 可管理站点与证书。
    Editor,
    /// 全部权限。
    Admin,
}

impl Role {
    /// 解析角色字符串；非法值返回 None。
    pub fn parse(value: &str) -> Option<Role> {
        match value.trim() {
            "admin" => Some(Role::Admin),
            "editor" => Some(Role::Editor),
            "viewer" => Some(Role::Viewer),
            _ => None,
        }
    }

    /// 角色字符串（写入 .nodb 与审计）。
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Editor => "editor",
            Role::Viewer => "viewer",
        }
    }
}

/// 校验当前会话是否达到指定角色。
fn require_role(
    state: &AdminState,
    headers: &HeaderMap,
    min: Role,
) -> Result<SessionRecord, Response> {
    let session = require_auth(state, headers)?;
    let actual = Role::parse(&session.role).unwrap_or(Role::Viewer);
    if actual >= min {
        Ok(session)
    } else {
        Err(fail(StatusCode::FORBIDDEN, "权限不足"))
    }
}

/// 校验管理员权限（RBAC）。
fn require_admin(state: &AdminState, headers: &HeaderMap) -> Result<SessionRecord, Response> {
    let session = require_auth(state, headers)?;
    if session.role == "admin" {
        return Ok(session);
    }
    Err(fail(StatusCode::FORBIDDEN, "需要管理员权限"))
}

/// 从 Cookie 中取出会话 token。
fn session_token(headers: &HeaderMap) -> Option<String> {
    let cookie_header = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in cookie_header.split(';') {
        let trimmed = part.trim();
        if let Some(v) = trimmed.strip_prefix("inlet_session=") {
            return Some(v.to_string());
        }
    }
    None
}

/// 从 Cookie 中解析当前会话。
fn current_user(state: &AdminState, headers: &HeaderMap) -> Option<SessionRecord> {
    let token = session_token(headers)?;
    state.store.get_session(&token).ok().flatten()
}

impl LoginGuard {
    /// 检查是否允许登录尝试；被锁定时返回剩余秒数。
    fn check_and_touch(&mut self, key: &str, policy: &LoginPolicy) -> Result<(), u64> {
        let now = Instant::now();
        let entry = self
            .records
            .entry(key.to_string())
            .or_insert((0, now, None));
        if let Some(until) = entry.2 {
            if until > now {
                return Err(until.duration_since(now).as_secs().max(1));
            }
            *entry = (0, now, None);
        }
        if now.duration_since(entry.1) > policy.window {
            *entry = (0, now, None);
        }
        Ok(())
    }

    /// 记录一次失败；达到上限时开始锁定并返回 true。
    fn record_failure(&mut self, key: &str, policy: &LoginPolicy) -> bool {
        let now = Instant::now();
        let entry = self
            .records
            .entry(key.to_string())
            .or_insert((0, now, None));
        if now.duration_since(entry.1) > policy.window {
            *entry = (0, now, None);
        }
        entry.0 += 1;
        if entry.0 >= policy.max_attempts {
            entry.2 = Some(now + policy.lock);
            return true;
        }
        false
    }

    /// 登录成功后清理记录。
    fn clear(&mut self, key: &str) {
        self.records.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 角色解析与权限排序。
    #[test]
    fn parses_roles_by_rank() {
        assert_eq!(Role::parse("admin"), Some(Role::Admin));
        assert_eq!(Role::parse(" editor "), Some(Role::Editor));
        assert_eq!(Role::parse("viewer"), Some(Role::Viewer));
        assert_eq!(Role::parse("root"), None);
        assert!(Role::Admin > Role::Editor);
        assert!(Role::Editor > Role::Viewer);
    }

    /// 失败达到上限后锁定，窗口过期自动复位，成功登录清零。
    #[test]
    fn locks_after_failures() {
        let policy = LoginPolicy {
            max_attempts: 3,
            window: Duration::from_secs(600),
            lock: Duration::from_secs(900),
        };
        let mut guard = LoginGuard::default();
        assert!(guard.check_and_touch("alice|1.1.1.1", &policy).is_ok());
        assert!(!guard.record_failure("alice|1.1.1.1", &policy));
        assert!(!guard.record_failure("alice|1.1.1.1", &policy));
        assert!(guard.record_failure("alice|1.1.1.1", &policy));
        let retry = guard
            .check_and_touch("alice|1.1.1.1", &policy)
            .expect_err("应被锁定");
        assert!(retry > 0);
        // 不同用户名/IP 组合互不影响。
        assert!(guard.check_and_touch("bob|1.1.1.1", &policy).is_ok());
        guard.clear("alice|1.1.1.1");
        assert!(guard.check_and_touch("alice|1.1.1.1", &policy).is_ok());
    }
}
