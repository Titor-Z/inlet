use crate::config::RuntimeConfig;
use crate::state::StateStore;
use axum::{
    extract::{Form, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use cookie::{Cookie, SameSite};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// 面板共享状态。
#[derive(Clone)]
pub struct AdminState {
    /// 运行配置快照（只读）。
    pub cfg: RuntimeConfig,
    /// nosqlite 状态存储。
    pub store: StateStore,
    /// 登录限速器（内存态）。
    pub login_guard: Arc<Mutex<LoginGuard>>,
}

/// 登录限速器（简单内存实现）。
#[derive(Default)]
pub struct LoginGuard {
    /// 失败记录：key -> (失败次数, 窗口起点, 锁定截止)。
    records: HashMap<String, (u32, Instant, Option<Instant>)>,
}

/// 登录表单。
#[derive(Debug, Deserialize)]
pub struct LoginForm {
    /// 用户名。
    pub username: String,
    /// 密码。
    pub password: String,
}

/// 初始化管理员表单。
#[derive(Debug, Deserialize)]
pub struct SetupForm {
    /// 用户名。
    pub username: String,
    /// 密码。
    pub password: String,
}

/// 通用消息响应。
#[derive(Serialize)]
pub struct ApiMessage {
    /// 是否成功。
    pub ok: bool,
    /// 消息文本。
    pub message: String,
}

/// 创建管理面板路由。
pub fn router(cfg: RuntimeConfig, store: StateStore) -> Router {
    let state = AdminState {
        cfg,
        store,
        login_guard: Arc::new(Mutex::new(LoginGuard::default())),
    };
    Router::new()
        .route("/", get(index_page))
        .route("/setup", post(setup_admin))
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/api/status", get(api_status))
        .route("/api/sites", get(api_sites))
        .route("/api/users", get(api_users))
        .route("/api/audits", get(api_audits))
        .with_state(state)
}

/// 面板首页（简洁 HTML，避免不必要说明标签）。
async fn index_page(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    // 未初始化时仅展示初始化入口。
    let has_admin = state.store.has_admin().unwrap_or(false);
    let authed = current_user(&state, &headers).is_some();
    let body = render_page(has_admin, authed, &state.cfg);
    Html(body).into_response()
}

/// 初始化管理员（仅首次允许）。
async fn setup_admin(State(state): State<AdminState>, Form(form): Form<SetupForm>) -> Response {
    // 若已存在管理员则拒绝。
    match state.store.has_admin() {
        Ok(true) => return api_error(StatusCode::FORBIDDEN, "管理员已存在，初始化接口已关闭"),
        Ok(false) => {}
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("读取状态失败: {e}")),
    }
    // 创建管理员。
    if let Err(e) = state.store.ensure_admin(&form.username, &form.password) {
        return api_error(StatusCode::BAD_REQUEST, &format!("初始化失败: {e}"));
    }
    Redirect::to("/").into_response()
}

/// 登录并写入会话 Cookie。
async fn login(State(state): State<AdminState>, headers: HeaderMap, Form(form): Form<LoginForm>) -> Response {
    // 未初始化时拒绝登录。
    match state.store.has_admin() {
        Ok(false) => return api_error(StatusCode::FORBIDDEN, "系统未初始化，请先创建管理员"),
        Ok(true) => {}
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("读取状态失败: {e}")),
    }

    // 简单登录限速/锁定。
    let ip = client_ip(&headers).unwrap_or_else(|| "unknown".to_string());
    if let Err(msg) = state.login_guard.lock().unwrap().check_and_touch(&ip) {
        let _ = state.store.audit(&form.username, "auth.login.blocked", &msg);
        return api_error(StatusCode::TOO_MANY_REQUESTS, &msg);
    }

    // 校验用户名密码。
    let user = match state.store.verify_login(&form.username, &form.password) {
        Ok(Some(u)) => u,
        Ok(None) => {
            state.login_guard.lock().unwrap().record_failure(&ip);
            let _ = state.store.audit(&form.username, "auth.login.failed", "用户名或密码错误");
            return api_error(StatusCode::UNAUTHORIZED, "用户名或密码错误");
        }
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("登录失败: {e}")),
    };

    // 登录成功：清理失败计数并创建会话。
    state.login_guard.lock().unwrap().clear(&ip);
    let session = match state.store.create_session(&user, 24) {
        Ok(s) => s,
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("创建会话失败: {e}")),
    };
    let _ = state.store.audit(&user.username, "auth.login.success", "登录成功");

    // 写入 Cookie。
    let mut cookie = Cookie::new("inlet_session", session.token);
    cookie.set_path("/");
    cookie.set_http_only(true);
    cookie.set_same_site(SameSite::Lax);
    // 面板要求 HTTPS 时才标记 Secure（由反代场景配置决定）。
    if state.cfg.main.admin.require_https {
        cookie.set_secure(true);
    }

    let mut resp = Redirect::to("/").into_response();
    resp.headers_mut().insert(
        axum::http::header::SET_COOKIE,
        axum::http::HeaderValue::from_str(&cookie.to_string()).unwrap(),
    );
    resp
}

/// 退出登录（清理 Cookie；会话服务端过期由读取时判断）。
async fn logout() -> Response {
    let mut cookie = Cookie::new("inlet_session", "");
    cookie.set_path("/");
    cookie.set_http_only(true);
    cookie.set_same_site(SameSite::Lax);
    cookie.set_max_age(cookie::time::Duration::seconds(0));
    let mut resp = Redirect::to("/").into_response();
    resp.headers_mut().insert(
        axum::http::header::SET_COOKIE,
        axum::http::HeaderValue::from_str(&cookie.to_string()).unwrap(),
    );
    resp
}

/// 状态接口（需登录）。
async fn api_status(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    let body = serde_json::json!({
        "ok": true,
        "name": "inlet",
        "version": env!("CARGO_PKG_VERSION"),
        "ports": {
            "http": state.cfg.main.ports.http,
            "https": state.cfg.main.ports.https,
            "admin": state.cfg.main.ports.admin,
        },
        "sites": state.cfg.sites.len(),
        "db": state.cfg.main.state.db,
    });
    Json(body).into_response()
}

/// 站点列表接口（需登录）。
async fn api_sites(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&state, &headers) {
        return resp;
    }
    // 仅返回可展示字段，避免暴露不必要细节。
    let sites: Vec<serde_json::Value> = state
        .cfg
        .sites
        .iter()
        .map(|s| {
            serde_json::json!({
                "name": s.name,
                "enabled": s.enabled,
                "host": s.match_rule.host,
                "host_wildcard": s.match_rule.host_wildcard,
                "host_regex": s.match_rule.host_regex,
                "path_prefix": s.match_rule.path_prefix,
                "path_wildcard": s.match_rule.path_wildcard,
                "path_regex": s.match_rule.path_regex,
                "upstream": s.to.url,
                "https_mode": s.https.mode,
            })
        })
        .collect();
    Json(serde_json::json!({ "ok": true, "sites": sites })).into_response()
}

/// 用户列表接口（需管理员）。
async fn api_users(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let user = match require_auth(&state, &headers) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if user.role != "admin" {
        return api_error(StatusCode::FORBIDDEN, "需要管理员权限");
    }
    match state.store.list_users() {
        Ok(users) => {
            let safe: Vec<serde_json::Value> = users
                .into_iter()
                .map(|u| {
                    serde_json::json!({
                        "id": u.id,
                        "username": u.username,
                        "role": u.role,
                        "enabled": u.enabled,
                        "created_at": u.created_at,
                    })
                })
                .collect();
            Json(serde_json::json!({ "ok": true, "users": safe })).into_response()
        }
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("读取用户失败: {e}")),
    }
}

/// 审计列表接口（需管理员）。
async fn api_audits(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let user = match require_auth(&state, &headers) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if user.role != "admin" {
        return api_error(StatusCode::FORBIDDEN, "需要管理员权限");
    }
    match state.store.list_audits() {
        Ok(mut audits) => {
            audits.truncate(100);
            Json(serde_json::json!({ "ok": true, "audits": audits })).into_response()
        }
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("读取审计失败: {e}")),
    }
}

/// 校验登录状态并返回当前用户。
fn require_auth(state: &AdminState, headers: &HeaderMap) -> Result<crate::state::SessionRecord, Response> {
    // 未初始化时阻止除初始化外的管理访问。
    match state.store.has_admin() {
        Ok(false) => return Err(api_error(StatusCode::FORBIDDEN, "系统未初始化，请先创建管理员")),
        Ok(true) => {}
        Err(e) => return Err(api_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("读取状态失败: {e}"))),
    }
    let Some(session) = current_user(state, headers) else {
        return Err(api_error(StatusCode::UNAUTHORIZED, "未登录"));
    };
    Ok(session)
}

/// 从 Cookie 中解析当前会话。
fn current_user(state: &AdminState, headers: &HeaderMap) -> Option<crate::state::SessionRecord> {
    let cookie_header = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    let mut token: Option<String> = None;
    for part in cookie_header.split(';') {
        let trimmed = part.trim();
        if let Some(v) = trimmed.strip_prefix("inlet_session=") {
            token = Some(v.to_string());
            break;
        }
    }
    let token = token?;
    state.store.get_session(&token).ok().flatten()
}

/// 获取客户端 IP（简化：仅使用连接信息不可得时回退 unknown）。
fn client_ip(_headers: &HeaderMap) -> Option<String> {
    // v0.1 简化：后续结合 trusted_proxies 解析 X-Forwarded-For。
    None
}

/// 统一错误响应。
fn api_error(status: StatusCode, message: &str) -> Response {
    (status, Json(ApiMessage { ok: false, message: message.to_string() })).into_response()
}

impl LoginGuard {
    /// 检查是否允许登录尝试。
    fn check_and_touch(&mut self, key: &str) -> Result<(), String> {
        let now = Instant::now();
        let entry = self.records.entry(key.to_string()).or_insert((0, now, None));
        // 锁定中直接拒绝。
        if let Some(until) = entry.2 {
            if until > now {
                return Err("登录失败次数过多，请稍后再试".to_string());
            }
            // 锁定已过期，重置窗口。
            *entry = (0, now, None);
        }
        // 窗口超过 1 分钟则重置。
        if now.duration_since(entry.1) > Duration::from_secs(60) {
            *entry = (0, now, None);
        }
        Ok(())
    }

    /// 记录一次失败。
    fn record_failure(&mut self, key: &str) {
        let now = Instant::now();
        let entry = self.records.entry(key.to_string()).or_insert((0, now, None));
        if now.duration_since(entry.1) > Duration::from_secs(60) {
            *entry = (0, now, None);
        }
        entry.0 += 1;
        // v0.1 固定阈值：5 次失败锁定 15 分钟（后续接入配置）。
        if entry.0 >= 5 {
            entry.2 = Some(now + Duration::from_secs(15 * 60));
        }
    }

    /// 登录成功后清理记录。
    fn clear(&mut self, key: &str) {
        self.records.remove(key);
    }
}

/// 渲染简单管理页（HTML 内联，v0.1 最小可用）。
fn render_page(has_admin: bool, authed: bool, cfg: &RuntimeConfig) -> String {
    // 页面保持简洁，避免多余说明标签；布局本身表达结构。
    let mut html = String::new();
    html.push_str("<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'/><meta name='viewport' content='width=device-width,initial-scale=1'/>");
    html.push_str("<title>Inlet</title>");
    html.push_str("<style>:root{--bg:#f6f7f8;--card:#fff;--ink:#1f2937;--muted:#6b7280;--line:#e5e7eb;--accent:#0f766e}*{box-sizing:border-box}body{margin:0;font:14px/1.5 -apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;color:var(--ink);background:linear-gradient(180deg,#eef3f2,#f8f8f7)}.wrap{max-width:980px;margin:32px auto;padding:0 16px}.top{display:flex;justify-content:space-between;align-items:end;margin-bottom:16px}.name{font-size:28px;font-weight:700;letter-spacing:.5px}.sub{color:var(--muted)}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px}.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px}.k{color:var(--muted);font-size:12px}.v{font-size:18px;margin-top:4px}table{width:100%;border-collapse:collapse}td,th{padding:8px 6px;border-bottom:1px solid var(--line);text-align:left;font-size:13px}th{color:var(--muted);font-weight:600}input{width:100%;padding:10px 12px;border:1px solid #d1d5db;border-radius:10px;margin:6px 0 10px}button{padding:10px 14px;border:0;border-radius:10px;background:var(--accent);color:#fff;cursor:pointer}form.inline{margin:0}.muted{color:var(--muted)}code{background:#f3f4f6;padding:2px 6px;border-radius:6px}</style>");
    html.push_str("</head><body><div class='wrap'>");
    html.push_str("<div class='top'><div><div class='name'>Inlet</div><div class='sub'>轻量反向代理 · 管理面板</div></div>");
    if authed {
        html.push_str("<form class='inline' method='post' action='/logout'><button type='submit'>退出</button></form>");
    }
    html.push_str("</div>");

    if !has_admin {
        html.push_str("<div class='grid'><div class='card'><div class='k'>初始化</div><div class='v'>创建管理员</div>");
        html.push_str("<form method='post' action='/setup'><input name='username' placeholder='用户名' required/><input name='password' type='password' placeholder='密码' required/><button type='submit'>创建并进入</button></form>");
        html.push_str("<div class='muted'>首次初始化完成前，除初始化外的管理接口不可用。</div></div></div>");
    } else if !authed {
        html.push_str("<div class='grid'><div class='card'><div class='k'>登录</div><div class='v'>管理员控制台</div>");
        html.push_str("<form method='post' action='/login'><input name='username' placeholder='用户名' required/><input name='password' type='password' placeholder='密码' required/><button type='submit'>登录</button></form></div></div>");
    } else {
        html.push_str("<div class='grid'>");
        html.push_str(&format!("<div class='card'><div class='k'>监听</div><div class='v'>HTTP {} / HTTPS {} / ADMIN {}</div></div>", cfg.main.ports.http, cfg.main.ports.https, cfg.main.ports.admin));
        html.push_str(&format!("<div class='card'><div class='k'>站点</div><div class='v'>{} 条规则</div></div>", cfg.sites.len()));
        html.push_str(&format!("<div class='card'><div class='k'>状态库</div><div class='v'><code>{}</code></div></div>", html_escape(&cfg.main.state.db)));
        html.push_str("</div>");
        html.push_str("<div class='card' style='margin-top:12px'><div class='k'>站点列表</div><table><thead><tr><th>名称</th><th>Host</th><th>Path</th><th>上游</th><th>HTTPS</th></tr></thead><tbody>");
        for s in &cfg.sites {
            let host = s
                .match_rule
                .host
                .clone()
                .or(s.match_rule.host_wildcard.clone())
                .or(s.match_rule.host_regex.clone())
                .unwrap_or_else(|| "-".to_string());
            let path = s
                .match_rule
                .path_prefix
                .clone()
                .or(s.match_rule.path_wildcard.clone())
                .or(s.match_rule.path_regex.clone())
                .unwrap_or_else(|| "/".to_string());
            html.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                html_escape(&s.name),
                html_escape(&host),
                html_escape(&path),
                html_escape(&s.to.url),
                html_escape(&s.https.mode)
            ));
        }
        if cfg.sites.is_empty() {
            html.push_str("<tr><td colspan='5' class='muted'>暂无站点（请在 conf.d/*.toml 中添加）</td></tr>");
        }
        html.push_str("</tbody></table></div>");
        html.push_str("<div class='card' style='margin-top:12px'><div class='k'>接口</div><div class='muted'><code>/api/status</code> <code>/api/sites</code> <code>/api/users</code> <code>/api/audits</code></div></div>");
    }

    html.push_str("</div></body></html>");
    html
}

/// HTML 转义（避免简单注入）。
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
