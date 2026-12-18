use crate::config::{RuntimeConfig, SharedConfig, SiteConfig};
use crate::control;
use crate::state::StateStore;
use crate::tls;
mod balancer;
mod compress;
mod welcome;

use anyhow::{Context, Result, anyhow};
use balancer::Balancer;
use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{HOST, HeaderName, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tracing::{error, info, warn};

/// 统一的上游请求/响应体类型（便于失败换上游时重建请求）。
type ProxyBody = BoxBody<Bytes, Box<dyn std::error::Error + Send + Sync>>;

/// 将任意 body 装箱为 ProxyBody。
fn boxed_body<B>(body: B) -> ProxyBody
where
    B: hyper::body::Body<Data = Bytes> + Send + Sync + 'static,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    body.map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)
        .boxed()
}

/// 共享代理状态。
#[derive(Clone)]
struct ProxyState {
    /// 运行配置句柄（面板可热更新）。
    cfg: SharedConfig,
    /// HTTP 客户端（用于转发到上游）。
    client: Client<HttpConnector, ProxyBody>,
    /// ACME HTTP-01 challenge 内存存储（token -> key_authorization）。
    acme_challenges: Arc<std::sync::RwLock<std::collections::HashMap<String, String>>>,
    /// 上游负载均衡与被动健康检查。
    balancer: Arc<Balancer>,
    /// 访问洞察采集器。
    traffic: Arc<crate::observability::traffic::TrafficStore>,
    /// 临时 IP 封禁管理器。
    bans: Arc<crate::security::IpBanStore>,
}

/// 启动代理服务与管理面板。
pub async fn run(
    cfg: RuntimeConfig,
    store: StateStore,
    config_path: std::path::PathBuf,
) -> Result<()> {
    let cfg = SharedConfig::new(cfg);
    let snapshot = cfg.get();
    // 构建上游 HTTP 客户端。
    let mut connector = HttpConnector::new();
    connector.set_connect_timeout(Some(std::time::Duration::from_secs(
        snapshot.main.defaults.connect_timeout_secs,
    )));
    let client: Client<HttpConnector, ProxyBody> = Client::builder(TokioExecutor::new())
        .http1_preserve_header_case(true)
        .http1_title_case_headers(false)
        .build(connector);

    // ACME 共享资源：challenge 表与面板可见状态。
    let acme_challenges = Arc::new(std::sync::RwLock::new(std::collections::HashMap::new()));
    let acme_status = crate::acme::status_handle();

    // 代理端口先绑定：被占用即启动失败，不做静默漂移（漂移会导致域名/证书失效）。
    let http_listener = bind_port(snapshot.main.ports.http, "HTTP").await?;
    let http_addr = bound_text(&http_listener);
    info!("HTTP 监听: {http_addr}");

    let runtime = build_https_runtime(&snapshot, &store).await?;
    let https_listener = bind_port(snapshot.main.ports.https, "HTTPS").await?;
    let https_addr = bound_text(&https_listener);
    info!("HTTPS 监听: {https_addr}");

    // 访问洞察采集器（代理与管理面板共用同一实例）。
    let traffic = Arc::new(crate::observability::traffic::TrafficStore::new(
        &snapshot.main.observability,
        &snapshot.main.service.data_dir,
        store.clone(),
    )?);

    let bans = Arc::new(crate::security::IpBanStore::new(store.clone()));
    let state = ProxyState {
        cfg: cfg.clone(),
        client,
        acme_challenges: acme_challenges.clone(),
        balancer: Arc::new(Balancer::default()),
        traffic: traffic.clone(),
        bans: bans.clone(),
    };

    // 面板"立即续期"请求通道（ACME 循环消费）。
    let renew_request: crate::acme::SharedRenewRequest = Arc::new(std::sync::Mutex::new(None));

    // 管理面板：端口被占用则启动失败（改 admin.listen 后重启即可）。
    if snapshot.main.admin.enabled {
        let listen: SocketAddr = snapshot
            .main
            .admin
            .listen
            .parse()
            .context("解析 admin.listen 失败")?;
        let listener = TcpListener::bind(listen).await.with_context(|| {
            format!(
                "管理面板监听失败: {listen}（端口被占用或权限不足；可用 ss -lntp | grep :{} 检查，或修改 [admin] listen）",
                listen.port()
            )
        })?;
        let admin_addr = bound_text(&listener);
        info!("管理面板监听: {admin_addr}");
        let app = control::router(
            cfg.clone(),
            store.clone(),
            acme_status.clone(),
            control::BoundAddrs {
                http: http_addr.clone(),
                https: https_addr.clone(),
                admin: admin_addr.clone(),
            },
            config_path,
            acme_challenges.clone(),
            runtime.cert_resolver.clone(),
            traffic.clone(),
            bans.clone(),
        );
        tokio::spawn(async move {
            let service = app.into_make_service_with_connect_info::<SocketAddr>();
            if let Err(e) = axum::serve(listener, service).await {
                error!("管理面板运行失败: {e:#}");
            }
        });
    }

    // HTTPS 常驻接受循环。
    let https_state = state.clone();
    let tls_acceptor = tokio_rustls::TlsAcceptor::from(runtime.tls_config.clone());
    let cert_resolver = runtime.cert_resolver.clone();
    tokio::spawn(async move {
        loop {
            match https_listener.accept().await {
                Ok((stream, peer)) => {
                    let acceptor = tls_acceptor.clone();
                    let st = https_state.clone();
                    let resolver = cert_resolver.clone();
                    tokio::spawn(async move {
                        match acceptor.accept(stream).await {
                            Ok(tls_stream) => {
                                if let Err(e) = serve_tls_conn(tls_stream, peer, st).await {
                                    log_connection_error(peer, &e, true);
                                }
                            }
                            Err(e) => log_handshake_error(peer, &e, resolver.has_cert()),
                        }
                    });
                }
                Err(e) => {
                    error!("HTTPS 接收连接失败: {e:#}");
                    break;
                }
            }
        }
    });

    // ACME 常驻监督循环：每轮重读配置，面板改邮箱/开关后自动接管。
    let acme = crate::acme::AcmeManager::new(
        cfg.clone(),
        store.clone(),
        acme_challenges.clone(),
        runtime.cert_resolver.clone(),
        acme_status.clone(),
        renew_request.clone(),
    );
    tokio::spawn(async move {
        acme.run_loop().await;
    });
    info!("ACME 监督循环已启动（未启用/缺邮箱时自动空转，状态见面板）");

    loop {
        // 接收客户端连接。
        let (stream, peer) = http_listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(e) = serve_conn(stream, peer, state).await {
                // 连接级错误记录后继续服务其他连接。
                log_connection_error(peer, &e, false);
            }
        });
    }
}

/// 处理单个 TCP 连接（HTTP/1.1）。
async fn serve_conn(
    stream: TcpStream,
    peer: SocketAddr,
    state: ProxyState,
) -> std::result::Result<(), hyper::Error> {
    let io = TokioIo::new(stream);
    let service = service_fn(move |req| {
        let state = state.clone();
        async move { Ok::<_, Infallible>(handle_request(req, peer, state, false).await) }
    });
    // 支持升级（WebSocket）。
    http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(false)
        .serve_connection(io, service)
        .with_upgrades()
        .await?;
    Ok(())
}

/// 处理单个 TLS 连接（HTTPS，HTTP/1.1）。
async fn serve_tls_conn(
    stream: tokio_rustls::server::TlsStream<TcpStream>,
    peer: SocketAddr,
    state: ProxyState,
) -> std::result::Result<(), hyper::Error> {
    let io = TokioIo::new(stream);
    let service = service_fn(move |req| {
        let state = state.clone();
        async move { Ok::<_, Infallible>(handle_request(req, peer, state, true).await) }
    });
    http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(false)
        .serve_connection(io, service)
        .with_upgrades()
        .await?;
    Ok(())
}

/// 请求元信息（消费 body 前提取，供访问日志使用）。
struct RequestMeta {
    /// 请求 Host。
    host: String,
    /// HTTP 方法。
    method: String,
    /// 请求路径与查询。
    path: String,
    /// X-Forwarded-For 附注。
    via: String,
    /// User-Agent。
    ua: String,
}

/// 提取请求元信息（统一清洗，避免日志注入）。
fn request_meta(req: &Request<Incoming>) -> RequestMeta {
    use crate::observability::traffic::sanitize;
    let host = req
        .headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let via = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let ua = req
        .headers()
        .get(hyper::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    RequestMeta {
        host: sanitize(host, 256),
        method: req.method().to_string(),
        path: sanitize(
            req.uri()
                .path_and_query()
                .map(|p| p.as_str())
                .unwrap_or("/"),
            512,
        ),
        via: sanitize(via, 256),
        ua: sanitize(ua, 256),
    }
}

/// 访问事件的结果上下文（状态、站点、上游、附加规则）。
struct AccessOutcome {
    /// 响应状态码。
    status: StatusCode,
    /// 命中的站点名。
    site: String,
    /// 上游地址。
    upstream: String,
    /// 除路径规则外的附加标记（如 ip_blocked）。
    rules: Vec<String>,
}

/// 记录访问事件（所有返回路径统一调用）。
fn record_access(
    state: &ProxyState,
    meta: &RequestMeta,
    started: std::time::Instant,
    peer: SocketAddr,
    outcome: AccessOutcome,
    is_tls: bool,
) {
    use crate::observability::traffic::AccessEvent;
    let event = AccessEvent {
        seq: 0,
        at: time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default(),
        ip: peer.ip().to_string(),
        via: meta.via.clone(),
        host: meta.host.clone(),
        method: meta.method.clone(),
        path: meta.path.clone(),
        status: outcome.status.as_u16(),
        duration_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        site: outcome.site,
        upstream: outcome.upstream,
        ua: meta.ua.clone(),
        tls: is_tls,
        rules: outcome.rules,
    };
    let triggered = state.traffic.record(event);
    // 命中可疑规则时按配置自动临时封禁（白名单优先，不因封禁标记重复计数）。
    let cfg = state.cfg.get();
    let auto_ban = cfg.main.security.auto_ban_secs;
    let ip = peer.ip();
    let suspicious_hit = triggered.iter().any(|r| r != "ip_blocked");
    if auto_ban > 0
        && suspicious_hit
        && !crate::security::matches_any(&cfg.main.security.ip_whitelist, ip)
    {
        let _ = state.bans.ban(
            &ip.to_string(),
            auto_ban,
            &format!("自动封禁：命中 {}", triggered.join(",")),
        );
    }
}

/// 处理单个 HTTP 请求。
async fn handle_request(
    req: Request<Incoming>,
    peer: SocketAddr,
    state: ProxyState,
    is_tls: bool,
) -> Response<ProxyBody> {
    let started = std::time::Instant::now();
    let meta = request_meta(&req);

    // IP 访问控制：白名单优先，其次黑名单与临时封禁。
    let cfg = state.cfg.get();
    let ip = peer.ip();
    let whitelisted = crate::security::matches_any(&cfg.main.security.ip_whitelist, ip);
    let blocked = !whitelisted
        && (crate::security::matches_any(&cfg.main.security.ip_blacklist, ip)
            || state.bans.is_banned(&ip.to_string()));
    if blocked {
        let resp = text_response(StatusCode::FORBIDDEN, "Forbidden");
        record_access(
            &state,
            &meta,
            started,
            peer,
            AccessOutcome {
                status: StatusCode::FORBIDDEN,
                site: "-".to_string(),
                upstream: "-".to_string(),
                rules: vec!["ip_blocked".to_string()],
            },
            is_tls,
        );
        return resp;
    }

    // 核心路由处理（内部不记录日志，统一在末尾记录）。
    let (resp, site, upstream) = dispatch_request(req, peer, &state, is_tls).await;
    let status = resp.status();
    record_access(
        &state,
        &meta,
        started,
        peer,
        AccessOutcome {
            status,
            site,
            upstream,
            rules: Vec::new(),
        },
        is_tls,
    );
    resp
}

/// 请求分发：返回响应、命中的站点名与上游地址。
async fn dispatch_request(
    req: Request<Incoming>,
    peer: SocketAddr,
    state: &ProxyState,
    is_tls: bool,
) -> (Response<ProxyBody>, String, String) {
    // ACME HTTP-01 challenge 响应（优先于跳转/路由）。
    if let Some(resp) = try_serve_acme_challenge(&req, state) {
        return (resp, "-".to_string(), "-".to_string());
    }

    // 选择匹配站点（读当前配置快照，支持面板热更新）。
    let cfg = state.cfg.get();
    let Some(site) = select_site(&cfg, &req) else {
        return (
            text_response(StatusCode::NOT_FOUND, "No matching site"),
            "-".to_string(),
            "-".to_string(),
        );
    };
    let site_name = site.name.clone();

    // HTTP -> HTTPS 跳转（当站点要求时）。
    if site.https.redirect_http && !is_tls {
        if let Some(location) = build_https_redirect(&req) {
            let mut resp = Response::new(boxed_body(Full::new(Bytes::new())));
            *resp.status_mut() = StatusCode::MOVED_PERMANENTLY;
            resp.headers_mut().insert(
                hyper::header::LOCATION,
                HeaderValue::from_str(&location).unwrap_or_else(|_| HeaderValue::from_static("/")),
            );
            return (resp, site_name, "-".to_string());
        }
    }

    // WebSocket/升级请求走隧道转发。
    if is_upgrade_request(&req) && site_option_websocket(&site, &cfg) {
        let Some(target) = state.balancer.pick(&site.name, &site.to.targets()) else {
            return (
                text_response(StatusCode::BAD_GATEWAY, "No upstream"),
                site_name,
                "-".to_string(),
            );
        };
        let upstream = target.url.clone();
        let resp = handle_upgrade(req, &upstream, &site, peer).await;
        if resp.status().is_server_error() {
            state.balancer.mark_failure(&upstream);
        } else {
            state.balancer.mark_success(&upstream);
        }
        return (resp, site_name, upstream);
    }

    // 普通 HTTP 请求转发。
    let targets = site.to.targets();
    let upstream = state
        .balancer
        .pick(&site.name, &targets)
        .map(|t| t.url.clone())
        .unwrap_or_else(|| "-".to_string());
    match proxy_http(req, &site, peer, state, is_tls).await {
        Ok(resp) => (resp, site_name, upstream),
        Err(e) => {
            error!("上游转发失败 site={} err={e:#}", site.name);
            (
                text_response(StatusCode::BAD_GATEWAY, "Bad Gateway"),
                site_name,
                upstream,
            )
        }
    }
}

/// 选择匹配站点（按配置顺序，首个命中）。
fn select_site(cfg: &RuntimeConfig, req: &Request<Incoming>) -> Option<SiteConfig> {
    let host = extract_host(req);
    best_site(&cfg.sites, host.as_deref(), req.uri().path()).cloned()
}

/// 选出最具体的匹配站点（精确 host 优先于通配/兜底，避免 catch-all 抢走具体域名）。
fn best_site<'a>(
    sites: &'a [SiteConfig],
    host: Option<&str>,
    path: &str,
) -> Option<&'a SiteConfig> {
    /// host 规则的具体度：精确 > 窄通配/regex > 兜底 `*`。
    fn specificity(site: &SiteConfig) -> usize {
        let m = &site.match_rule;
        match (&m.host, &m.host_wildcard, &m.host_regex) {
            (Some(_), _, _) => 1000,
            (_, Some(pattern), _) => {
                // 通配符越具体（长度越长、星号越少）优先级越高；`*` 为最低。
                if pattern == "*" {
                    0
                } else {
                    500 + pattern.len()
                }
            }
            (_, _, Some(_)) => 400,
            _ => 0,
        }
    }
    let mut best: Option<(&SiteConfig, usize)> = None;
    for site in sites
        .iter()
        .filter(|s| s.enabled && match_host(s, host) && match_path(s, path))
    {
        let score = specificity(site);
        if best.map(|(_, s)| score > s).unwrap_or(true) {
            best = Some((site, score));
        }
    }
    best.map(|(site, _)| site)
}

/// 提取请求 Host。
fn extract_host(req: &Request<Incoming>) -> Option<String> {
    // 优先使用 Host 头。
    if let Some(h) = req.headers().get(HOST).and_then(|v| v.to_str().ok()) {
        // 去掉端口。
        let host = h.split(':').next().unwrap_or(h).to_lowercase();
        return Some(host);
    }
    // 回退 URI host。
    req.uri().host().map(|h| h.to_lowercase())
}

/// 主机匹配（精确/通配符/正则）。
fn match_host(site: &SiteConfig, host: Option<&str>) -> bool {
    let Some(host) = host else {
        return false;
    };
    let m = &site.match_rule;
    if let Some(exact) = &m.host {
        return host == exact.to_lowercase();
    }
    if let Some(pattern) = &m.host_wildcard {
        return wildcard_match(&pattern.to_lowercase(), host);
    }
    if let Some(re) = &m.host_regex {
        return regex::Regex::new(re)
            .map(|r| r.is_match(host))
            .unwrap_or(false);
    }
    false
}

/// 路径匹配（前缀/通配符/正则；默认前缀 /）。
fn match_path(site: &SiteConfig, path: &str) -> bool {
    let m = &site.match_rule;
    if let Some(prefix) = &m.path_prefix {
        return path.starts_with(prefix);
    }
    if let Some(pattern) = &m.path_wildcard {
        return wildcard_match(pattern, path);
    }
    if let Some(re) = &m.path_regex {
        return regex::Regex::new(re)
            .map(|r| r.is_match(path))
            .unwrap_or(false);
    }
    // 默认匹配根路径前缀。
    path.starts_with('/')
}

/// 简单通配符匹配（支持 *）。
fn wildcard_match(pattern: &str, text: &str) -> bool {
    // 将通配符转换为正则，避免复杂手写匹配逻辑。
    let mut re = String::from("^");
    for ch in pattern.chars() {
        match ch {
            '*' => re.push_str(".*"),
            '.' | '+' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$' | '\\' => {
                re.push('\\');
                re.push(ch);
            }
            _ => re.push(ch),
        }
    }
    re.push('$');
    regex::Regex::new(&re)
        .map(|r| r.is_match(text))
        .unwrap_or(false)
}

/// 判断是否为升级请求（如 WebSocket）。
fn is_upgrade_request(req: &Request<Incoming>) -> bool {
    req.headers()
        .get(hyper::header::CONNECTION)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_ascii_lowercase().contains("upgrade"))
        .unwrap_or(false)
        && req.headers().contains_key(hyper::header::UPGRADE)
}

/// 判断站点是否启用 WebSocket。
fn site_option_websocket(site: &SiteConfig, cfg: &RuntimeConfig) -> bool {
    site.options
        .websocket
        .unwrap_or(cfg.main.defaults.websocket)
}

/// 是否 HTTPS（由入口连接类型决定）。
fn _is_https_request(_req: &Request<Incoming>) -> bool {
    false
}

/// 构建 HTTPS 跳转地址。
fn build_https_redirect(req: &Request<Incoming>) -> Option<String> {
    let host = req.headers().get(HOST)?.to_str().ok()?;
    let path = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    Some(format!("https://{}{}", host, path))
}

/// 转发普通 HTTP 请求到上游。
async fn proxy_http(
    mut req: Request<Incoming>,
    site: &SiteConfig,
    peer: SocketAddr,
    state: &ProxyState,
    is_tls: bool,
) -> Result<Response<ProxyBody>> {
    // 内置默认页（生产交付默认站点使用，避免示例/测试上游）。
    if site.to.targets().iter().any(|t| t.url == "builtin:default") {
        return Ok(builtin_default_page(&state.cfg.get(), site));
    }
    // 选路：健康主上游 → 备份上游（被动健康检查，失败冷却 30 秒）。
    let targets = site.to.targets();
    let target = state
        .balancer
        .pick(&site.name, &targets)
        .ok_or_else(|| anyhow!("站点 {} 没有可用上游", site.name))?;
    // 原始请求 URI（重试时用于重建目标地址）。
    let original_uri = req.uri().clone();

    // 先提取构造转发头所需信息，避免可变/不可变借用冲突。
    let original_host = req.headers().get(HOST).cloned();
    let client_ip = peer.ip().to_string();
    // 客户端接受的编码需要在请求被消费前取出（决定响应是否压缩）。
    let client_accept_encoding = req
        .headers()
        .get(hyper::header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let xff = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .map(|v| format!("{v}, {client_ip}"))
        .unwrap_or_else(|| client_ip.clone());

    // 处理请求头（转发头/自定义头）。
    prepare_forward_headers(
        req.headers_mut(),
        original_host.as_ref(),
        &xff,
        &client_ip,
        site,
        &state.cfg.get(),
        is_tls,
    );

    // 失败换上游：仅幂等方法且无请求体时重建请求重试一次。
    let method = req.method().clone();
    let retry_version = req.version();
    let retry_headers = req.headers().clone();
    let empty_body = req
        .headers()
        .get(hyper::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .map(|v| v == "0")
        .unwrap_or(true)
        && req
            .headers()
            .get(hyper::header::TRANSFER_ENCODING)
            .is_none();
    let can_retry = empty_body && matches!(method, Method::GET | Method::HEAD | Method::OPTIONS);
    let mut candidates = vec![target.url.clone()];
    if can_retry {
        for other in targets.iter().filter(|t| t.url != target.url) {
            if !state.balancer.is_healthy(&other.url) {
                continue;
            }
            candidates.push(other.url.clone());
            break;
        }
    }

    // 依次尝试候选上游（首个失败则换下一个）。
    let mut pending = Some(req.map(boxed_body));
    let mut upstream_resp = None;
    for (index, url) in candidates.iter().enumerate() {
        let upstream_uri = build_upstream_uri(url, &original_uri)?;
        let request = match pending.take() {
            Some(mut r) => {
                *r.uri_mut() = upstream_uri.clone();
                r
            }
            None => {
                // 重建同语义请求（幂等且无 body，可安全重放）。
                let mut builder = Request::builder()
                    .method(method.clone())
                    .uri(upstream_uri.clone())
                    .version(retry_version);
                if let Some(headers) = builder.headers_mut() {
                    *headers = retry_headers.clone();
                }
                builder
                    .body(boxed_body(Full::new(Bytes::new())))
                    .context("重建重试请求失败")?
            }
        };
        let mut request = request;
        if let Some(authority) = upstream_uri.authority().map(|a| a.as_str()) {
            request.headers_mut().insert(
                HOST,
                HeaderValue::from_str(authority).context("设置上游 Host 失败")?,
            );
        }
        match state.client.request(request).await {
            Ok(resp) => {
                if resp.status().is_server_error() {
                    state.balancer.mark_failure(url);
                } else {
                    state.balancer.mark_success(url);
                }
                upstream_resp = Some(resp);
                break;
            }
            Err(e) => {
                state.balancer.mark_failure(url);
                let last = index + 1 >= candidates.len();
                if last {
                    return Err(e).context("请求上游失败");
                }
            }
        }
    }
    let upstream_resp = upstream_resp.ok_or_else(|| anyhow!("没有可用的上游连接"))?;

    // 响应体默认直通（流式），仅需要压缩时才缓冲。
    let status = upstream_resp.status();
    let mut resp_builder = Response::builder().status(status);
    // 复制响应头。
    for (name, value) in upstream_resp.headers().iter() {
        if !is_hop_by_hop_header(name.as_str()) {
            resp_builder = resp_builder.header(name, value);
        }
    }
    // 应用站点响应头规则。
    let mut resp = resp_builder
        .body(boxed_body(Full::new(Bytes::new())))
        .context("构建响应失败")?;
    apply_response_header_rules(resp.headers_mut(), site);

    // gzip 判定：只有已声明长度且为文本类时才缓冲压缩，其余一律直通。
    let policy = site
        .options
        .gzip
        .clone()
        .unwrap_or_else(|| state.cfg.get().main.defaults.gzip.clone());
    let headers = resp.headers();
    let content_type = headers
        .get(hyper::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let content_encoding = headers
        .get(hyper::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    // 无 Content-Length（chunked/流式）按 0 处理，避免把大响应读进内存。
    let declared_len = headers
        .get(hyper::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let compressible = compress::should_compress(
        &policy,
        client_accept_encoding.as_deref(),
        status.as_u16(),
        content_type.as_deref(),
        content_encoding.as_deref(),
        declared_len,
    );
    if compressible {
        let body_bytes = upstream_resp
            .collect()
            .await
            .context("读取上游响应体失败")?
            .to_bytes();
        let packed = Bytes::from(compress::gzip(&body_bytes)?);
        let headers = resp.headers_mut();
        headers.insert(
            hyper::header::CONTENT_ENCODING,
            HeaderValue::from_static("gzip"),
        );
        headers.insert(
            hyper::header::VARY,
            HeaderValue::from_static("Accept-Encoding"),
        );
        headers.insert(
            hyper::header::CONTENT_LENGTH,
            HeaderValue::from_str(&packed.len().to_string())?,
        );
        *resp.body_mut() = boxed_body(Full::new(packed));
    } else {
        // 直通上游 body：内存占用与响应体大小无关。
        *resp.body_mut() = boxed_body(upstream_resp.into_body());
    }
    *resp.status_mut() = status;
    Ok(resp)
}

/// 构建上游 URI（保留原始 path/query）。
fn build_upstream_uri(upstream: &str, original: &Uri) -> Result<Uri> {
    let base = upstream.parse::<Uri>().context("解析上游地址失败")?;
    let base_path = base.path().trim_end_matches('/');
    let orig_path = original.path();
    let joined_path = if base_path.is_empty() || base_path == "/" {
        orig_path.to_string()
    } else if orig_path == "/" {
        base_path.to_string()
    } else {
        format!("{}{}", base_path, orig_path)
    };
    let mut path_and_query = joined_path;
    if let Some(q) = original.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }
    let scheme = base.scheme_str().unwrap_or("http");
    let authority = base
        .authority()
        .ok_or_else(|| anyhow!("上游地址缺少 authority"))?
        .as_str();
    let uri = format!("{}://{}{}", scheme, authority, path_and_query)
        .parse::<Uri>()
        .context("构建上游 URI 失败")?;
    Ok(uri)
}

/// 设置转发请求头（X-Forwarded-* 等）并应用站点头规则。
fn prepare_forward_headers(
    headers: &mut hyper::HeaderMap,
    original_host: Option<&HeaderValue>,
    xff: &str,
    client_ip: &str,
    site: &SiteConfig,
    cfg: &RuntimeConfig,
    is_tls: bool,
) {
    // 移除 hop-by-hop 头。
    let to_remove: Vec<HeaderName> = headers
        .keys()
        .filter(|k| is_hop_by_hop_header(k.as_str()))
        .cloned()
        .collect();
    for k in to_remove {
        headers.remove(k);
    }

    // 转发头。
    let forward = site
        .options
        .forward_headers
        .unwrap_or(cfg.main.defaults.forward_headers);
    if forward {
        // X-Forwarded-For 追加客户端 IP。
        if let Ok(v) = HeaderValue::from_str(xff) {
            headers.insert(HeaderName::from_static("x-forwarded-for"), v);
        }
        // X-Forwarded-Proto：根据入口协议设置。
        let proto = if is_tls { "https" } else { "http" };
        headers.insert(
            HeaderName::from_static("x-forwarded-proto"),
            HeaderValue::from_static(proto),
        );
        // X-Forwarded-Host。
        if let Some(host) = original_host.cloned() {
            headers.insert(HeaderName::from_static("x-forwarded-host"), host);
        }
        // X-Real-IP。
        if let Ok(v) = HeaderValue::from_str(client_ip) {
            headers.insert(HeaderName::from_static("x-real-ip"), v);
        }
    }

    // 站点自定义请求头：移除后再追加/覆盖。
    for name in &site.headers.remove_from_request {
        if let Ok(n) = HeaderName::from_bytes(name.as_bytes()) {
            headers.remove(n);
        }
    }
    for (k, v) in &site.headers.add_to_request {
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            headers.insert(name, value);
        }
    }
}

/// 应用站点响应头规则。
fn apply_response_header_rules(headers: &mut hyper::HeaderMap, site: &SiteConfig) {
    for name in &site.headers.remove_from_response {
        if let Ok(n) = HeaderName::from_bytes(name.as_bytes()) {
            headers.remove(n);
        }
    }
    for (k, v) in &site.headers.add_to_response {
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            headers.insert(name, value);
        }
    }
}

/// 判断 hop-by-hop 头（简化版）。
fn is_hop_by_hop_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "proxy-connection"
    )
}

/// 处理 WebSocket/Upgrade 隧道（简化实现：建立上游连接并双向拷贝）。
async fn handle_upgrade(
    req: Request<Incoming>,
    upstream_url: &str,
    site: &SiteConfig,
    _peer: SocketAddr,
) -> Response<ProxyBody> {
    // 仅支持 HTTP 上游的升级透传（v0.1）。
    let upstream = match upstream_url.parse::<Uri>() {
        Ok(u) => u,
        Err(_) => return text_response(StatusCode::BAD_GATEWAY, "Invalid upstream"),
    };
    let host = match upstream.host() {
        Some(h) => h.to_string(),
        None => return text_response(StatusCode::BAD_GATEWAY, "Invalid upstream host"),
    };
    let port = upstream
        .port_u16()
        .unwrap_or(if upstream.scheme_str() == Some("https") {
            443
        } else {
            80
        });
    let upstream_addr = format!("{}:{}", host, port);

    // 先连接上游。
    let upstream_stream = match TcpStream::connect(&upstream_addr).await {
        Ok(s) => s,
        Err(e) => {
            error!("升级连接上游失败: {e}");
            return text_response(StatusCode::BAD_GATEWAY, "Upstream connect failed");
        }
    };

    // 构造发往上游的原始请求头。
    let path = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    let mut raw = format!("{} {} HTTP/1.1\r\n", req.method(), path);
    for (name, value) in req.headers().iter() {
        if let Ok(v) = value.to_str() {
            raw.push_str(&format!("{}: {}\r\n", name.as_str(), v));
        }
    }
    if !req.headers().contains_key(HOST) {
        raw.push_str(&format!("Host: {}\r\n", host));
    }
    raw.push_str("\r\n");

    // 在后台执行升级桥接。
    tokio::spawn(async move {
        // 升级客户端连接。
        let upgraded = match hyper::upgrade::on(req).await {
            Ok(u) => u,
            Err(e) => {
                error!("客户端升级失败: {e}");
                return;
            }
        };
        let mut client_io = TokioIo::new(upgraded);
        let mut upstream_io = upstream_stream;

        // 先把请求头写给上游。
        use tokio::io::AsyncWriteExt;
        if let Err(e) = upstream_io.write_all(raw.as_bytes()).await {
            error!("写入上游升级请求失败: {e}");
            return;
        }

        // 双向拷贝。
        let _ = tokio::io::copy_bidirectional(&mut client_io, &mut upstream_io).await;
    });

    // 返回 101 协议切换响应给客户端（由 hyper upgrade 配合处理）。
    let mut resp = Response::new(boxed_body(Full::new(Bytes::new())));
    *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    // 复制升级相关头。
    // 注意：hyper 在 upgrade 场景下通常由客户端/服务端握手头驱动，这里做最小透传。
    resp.headers_mut().insert(
        hyper::header::CONNECTION,
        HeaderValue::from_static("upgrade"),
    );
    // 如果原请求带 Upgrade 头，透传其值。
    // （实际生产应更严格地与上游握手结果对齐，v0.1 先保证隧道可用）
    if let Some(upgrade) = req_headers_upgrade_value(site) {
        if let Ok(v) = HeaderValue::from_str(&upgrade) {
            resp.headers_mut().insert(hyper::header::UPGRADE, v);
        }
    }
    resp
}

/// 获取升级头值（简化：默认 websocket）。
fn req_headers_upgrade_value(_site: &SiteConfig) -> Option<String> {
    Some("websocket".to_string())
}

/// 根据配置与 .nodb 证书真源构建 HTTPS 运行时（单向流：DB -> 本地 PEM -> TLS）。
async fn build_https_runtime(cfg: &RuntimeConfig, store: &StateStore) -> Result<HttpsRuntime> {
    // 确保 rustls crypto provider 已安装（ring）。
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let mut resolver = tls::SniCertResolver::new();
    let mut loaded = 0usize;

    for site in &cfg.sites {
        if !site.enabled {
            continue;
        }
        // manual: 使用站点指定 cert_name；acme: 使用约定名称 acme__<site.name>。
        let cert_name = match site.https.mode.as_str() {
            "manual" => site.https.cert_name.clone(),
            "acme" => Some(format!("acme__{}", site.name)),
            _ => None,
        };
        let Some(cert_name) = cert_name else {
            continue;
        };
        let Some(cert) = store.get_cert(&cert_name)? else {
            if site.https.mode == "manual" {
                warn!("站点 {} 引用的证书不存在于 .nodb: {}", site.name, cert_name);
            } else {
                info!(
                    "站点 {} 暂无 ACME 证书，等待自动签发: {}",
                    site.name, cert_name
                );
            }
            continue;
        };

        // 未签发/签发失败的占位记录（PEM 为空）属正常中间态：跳过该站点，不影响启动。
        if cert.cert_pem.trim().is_empty() || cert.key_pem.trim().is_empty() {
            warn!(
                "站点 {} 的证书尚未签发（{}），跳过 SNI 绑定，等待自动签发",
                site.name, cert.name
            );
            continue;
        }
        // 单向流：运行态直接从 .nodb 真源的字节装载；磁盘 PEM 仅作派生物。
        let loaded_cert =
            match tls::load_pem_from_bytes(cert.cert_pem.as_bytes(), cert.key_pem.as_bytes()) {
                Ok(loaded) => loaded,
                Err(e) => {
                    // 单张证书损坏只影响该站点，不阻断整机启动。
                    warn!(
                        "站点 {} 的证书无法解析（{}）: {:#}，跳过该站点",
                        site.name, cert.name, e
                    );
                    continue;
                }
            };
        // 重写派生 PEM（以 DB 为准自愈盘上差异）。
        let _ = tls::materialize_cert_files(
            &cfg.main.lets_encrypt.certs_dir,
            &cert.name,
            &cert.cert_pem,
            &cert.key_pem,
        );
        // 绑定站点 host（精确/通配符）。正则主机暂不用于 SNI 选择。
        if let Some(host) = &site.match_rule.host {
            resolver.add(host, loaded_cert)?;
            loaded += 1;
        } else if let Some(host) = &site.match_rule.host_wildcard {
            // 重新加载一次字节用于第二次 add（LoadedCert 不可 Clone）
            let lc = tls::load_pem_from_bytes(cert.cert_pem.as_bytes(), cert.key_pem.as_bytes())?;
            resolver.add(host, lc)?;
            loaded += 1;
        } else {
            warn!(
                "站点 {} 使用 regex host，v0.1 暂不支持用于 SNI 证书匹配",
                site.name
            );
        }
    }

    let has_cert = loaded > 0;
    let resolver = Arc::new(tls::ReloadableCertResolver::new(resolver));
    if !has_cert {
        warn!("HTTPS 已监听但当前无可用证书；签发/导入后自动热加载");
    }
    let tls_config = tls::build_sni_server_config(resolver.clone())?;
    Ok(HttpsRuntime {
        tls_config,
        cert_resolver: resolver,
    })
}

/// HTTPS 运行时（TLS 配置 + 可热更新证书解析器）。
#[derive(Clone)]
struct HttpsRuntime {
    /// TLS 服务端配置。
    tls_config: Arc<rustls::ServerConfig>,
    /// 可热更新 SNI 证书解析器。
    cert_resolver: Arc<tls::ReloadableCertResolver>,
}

/// 绑定监听端口（优先 IPv6 双栈，失败回退 IPv4）；都被占用时报错退出。
async fn bind_port(port: u16, label: &str) -> Result<TcpListener> {
    let v6 = SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port));
    match TcpListener::bind(v6).await {
        Ok(listener) => Ok(listener),
        Err(v6_err) => {
            let v4 = SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, port));
            match TcpListener::bind(v4).await {
                Ok(listener) => Ok(listener),
                Err(v4_err) => Err(anyhow!(
                    "{label} 监听失败: :{port}（端口被占用或权限不足；可用 ss -lntp | grep :{port} 检查）IPv6: {v6_err}, IPv4: {v4_err}"
                )),
            }
        }
    }
}

/// 取实际绑定地址文本（面板展示用）。
fn bound_text(listener: &TcpListener) -> String {
    listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}

/// 连接故障归因（只依据错误本身，不做推测）。
#[derive(Debug, PartialEq, Eq)]
enum ConnFault {
    /// 客户端在握手/请求/响应途中主动断开。
    ClientAborted,
    /// 客户端 TLS 能力与当前配置不兼容（rustls 明确报错）。
    ClientIncompatible,
    /// 未能为该连接选出证书（SNI 没有对应证书）。
    NoCertResolved,
    /// 其它未归类错误。
    Other,
}

/// 判定 io 错误是否属于客户端主动断开。
fn classify_io_error(err: &std::io::Error) -> ConnFault {
    use std::io::ErrorKind;
    match err.kind() {
        ErrorKind::UnexpectedEof
        | ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::BrokenPipe => return ConnFault::ClientAborted,
        _ => {}
    }
    // rustls 的判定文案是事实来源，直接据此归类。
    let msg = format!("{err:#}");
    if msg.contains("peer is incompatible") {
        return ConnFault::ClientIncompatible;
    }
    if msg.contains("no server certificate chain resolved") {
        return ConnFault::NoCertResolved;
    }
    ConnFault::Other
}

/// 判定 hyper 连接错误是否属于客户端主动断开。
fn classify_hyper_error(err: &hyper::Error) -> ConnFault {
    if err.is_incomplete_message() || err.is_closed() || err.is_canceled() {
        return ConnFault::ClientAborted;
    }
    if let Some(io) =
        std::error::Error::source(err).and_then(|e| e.downcast_ref::<std::io::Error>())
    {
        return classify_io_error(io);
    }
    ConnFault::Other
}

/// 记录 TLS 握手失败：客户端断开/不兼容为 INFO，无法选出证书与其它错误为 WARN。
fn log_handshake_error(peer: SocketAddr, err: &std::io::Error, has_cert: bool) {
    match classify_io_error(err) {
        ConnFault::ClientAborted => info!("客户端在 TLS 握手期间断开 peer={peer}"),
        ConnFault::ClientIncompatible => info!("客户端与当前 TLS 配置不兼容 peer={peer}"),
        ConnFault::NoCertResolved => warn!(
            "TLS 握手失败：未能为该连接选出证书（检查站点域名与证书绑定） peer={peer} err={err}"
        ),
        ConnFault::Other => {
            if has_cert {
                warn!("TLS 握手失败 peer={peer} err={err}");
            } else {
                warn!("TLS 握手失败：当前没有任何可用证书 peer={peer} err={err}");
            }
        }
    }
}

/// 记录连接级错误：客户端断开为 INFO，其余为 ERROR。
fn log_connection_error(peer: SocketAddr, err: &hyper::Error, is_tls: bool) {
    let label = if is_tls { "HTTPS" } else { "HTTP" };
    match classify_hyper_error(err) {
        ConnFault::ClientAborted => {
            if err.is_incomplete_message() {
                info!("客户端未发送完整 {label} 请求即断开 peer={peer}");
            } else {
                info!("客户端在响应完成前断开 peer={peer}");
            }
        }
        _ => error!("{label} 请求处理失败 peer={peer} err={err}"),
    }
}

/// 处理 ACME HTTP-01 challenge 请求。
fn try_serve_acme_challenge(
    req: &Request<Incoming>,
    state: &ProxyState,
) -> Option<Response<ProxyBody>> {
    let path = req.uri().path();
    let prefix = "/.well-known/acme-challenge/";
    if !path.starts_with(prefix) {
        return None;
    }
    let token = path.trim_start_matches(prefix).trim();
    if token.is_empty() {
        return Some(text_response(
            StatusCode::NOT_FOUND,
            "challenge token missing",
        ));
    }
    let guard = state.acme_challenges.read().ok()?;
    if let Some(key_auth) = guard.get(token) {
        return Some(text_response(StatusCode::OK, key_auth));
    }
    Some(text_response(StatusCode::NOT_FOUND, "challenge not found"))
}

/// 内置默认页（用于未配置业务上游时的生产默认站点）。
fn builtin_default_page(cfg: &RuntimeConfig, site: &SiteConfig) -> Response<ProxyBody> {
    let body = welcome::page(cfg, site);
    let mut resp = Response::new(boxed_body(Full::new(Bytes::from(body))));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp
}

/// 构造纯文本响应。
fn text_response(status: StatusCode, msg: &str) -> Response<ProxyBody> {
    let mut resp = Response::new(boxed_body(Full::new(Bytes::from(msg.to_string()))));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        AdminConfig, DefaultsConfig, LetsEncryptConfig, MainConfig, MatchConfig,
        ObservabilityConfig, PortsConfig, ServiceConfig, SiteHttpsConfig, SiteOptionsConfig,
        StateConfig, UpstreamConfig,
    };
    use crate::state::CertRecord;

    /// 构造最小运行配置（一个 ACME 站点）。
    fn runtime_config(certs_dir: &str) -> RuntimeConfig {
        let main = MainConfig {
            version: 1,
            service: ServiceConfig {
                data_dir: "./data".to_string(),
                log: "info".to_string(),
            },
            ports: PortsConfig {
                http: 8080,
                https: 8443,
            },
            admin: AdminConfig {
                enabled: true,
                listen: "127.0.0.1:81".to_string(),
                allow_first_setup: true,
                require_https: false,
                trusted_proxies: Vec::new(),
                login_max_attempts: 5,
                login_window_secs: 600,
                login_lock_secs: 900,
            },
            state: StateConfig {
                db: "./test.nodb".to_string(),
            },
            lets_encrypt: LetsEncryptConfig {
                enabled: false,
                email: String::new(),
                mode: "staging".to_string(),
                certs_dir: certs_dir.to_string(),
                accounts_dir: "./acme".to_string(),
                renew_before_days: 30,
            },
            defaults: DefaultsConfig {
                connect_timeout_secs: 5,
                upstream_timeout_secs: 30,
                max_body_mb: 10,
                websocket: true,
                gzip: "auto".to_string(),
                forward_headers: true,
                redirect_http_to_https: false,
            },
            observability: ObservabilityConfig::default(),
            security: crate::config::SecurityConfig::default(),
        };
        let site = SiteConfig {
            name: "demo".to_string(),
            enabled: true,
            match_rule: MatchConfig {
                host: Some("demo.test".to_string()),
                ..Default::default()
            },
            to: UpstreamConfig {
                url: "http://127.0.0.1:3000".to_string(),
                upstreams: Vec::new(),
            },
            https: SiteHttpsConfig {
                mode: "acme".to_string(),
                cert_name: None,
                redirect_http: false,
            },
            options: SiteOptionsConfig::default(),
            headers: Default::default(),
        };
        RuntimeConfig {
            main,
            sites: vec![site],
        }
    }

    /// 构造一个指向临时目录的存储。
    fn temp_store(tag: &str) -> (std::path::PathBuf, StateStore) {
        let dir = std::env::temp_dir().join(format!("inlet-test-{tag}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let store =
            StateStore::open(dir.join("state.nodb").to_str().expect("路径")).expect("打开状态库");
        (dir, store)
    }

    /// 占位记录（PEM 为空）不应导致启动失败。
    #[tokio::test]
    async fn skips_empty_cert_record() {
        let (dir, store) = temp_store("empty");
        store
            .upsert_cert(&CertRecord {
                name: "acme__demo".to_string(),
                domain: "demo.test".to_string(),
                source: "acme".to_string(),
                cert_pem: String::new(),
                key_pem: String::new(),
                chain_pem: String::new(),
                not_before: String::new(),
                not_after: String::new(),
                status: "error".to_string(),
                last_error: "签发失败".to_string(),
                created_at: String::new(),
                updated_at: String::new(),
            })
            .expect("写入占位记录");
        let cfg = runtime_config(dir.to_str().expect("路径"));
        let runtime = build_https_runtime(&cfg, &store)
            .await
            .expect("不应启动失败");
        assert!(!runtime.cert_resolver.has_cert());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 客户端主动断开应按事实归类，不能被当作服务端错误。
    #[test]
    fn classifies_client_abort() {
        use std::io::{Error, ErrorKind};
        assert_eq!(
            classify_io_error(&Error::from(ErrorKind::UnexpectedEof)),
            ConnFault::ClientAborted
        );
        assert_eq!(
            classify_io_error(&Error::from(ErrorKind::ConnectionReset)),
            ConnFault::ClientAborted
        );
        assert_eq!(
            classify_io_error(&Error::from(ErrorKind::BrokenPipe)),
            ConnFault::ClientAborted
        );
    }

    /// rustls 的两种判定文案要各自归类，不能混为一谈。
    #[test]
    fn classifies_rustls_messages() {
        assert_eq!(
            classify_io_error(&std::io::Error::other("peer is incompatible")),
            ConnFault::ClientIncompatible
        );
        assert_eq!(
            classify_io_error(&std::io::Error::other(
                "no server certificate chain resolved"
            )),
            ConnFault::NoCertResolved
        );
        assert_eq!(
            classify_io_error(&std::io::Error::other("boom")),
            ConnFault::Other
        );
    }

    /// 精确 host 站点必须优先于 `*` 兜底站点（顺序无关）。
    #[test]
    fn exact_host_beats_catch_all() {
        /// 构造指定 host 规则的站点。
        fn site(name: &str, host: Option<&str>, wildcard: Option<&str>) -> SiteConfig {
            SiteConfig {
                name: name.to_string(),
                enabled: true,
                match_rule: MatchConfig {
                    host: host.map(str::to_string),
                    host_wildcard: wildcard.map(str::to_string),
                    path_prefix: Some("/".to_string()),
                    ..Default::default()
                },
                to: UpstreamConfig {
                    url: "http://127.0.0.1:3000".to_string(),
                    upstreams: Vec::new(),
                },
                https: SiteHttpsConfig {
                    mode: "off".to_string(),
                    cert_name: None,
                    redirect_http: false,
                },
                options: SiteOptionsConfig::default(),
                headers: Default::default(),
            }
        }
        let sites = vec![
            site("default", None, Some("*")),
            site("hub", Some("hub.test.local"), None),
        ];
        let picked = best_site(&sites, Some("hub.test.local"), "/").expect("应有匹配");
        assert_eq!(picked.name, "hub");
        let fallback = best_site(&sites, Some("other.test.local"), "/").expect("应有兜底");
        assert_eq!(fallback.name, "default");
    }

    /// 合法证书应被装载并可用于 SNI。
    #[tokio::test]
    async fn loads_valid_cert_record() {
        let (dir, store) = temp_store("valid");
        let params =
            rcgen::CertificateParams::new(vec!["demo.test".to_string()]).expect("证书参数");
        let key = rcgen::KeyPair::generate().expect("私钥");
        let cert = params.self_signed(&key).expect("签发");
        store
            .upsert_cert(&CertRecord {
                name: "acme__demo".to_string(),
                domain: "demo.test".to_string(),
                source: "acme".to_string(),
                cert_pem: cert.pem(),
                key_pem: key.serialize_pem(),
                chain_pem: String::new(),
                not_before: String::new(),
                not_after: String::new(),
                status: "active".to_string(),
                last_error: String::new(),
                created_at: String::new(),
                updated_at: String::new(),
            })
            .expect("写入证书");
        let cfg = runtime_config(dir.to_str().expect("路径"));
        let runtime = build_https_runtime(&cfg, &store).await.expect("应装载成功");
        assert!(runtime.cert_resolver.has_cert());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
