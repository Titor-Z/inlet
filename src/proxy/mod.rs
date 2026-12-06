use crate::config::{RuntimeConfig, SiteConfig};
use crate::control;
use crate::state::StateStore;
use crate::tls;
use anyhow::{anyhow, Context, Result};
use axum::Router;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{HeaderName, HeaderValue, HOST};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, Uri};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tracing::{error, info, warn};

/// 共享代理状态。
#[derive(Clone)]
struct ProxyState {
    /// 运行配置。
    cfg: Arc<RuntimeConfig>,
    /// HTTP 客户端（用于转发到上游）。
    client: Client<HttpConnector, Incoming>,
    /// ACME HTTP-01 challenge 内存存储（token -> key_authorization）。
    acme_challenges: Arc<std::sync::RwLock<std::collections::HashMap<String, String>>>,
}

/// 启动代理服务与管理面板。
pub async fn run(cfg: RuntimeConfig, store: StateStore) -> Result<()> {
    let cfg = Arc::new(cfg);
    // 构建上游 HTTP 客户端。
    let mut connector = HttpConnector::new();
    connector.set_connect_timeout(Some(std::time::Duration::from_secs(cfg.main.defaults.connect_timeout_secs)));
    let client: Client<HttpConnector, Incoming> = Client::builder(TokioExecutor::new())
        .http1_preserve_header_case(true)
        .http1_title_case_headers(false)
        .build(connector);

    // 启动管理面板（axum）。
    if cfg.main.admin.enabled {
        let admin_cfg = (*cfg).clone();
        let admin_store = store.clone();
        let listen: SocketAddr = cfg
            .main
            .admin
            .listen
            .parse()
            .context("解析 admin.listen 失败")?;
        tokio::spawn(async move {
            if let Err(e) = run_admin(listen, admin_cfg, admin_store).await {
                error!("管理面板启动失败: {e:#}");
            }
        });
        info!("管理面板监听: {}", cfg.main.admin.listen);
    }

    // 启动 HTTP 代理监听（优先 IPv6 双栈，支持公网 IPv6 测试）。
    let http_listener = bind_dual_stack(cfg.main.ports.http)
        .await
        .with_context(|| format!("监听 HTTP 失败: :{}", cfg.main.ports.http))?;
    info!("HTTP 监听: {}", http_listener.local_addr().map(|a| a.to_string()).unwrap_or_else(|_| cfg.main.ports.http.to_string()));

    let acme_challenges = Arc::new(std::sync::RwLock::new(std::collections::HashMap::new()));
    let state = ProxyState {
        cfg: cfg.clone(),
        client,
        acme_challenges: acme_challenges.clone(),
    };

    // 启动 HTTPS 监听（常驻）。证书可来自 .nodb 真源（manual/acme），ACME 签发后热更新。
    let runtime = build_https_runtime(&cfg, &store).await?;
    let https_listener = bind_dual_stack(cfg.main.ports.https)
        .await
        .with_context(|| format!("监听 HTTPS 失败: :{}", cfg.main.ports.https))?;
    info!("HTTPS 监听: {}", https_listener.local_addr().map(|a| a.to_string()).unwrap_or_else(|_| cfg.main.ports.https.to_string()));
    let https_state = state.clone();
    let tls_acceptor = tokio_rustls::TlsAcceptor::from(runtime.tls_config.clone());
    tokio::spawn(async move {
        loop {
            match https_listener.accept().await {
                Ok((stream, peer)) => {
                    let acceptor = tls_acceptor.clone();
                    let st = https_state.clone();
                    tokio::spawn(async move {
                        match acceptor.accept(stream).await {
                            Ok(tls_stream) => {
                                if let Err(e) = serve_tls_conn(tls_stream, peer, st).await {
                                    error!("HTTPS 连接处理失败({peer}): {e:#}");
                                }
                            }
                            Err(e) => error!("TLS 握手失败({peer}): {e:#}"),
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

    // 启动 ACME 自动签发/续期循环（默认 Let's Encrypt，HTTP-01）。
    if let Some(acme) = crate::acme::AcmeManager::from_config(&cfg, store.clone(), acme_challenges.clone(), runtime.cert_resolver.clone())? {
        tokio::spawn(async move {
            acme.run_loop().await;
        });
        info!("ACME 自动证书任务已启动");
    } else {
        warn!("ACME 未启动（未启用或无 acme 站点或邮箱为空）");
    }

    loop {
        // 接收客户端连接。
        let (stream, peer) = http_listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(e) = serve_conn(stream, peer, state).await {
                // 连接级错误记录后继续服务其他连接。
                error!("代理连接处理失败({peer}): {e:#}");
            }
        });
    }
}

/// 启动管理面板 HTTP 服务。
async fn run_admin(listen: SocketAddr, cfg: RuntimeConfig, store: StateStore) -> Result<()> {
    let app: Router = control::router(cfg, store);
    let listener = TcpListener::bind(listen).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

/// 处理单个 TCP 连接（HTTP/1.1）。
async fn serve_conn(stream: TcpStream, peer: SocketAddr, state: ProxyState) -> Result<()> {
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
        .await
        .context("HTTP 连接处理失败")?;
    Ok(())
}

/// 处理单个 TLS 连接（HTTPS，HTTP/1.1）。
async fn serve_tls_conn(stream: tokio_rustls::server::TlsStream<TcpStream>, peer: SocketAddr, state: ProxyState) -> Result<()> {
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
        .await
        .context("HTTPS 连接处理失败")?;
    Ok(())
}

/// 处理单个 HTTP 请求。
async fn handle_request(req: Request<Incoming>, peer: SocketAddr, state: ProxyState, is_tls: bool) -> Response<Full<Bytes>> {
    // ACME HTTP-01 challenge 响应（优先于跳转/路由）。
    if let Some(resp) = try_serve_acme_challenge(&req, &state) {
        return resp;
    }

    // 选择匹配站点。
    let Some(site) = select_site(&state.cfg, &req) else {
        return text_response(StatusCode::NOT_FOUND, "No matching site");
    };

    // HTTP -> HTTPS 跳转（当站点要求时）。
    if site.https.redirect_http && !is_tls {
        if let Some(location) = build_https_redirect(&req) {
            let mut resp = Response::new(Full::new(Bytes::new()));
            *resp.status_mut() = StatusCode::MOVED_PERMANENTLY;
            resp.headers_mut().insert(
                hyper::header::LOCATION,
                HeaderValue::from_str(&location).unwrap_or_else(|_| HeaderValue::from_static("/")),
            );
            return resp;
        }
    }

    // WebSocket/升级请求走隧道转发。
    if is_upgrade_request(&req) && site_option_websocket(&site, &state.cfg) {
        return handle_upgrade(req, &site, peer).await;
    }

    // 普通 HTTP 请求转发。
    match proxy_http(req, &site, peer, &state, is_tls).await {
        Ok(resp) => resp,
        Err(e) => {
            error!("上游转发失败 site={} err={e:#}", site.name);
            text_response(StatusCode::BAD_GATEWAY, "Bad Gateway")
        }
    }
}

/// 选择匹配站点（按配置顺序，首个命中）。
fn select_site(cfg: &RuntimeConfig, req: &Request<Incoming>) -> Option<SiteConfig> {
    let host = extract_host(req);
    let path = req.uri().path().to_string();
    cfg.sites
        .iter()
        .find(|s| s.enabled && match_host(s, host.as_deref()) && match_path(s, &path))
        .cloned()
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
    let Some(host) = host else { return false; };
    let m = &site.match_rule;
    if let Some(exact) = &m.host {
        return host == exact.to_lowercase();
    }
    if let Some(pattern) = &m.host_wildcard {
        return wildcard_match(&pattern.to_lowercase(), host);
    }
    if let Some(re) = &m.host_regex {
        return regex::Regex::new(re).map(|r| r.is_match(host)).unwrap_or(false);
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
        return regex::Regex::new(re).map(|r| r.is_match(path)).unwrap_or(false);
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
    regex::Regex::new(&re).map(|r| r.is_match(text)).unwrap_or(false)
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
    site.options.websocket.unwrap_or(cfg.main.defaults.websocket)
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
) -> Result<Response<Full<Bytes>>> {
    // 内置默认页（生产交付默认站点使用，避免示例/测试上游）。
    if site.to.url.trim() == "builtin:default" {
        return Ok(builtin_default_page(&state.cfg, site));
    }
    // 构造上游 URI。
    let upstream_uri = build_upstream_uri(&site.to.url, req.uri())?;

    // 先提取构造转发头所需信息，避免可变/不可变借用冲突。
    let original_host = req.headers().get(HOST).cloned();
    let client_ip = peer.ip().to_string();
    let xff = req.headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .map(|v| format!("{v}, {client_ip}"))
        .unwrap_or_else(|| client_ip.clone());

    // 处理请求头（转发头/自定义头）。
    prepare_forward_headers(req.headers_mut(), original_host.as_ref(), &xff, &client_ip, site, &state.cfg, is_tls);

    // 替换目标 URI 和 Host。
    *req.uri_mut() = upstream_uri.clone();
    if let Some(authority) = upstream_uri.authority().map(|a| a.as_str()) {
        req.headers_mut()
            .insert(HOST, HeaderValue::from_str(authority).context("设置上游 Host 失败")?);
    }

    // 发送到上游。
    let upstream_resp = state
        .client
        .request(req)
        .await
        .context("请求上游失败")?;

    // 读取上游响应体（v0.1 简化为缓冲；后续可优化为流式）。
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
        .body(Full::new(Bytes::new()))
        .context("构建响应失败")?;
    apply_response_header_rules(resp.headers_mut(), site);

    let body_bytes = upstream_resp
        .collect()
        .await
        .context("读取上游响应体失败")?
        .to_bytes();
    *resp.body_mut() = Full::new(body_bytes);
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
    let authority = base.authority().ok_or_else(|| anyhow!("上游地址缺少 authority"))?.as_str();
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
    let forward = site.options.forward_headers.unwrap_or(cfg.main.defaults.forward_headers);
    if forward {
        // X-Forwarded-For 追加客户端 IP。
        if let Ok(v) = HeaderValue::from_str(xff) {
            headers.insert(HeaderName::from_static("x-forwarded-for"), v);
        }
        // X-Forwarded-Proto：根据入口协议设置。
        let proto = if is_tls { "https" } else { "http" };
        headers.insert(HeaderName::from_static("x-forwarded-proto"), HeaderValue::from_static(proto));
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
        if let (Ok(name), Ok(value)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) {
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
        if let (Ok(name), Ok(value)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) {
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
async fn handle_upgrade(req: Request<Incoming>, site: &SiteConfig, _peer: SocketAddr) -> Response<Full<Bytes>> {
    // 仅支持 HTTP 上游的升级透传（v0.1）。
    let upstream = match site.to.url.parse::<Uri>() {
        Ok(u) => u,
        Err(_) => return text_response(StatusCode::BAD_GATEWAY, "Invalid upstream"),
    };
    let host = match upstream.host() {
        Some(h) => h.to_string(),
        None => return text_response(StatusCode::BAD_GATEWAY, "Invalid upstream host"),
    };
    let port = upstream.port_u16().unwrap_or(if upstream.scheme_str() == Some("https") { 443 } else { 80 });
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
    let mut resp = Response::new(Full::new(Bytes::new()));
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
        let Some(cert_name) = cert_name else { continue; };
        let Some(cert) = store.get_cert(&cert_name)? else {
            if site.https.mode == "manual" {
                warn!("站点 {} 引用的证书不存在于 .nodb: {}", site.name, cert_name);
            } else {
                info!("站点 {} 暂无 ACME 证书，等待自动签发: {}", site.name, cert_name);
            }
            continue;
        };

        // 单向流：从 DB 生成本地 PEM（派生物）。
        let (cert_path, key_path) = tls::materialize_cert_files(
            &cfg.main.lets_encrypt.certs_dir,
            &cert.name,
            &cert.cert_pem,
            &cert.key_pem,
        )?;
        let loaded_cert = tls::load_pem_cert(
            cert_path.to_string_lossy().as_ref(),
            key_path.to_string_lossy().as_ref(),
        )?;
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
            warn!("站点 {} 使用 regex host，v0.1 暂不支持用于 SNI 证书匹配", site.name);
        }
    }

    let resolver = Arc::new(tls::ReloadableCertResolver::new(resolver));
    if loaded == 0 {
        warn!("HTTPS 已监听但当前无可用证书；ACME 首次签发成功后会自动热加载");
    }
    let tls_config = tls::build_sni_server_config(resolver.clone())?;
    Ok(HttpsRuntime { tls_config, cert_resolver: resolver })
}

/// HTTPS 运行时（TLS 配置 + 可热更新证书解析器）。
#[derive(Clone)]
struct HttpsRuntime {
    /// TLS 服务端配置。
    tls_config: Arc<rustls::ServerConfig>,
    /// 可热更新 SNI 证书解析器。
    cert_resolver: Arc<tls::ReloadableCertResolver>,
}

/// 绑定监听端口（优先 IPv6 双栈，失败则回退 IPv4）。
async fn bind_dual_stack(port: u16) -> Result<TcpListener> {
    // 先尝试 [::]:port（多数 Linux/macOS 可双栈接收 IPv4+IPv6）。
    let v6 = SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port));
    match TcpListener::bind(v6).await {
        Ok(l) => Ok(l),
        Err(_) => {
            // 回退 IPv4。
            let v4 = SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, port));
            let l = TcpListener::bind(v4).await?;
            Ok(l)
        }
    }
}

/// 处理 ACME HTTP-01 challenge 请求。
fn try_serve_acme_challenge(req: &Request<Incoming>, state: &ProxyState) -> Option<Response<Full<Bytes>>> {
    let path = req.uri().path();
    let prefix = "/.well-known/acme-challenge/";
    if !path.starts_with(prefix) {
        return None;
    }
    let token = path.trim_start_matches(prefix).trim();
    if token.is_empty() {
        return Some(text_response(StatusCode::NOT_FOUND, "challenge token missing"));
    }
    let guard = state.acme_challenges.read().ok()?;
    if let Some(key_auth) = guard.get(token) {
        return Some(text_response(StatusCode::OK, key_auth));
    }
    Some(text_response(StatusCode::NOT_FOUND, "challenge not found"))
}

/// 内置默认页（用于未配置业务上游时的生产默认站点）。
fn builtin_default_page(cfg: &RuntimeConfig, site: &SiteConfig) -> Response<Full<Bytes>> {
    let body = format!(
        "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Inlet 已运行</title>        <style>body{{font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,Helvetica,Arial,sans-serif;background:#0b1020;color:#eef2ff;margin:0;padding:40px}}        .card{{max-width:860px;margin:0 auto;background:#121936;border:1px solid #263056;border-radius:14px;padding:28px}}        h1{{margin:0 0 10px;font-size:28px}}p{{line-height:1.7;color:#c7d2fe}}code{{background:#0b1020;padding:2px 6px;border-radius:6px}}        .muted{{color:#9aa7d6;font-size:14px}}ul{{line-height:1.8}}</style></head><body><div class=\"card\">        <h1>Inlet 已启动</h1><p>默认站点 <code>{}</code> 正在运行，但尚未配置业务上游。</p>        <p>下一步：编辑 <code>conf.d/00-default.toml</code>（或新增站点文件），将 <code>site.to.url</code> 指向你的服务地址，然后重载/重启 Inlet。</p>        <ul><li>HTTP: <code>{}</code></li><li>HTTPS: <code>{}</code></li><li>Admin: <code>{}</code></li></ul>        <p class=\"muted\">管理面板首次使用需先初始化管理员账号。此页面为内置默认页，可通过配置站点上游替换。</p>        </div></body></html>",
        site.name,
        cfg.main.ports.http,
        cfg.main.ports.https,
        cfg.main.admin.listen
    );
    let mut resp = Response::new(Full::new(Bytes::from(body)));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp
}

/// 构造纯文本响应。
fn text_response(status: StatusCode, msg: &str) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from(msg.to_string())));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}
