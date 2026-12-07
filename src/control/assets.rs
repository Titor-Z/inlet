use axum::http::{StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use rust_embed::RustEmbed;

/// 内嵌前端构建产物（web/dist）。
/// debug 构建直接读磁盘，release 构建编译期内嵌。
#[derive(RustEmbed)]
#[folder = "web/dist/"]
struct Assets;

/// 静态资源响应（SPA fallback：未命中的非 /api 路径回退 index.html）。
pub async fn serve(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    // API 路径由单独路由处理，落到这里视为 404。
    if path.starts_with("api/") {
        return not_found();
    }
    let candidate = if path.is_empty() { "index.html" } else { path };

    if let Some(resp) = asset_response(candidate) {
        return resp;
    }
    // 深链回退到 SPA 入口（仅对无扩展名路径）。
    if !candidate.contains('.') {
        if let Some(resp) = asset_response("index.html") {
            return resp;
        }
    }
    not_found()
}

/// 读取单个资源并构造响应（含缓存策略）。
fn asset_response(path: &str) -> Option<Response> {
    let file = Assets::get(path)?;
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    // 带 hash 的产物长缓存；入口文件不缓存以保证发版即生效。
    let cache = if path.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    let body = file.data.into_owned();
    Some(
        (
            [
                (header::CONTENT_TYPE, mime.as_ref().to_string()),
                (header::CACHE_CONTROL, cache.to_string()),
            ],
            body,
        )
            .into_response(),
    )
}

/// 纯文本 404。
fn not_found() -> Response {
    (StatusCode::NOT_FOUND, "Not Found").into_response()
}
