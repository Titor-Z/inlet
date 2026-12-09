//! 内置默认站欢迎页：单文件 HTML，零外部请求，配色取自 `docs/DESIGN.md` 的暗色令牌。

use crate::config::{RuntimeConfig, SiteConfig};

/// 页面模板。`{{TOKEN}}` 由 [`render`] 替换，避免在 `format!` 里转义大量花括号。
const PAGE: &str = r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark">
<title>Inlet 已就绪</title>
<style>
*,*::before,*::after{box-sizing:border-box}
:root{
  --canvas:#0f1b2b;--ink:#e6ecf5;--muted:#93a4ba;
  --line:#22344a;--hairline:#2a3e58;--chip:#16273d;--accent:#7fa4d6;
}
html,body{margin:0}
body{
  min-height:100vh;display:flex;align-items:center;justify-content:center;
  padding:64px 20px;background:var(--canvas);color:var(--ink);
  font:400 15px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
  -webkit-font-smoothing:antialiased;
}
/* 顶部一层极淡主色光晕：给深色画布一点深度，不使用阴影 */
body::before{
  content:"";position:fixed;left:0;right:0;top:-28vh;height:70vh;pointer-events:none;
  background:radial-gradient(60% 100% at 50% 100%,rgba(127,164,214,.10),transparent 70%);
}
main{position:relative;width:100%;max-width:640px}
.top{display:flex;align-items:center;justify-content:space-between;gap:16px}
.wordmark{font-size:12px;font-weight:700;letter-spacing:.2em}
.status{display:inline-flex;align-items:center;gap:7px;font-size:12px;color:var(--muted)}
.dot{width:5px;height:5px;border-radius:50%;background:var(--accent)}
h1{margin:32px 0 0;font-size:clamp(30px,5.2vw,44px);font-weight:600;letter-spacing:-.025em;line-height:1.12}
.lead{margin:16px 0 0;color:var(--muted)}
.rule{height:1px;margin:52px 0 0;border:0;background:var(--hairline)}
.endpoints{margin:0;padding:0}
.row{display:flex;align-items:baseline;justify-content:space-between;gap:16px;padding:15px 0;border-bottom:1px solid var(--line)}
.row:last-child{border-bottom:0}
dt{font-size:13px;color:var(--muted)}
dd{margin:0;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:14px;font-variant-numeric:tabular-nums}
.next{margin-top:52px}
.eyebrow{font-size:11px;font-weight:600;letter-spacing:.14em;text-transform:uppercase;color:var(--muted)}
.next p{margin:12px 0 0}
code{
  padding:1px 6px;border:1px solid var(--line);border-radius:4px;background:var(--chip);
  font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px;
}
footer{display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px 16px;margin-top:64px;font-size:12px;color:var(--muted)}
@media (max-width:400px){
  body{padding:40px 18px}
  .row{flex-wrap:wrap}
}
</style>
</head>
<body>
<main>
  <div class="top">
    <span class="wordmark">INLET</span>
    <span class="status"><span class="dot" aria-hidden="true"></span>运行中</span>
  </div>

  <h1>服务已就绪</h1>
  <p class="lead">默认站点 <code>{{SITE}}</code> 已在 {{HTTP}} 端口响应，尚未指向上游服务。</p>

  <hr class="rule">

  <dl class="endpoints">
    <div class="row"><dt>HTTP</dt><dd>:{{HTTP}}</dd></div>
    <div class="row"><dt>HTTPS</dt><dd>:{{HTTPS}}</dd></div>
    <div class="row"><dt>管理面板</dt><dd>{{ADMIN}}</dd></div>
  </dl>

  <div class="next">
    <span class="eyebrow">下一步</span>
    <p>编辑 <code>conf.d/00-default.toml</code>，把 <code>site.to.url</code> 指向你的服务地址，保存后配置热生效。</p>
  </div>

  <footer>
    <span>管理面板首次使用需初始化管理员账号</span>
    <span>内置默认页</span>
  </footer>
</main>
</body>
</html>
"#;

/// 渲染内置欢迎页（未配置业务上游时的生产默认站点）。
pub fn page(cfg: &RuntimeConfig, site: &SiteConfig) -> String {
    render(
        &site.name,
        cfg.main.ports.http,
        cfg.main.ports.https,
        &cfg.main.admin.listen,
    )
}

/// 替换模板占位符；站点名与监听地址来自配置，按 HTML 转义后插入。
fn render(site: &str, http: u16, https: u16, admin: &str) -> String {
    PAGE.replace("{{SITE}}", &escape_html(site))
        .replace("{{HTTP}}", &http.to_string())
        .replace("{{HTTPS}}", &https.to_string())
        .replace("{{ADMIN}}", &escape_html(admin))
}

/// 转义会改变 HTML 结构的五个字符。
fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 站点名与监听地址中的标签字符必须转义，避免配置注入页面结构。
    #[test]
    fn escapes_interpolated_values() {
        let html = render("<script>x</script>", 80, 443, "0.0.0.0:81\"'&");
        assert!(!html.contains("<script>x"));
        assert!(html.contains("&lt;script&gt;x&lt;/script&gt;"));
        assert!(html.contains("0.0.0.0:81&quot;&#39;&amp;"));
    }

    /// 占位符必须全部消费，端口以纯数字出现。
    #[test]
    fn fills_all_placeholders() {
        let html = render("default", 8080, 8443, "0.0.0.0:81");
        assert!(!html.contains("{{"));
        assert!(html.contains(":8080") && html.contains(":8443") && html.contains("0.0.0.0:81"));
    }
}
