fn main() {
    // 前端产物缺失时生成占位页，保证 cargo build 不会因 rust-embed 找不到目录而失败。
    let dist = std::path::Path::new("web/dist");
    let index = dist.join("index.html");
    if !index.exists() {
        let _ = std::fs::create_dir_all(dist);
        let _ = std::fs::write(
            &index,
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>Inlet</title></head>\
<body style=\"font:14px system-ui;display:grid;place-items:center;height:100vh;margin:0\">\
<div>前端未构建：请运行 <code>bun run --cwd web build</code> 后重新编译。</div></body></html>",
        );
        println!("cargo:warning=web/dist 不存在，已生成占位页；请运行 `bun run --cwd web build`");
    }
    println!("cargo:rerun-if-changed=web/dist");
    println!("cargo:rerun-if-changed=build.rs");
}
