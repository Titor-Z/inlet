use tracing_subscriber::EnvFilter;

/// 访问洞察采集子模块（访问日志、可疑规则、面板查询）。
pub mod traffic;

/// 初始化日志输出。
/// 参数 `level` 来自运行配置（service.log）。
pub fn init_logging(level: &str) {
    // 优先使用 RUST_LOG；否则使用配置文件中的日志级别。
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));
    // 使用简洁文本格式，便于本地和容器环境查看。
    tracing_subscriber::fmt().with_env_filter(filter).init();
}
