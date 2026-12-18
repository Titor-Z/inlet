mod acme;
mod config;
mod control;
mod observability;
mod proxy;
mod security;
mod state;
mod tls;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;

/// Inlet 命令行入口参数。
#[derive(Debug, Parser)]
#[command(name = "inlet", version, about = "Inlet - 轻量级通用反向代理服务器")]
struct Cli {
    /// 子命令。
    #[command(subcommand)]
    command: Commands,
}

/// 支持的子命令集合。
#[derive(Debug, Subcommand)]
enum Commands {
    /// 启动 Inlet 服务（代理 + 管理面板）。
    Serve {
        /// 运行配置文件路径（inlet.toml）。
        #[arg(short, long, default_value = "./inlet.toml")]
        config: PathBuf,
    },
    /// 校验配置文件与站点片段。
    Check {
        /// 运行配置文件路径（inlet.toml）。
        #[arg(short, long, default_value = "./inlet.toml")]
        config: PathBuf,
    },
    /// 初始化管理员账号（写入 nosqlite .nodb）。
    InitAdmin {
        /// 运行配置文件路径（inlet.toml）。
        #[arg(short, long, default_value = "./inlet.toml")]
        config: PathBuf,
        /// 管理员用户名。
        #[arg(long)]
        username: String,
        /// 管理员密码。
        #[arg(long)]
        password: String,
    },
    /// 导入手动证书到 .nodb（单向流真源），随后可由 Inlet 生成本地 PEM。
    ImportCert {
        /// 运行配置文件路径（inlet.toml）。
        #[arg(short, long, default_value = "./inlet.toml")]
        config: PathBuf,
        /// 证书名称（站点里的 cert_name 引用此名称）。
        #[arg(long)]
        name: String,
        /// 绑定域名（如 app.example.com）。
        #[arg(long)]
        domain: String,
        /// 证书 PEM 文件路径（fullchain）。
        #[arg(long)]
        cert: PathBuf,
        /// 私钥 PEM 文件路径。
        #[arg(long)]
        key: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    // 解析命令行参数。
    let cli = Cli::parse();
    // 根据子命令分发执行。
    match cli.command {
        Commands::Serve { config } => run_serve(config).await,
        Commands::Check { config } => run_check(config).await,
        Commands::InitAdmin {
            config,
            username,
            password,
        } => run_init_admin(config, username, password).await,
        Commands::ImportCert {
            config,
            name,
            domain,
            cert,
            key,
        } => run_import_cert(config, name, domain, cert, key).await,
    }
}

/// 启动服务。
async fn run_serve(config_path: PathBuf) -> Result<()> {
    // 生产交付模式：配置不存在时自动生成默认配置与默认站点（不覆盖已有文件）。
    config::ensure_default_runtime_files(&config_path).with_context(|| "初始化默认配置失败")?;
    // 加载并校验运行配置（inlet.toml + conf.d/*.toml）。
    let cfg = config::load(&config_path).with_context(|| "加载运行配置失败")?;
    // 初始化日志系统。
    observability::init_logging(&cfg.main.service.log);
    // 打开 nosqlite 状态库。
    let store =
        state::StateStore::open(&cfg.main.state.db).with_context(|| "打开状态数据库失败")?;
    // 启动提示（打印解析后的绝对路径与实际配置，避免“改错文件”误判）。
    let abs = std::fs::canonicalize(&config_path).unwrap_or_else(|_| config_path.clone());
    println!(
        "Inlet {} 启动中: config={}",
        env!("CARGO_PKG_VERSION"),
        abs.display()
    );
    println!("HTTP :{}", cfg.main.ports.http);
    println!("HTTPS:{}", cfg.main.ports.https);
    println!("ADMIN:{}", cfg.main.admin.listen);
    // 启动代理与管理面板。
    proxy::run(cfg, store, config_path).await
}

/// 校验配置。
async fn run_check(config_path: PathBuf) -> Result<()> {
    // 加载即校验，失败直接返回错误。
    let cfg = config::load(&config_path).with_context(|| "配置校验失败")?;
    // 输出简要结果，便于用户确认。
    println!(
        "配置校验通过: {} 个站点, HTTP={}, HTTPS={}, ADMIN={}",
        cfg.sites.len(),
        cfg.main.ports.http,
        cfg.main.ports.https,
        cfg.main.admin.listen
    );
    Ok(())
}

/// 初始化管理员账号。
async fn run_init_admin(config_path: PathBuf, username: String, password: String) -> Result<()> {
    // 加载配置以获取 state.db 路径。
    let cfg = config::load(&config_path).with_context(|| "加载运行配置失败")?;
    // 打开状态库并创建管理员。
    let store =
        state::StateStore::open(&cfg.main.state.db).with_context(|| "打开状态数据库失败")?;
    store
        .ensure_admin(&username, &password)
        .with_context(|| "初始化管理员失败")?;
    println!("管理员初始化完成: {}", username);
    Ok(())
}

/// 导入手动证书到 .nodb（单向流真源）。
async fn run_import_cert(
    config_path: PathBuf,
    name: String,
    domain: String,
    cert_path: PathBuf,
    key_path: PathBuf,
) -> Result<()> {
    // 加载配置（用于获取 state.db 与证书输出目录）。
    let cfg = config::load(&config_path).with_context(|| "加载运行配置失败")?;
    let store =
        state::StateStore::open(&cfg.main.state.db).with_context(|| "打开状态数据库失败")?;

    // 读取证书与私钥 PEM。
    let cert_pem = std::fs::read_to_string(&cert_path)
        .with_context(|| format!("读取证书文件失败: {}", cert_path.display()))?;
    let key_pem = std::fs::read_to_string(&key_path)
        .with_context(|| format!("读取私钥文件失败: {}", key_path.display()))?;

    // 校验证书和私钥可解析（防止错误数据入库）。
    let _ = tls::load_pem_from_bytes(cert_pem.as_bytes(), key_pem.as_bytes())
        .with_context(|| "证书或私钥解析失败，请检查 PEM 内容")?;

    // 从证书解析真实有效期（供续期判定与面板展示）。
    let (not_before, not_after) =
        tls::cert_validity(cert_pem.as_bytes()).with_context(|| "解析证书有效期失败")?;

    // 写入 .nodb（真源；唯一允许「文件 -> DB」的人工导入入口）。
    let now = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
    let record = state::CertRecord {
        name: name.clone(),
        domain,
        source: "manual_upload".to_string(),
        cert_pem: cert_pem.clone(),
        key_pem: key_pem.clone(),
        chain_pem: String::new(),
        not_before,
        not_after,
        status: "active".to_string(),
        last_error: String::new(),
        created_at: now.clone(),
        updated_at: now,
    };
    store
        .upsert_cert(&record)
        .with_context(|| "写入证书记录失败")?;
    store.audit("system", "cert.import", &format!("导入证书 {}", name))?;

    // 单向流派生：从 DB 生成本地 PEM 文件。
    let (c, k) = tls::materialize_cert_files(
        &cfg.main.lets_encrypt.certs_dir,
        &record.name,
        &record.cert_pem,
        &record.key_pem,
    )
    .with_context(|| "生成本地 PEM 文件失败")?;

    println!("证书已导入 .nodb（真源）: {}", name);
    println!("已生成 PEM: {}", c.display());
    println!("已生成 KEY: {}", k.display());
    Ok(())
}
