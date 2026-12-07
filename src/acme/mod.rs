use crate::config::{RuntimeConfig, SharedConfig};
use crate::state::{CertRecord, StateStore};
use crate::tls;
use anyhow::{Context, Result, anyhow};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt,
    NewAccount, NewOrder, OrderStatus,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::time::sleep;
use tracing::{error, info, warn};

/// 面板独立申请证书的名称前缀（不绑定站点）。
pub const STANDALONE_PREFIX: &str = "req__";

/// 常规检查周期：12 小时。
const CHECK_INTERVAL_SECS: u64 = 12 * 60 * 60;
/// 失败退避：同一站点失败后 6 小时内不再发起请求（降低上游封控风险）。
const FAILURE_BACKOFF_SECS: i64 = 6 * 60 * 60;

/// ACME 运行状态（面板展示用）。
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct AcmeStatus {
    /// 状态：idle（未就绪）/running（已就绪）/error（上一轮失败）。
    pub state: String,
    /// 说明文本（未就绪原因或进展）。
    pub detail: String,
    /// 最近错误（无则为空）。
    pub last_error: String,
    /// 最近更新时间（RFC3339）。
    pub updated_at: String,
    /// 最近一次真正发起签发尝试的时间（RFC3339）。
    pub last_attempt_at: String,
    /// 下一次检查时间（RFC3339）。
    pub next_check_at: String,
}

/// HTTP-01 challenge 内存表（token -> key_authorization）。
pub type ChallengeMap = Arc<RwLock<HashMap<String, String>>>;

/// 共享的 ACME 状态句柄。
pub type SharedAcmeStatus = Arc<Mutex<AcmeStatus>>;

/// 面板"立即续期"请求（存放站点名，由监督循环消费）。
pub type SharedRenewRequest = Arc<Mutex<Option<String>>>;

/// 创建空的 ACME 状态句柄。
pub fn status_handle() -> SharedAcmeStatus {
    Arc::new(Mutex::new(AcmeStatus {
        state: "idle".to_string(),
        detail: "等待启动".to_string(),
        last_error: String::new(),
        updated_at: now_rfc3339(),
        last_attempt_at: String::new(),
        next_check_at: String::new(),
    }))
}

/// ACME 管理器（v0.1：HTTP-01 自动签发/续期，常驻监督循环）。
pub struct AcmeManager {
    /// 运行配置句柄（每轮重读，面板修改可即时生效）。
    cfg: SharedConfig,
    /// 状态存储（.nodb 真源）。
    store: StateStore,
    /// HTTP-01 challenge 内存表（token -> key_authorization）。
    challenges: ChallengeMap,
    /// 可热更新的 TLS 证书解析器（用于签发后立即生效）。
    cert_resolver: Arc<tls::ReloadableCertResolver>,
    /// 面板可见的状态。
    status: SharedAcmeStatus,
    /// 面板发起的立即续期请求。
    renew_request: SharedRenewRequest,
}

impl AcmeManager {
    /// 创建 ACME 管理器（启动即接管；不满足条件时由循环自行空转）。
    pub fn new(
        cfg: SharedConfig,
        store: StateStore,
        challenges: ChallengeMap,
        cert_resolver: Arc<tls::ReloadableCertResolver>,
        status: SharedAcmeStatus,
        renew_request: SharedRenewRequest,
    ) -> Self {
        Self {
            cfg,
            store,
            challenges,
            cert_resolver,
            status,
            renew_request,
        }
    }

    /// 记录最近尝试时间与下次检查时间。
    fn mark_attempt(&self, next_after_secs: u64) {
        if let Ok(mut guard) = self.status.lock() {
            guard.last_attempt_at = now_rfc3339();
            guard.next_check_at = now_rfc3339_offset(next_after_secs);
        }
    }

    /// 记录当前状态供面板读取。
    fn set_status(&self, state: &str, detail: &str, last_error: &str) {
        if let Ok(mut guard) = self.status.lock() {
            guard.state = state.to_string();
            guard.detail = detail.to_string();
            guard.last_error = last_error.to_string();
            guard.updated_at = now_rfc3339();
        }
    }

    /// 常驻循环：每 30 秒重读配置，配置变化或距上次检查超过 12 小时才真正执行。
    pub async fn run_loop(self) {
        // 启动后稍等片刻，给 HTTP 监听先起来（challenge 需要 80 口）。
        sleep(Duration::from_secs(2)).await;
        let mut next_due: Option<Instant> = None;
        let mut last_signature = String::new();
        loop {
            let snapshot = self.cfg.get();
            match ready_reason(&snapshot) {
                Err(reason) => self.set_status("idle", &reason, ""),
                Ok(()) => {
                    let signature = config_signature(&snapshot);
                    // 面板"立即续期"请求优先于周期判断。
                    let forced = self
                        .renew_request
                        .lock()
                        .map(|mut slot| slot.take().is_some())
                        .unwrap_or(false);
                    // 配置变化立即重检；否则按上次结果决定（成功 12h / 失败 6h）。
                    let due = forced
                        || next_due.map(|t| Instant::now() >= t).unwrap_or(true)
                        || signature != last_signature;
                    if due {
                        self.set_status("running", "正在检查与签发证书", "");
                        match self.run_once(&snapshot).await {
                            Ok(detail) => {
                                self.set_status("running", &detail, "");
                                self.mark_attempt(CHECK_INTERVAL_SECS);
                                next_due =
                                    Some(Instant::now() + Duration::from_secs(CHECK_INTERVAL_SECS));
                            }
                            Err(e) => {
                                let msg = format!("{e:#}");
                                self.set_status("error", "检查失败，6 小时后退避重试", &msg);
                                self.mark_attempt(FAILURE_BACKOFF_SECS as u64);
                                next_due = Some(
                                    Instant::now()
                                        + Duration::from_secs(FAILURE_BACKOFF_SECS as u64),
                                );
                            }
                        }
                        last_signature = signature;
                    }
                }
            }
            sleep(Duration::from_secs(30)).await;
        }
    }

    /// 执行一轮证书检查与签发/续期。
    async fn run_once(&self, cfg: &RuntimeConfig) -> Result<String> {
        // 逐站点失败不影响其他站点，但首个错误要冒泡给面板状态。
        let mut first_error: Option<String> = None;
        // 续期窗口（默认 30 天，LE 证书有效期 90 天）。
        let renew_days = cfg.main.lets_encrypt.renew_before_days;
        // 本轮摘要：无需续期的站点也给出剩余天数。
        let mut summary: Vec<String> = Vec::new();
        // 仅处理启用的 ACME 站点。
        for site in &cfg.sites {
            if !site.enabled || site.https.mode != "acme" {
                continue;
            }
            // v0.1：只处理精确 host（通配符需 DNS-01，后续版本）。
            let Some(domain) = site.match_rule.host.clone() else {
                warn!("站点 {} 的 ACME 模式暂仅支持精确 host，已跳过", site.name);
                continue;
            };

            let cert_name = format!("acme__{}", site.name);
            // 懒自愈：历史记录缺少有效期时从 PEM 回填（否则永远不续期）。
            let existing = self.backfill_validity(&cert_name)?;

            // 失败退避：错误状态未过退避窗口时不再打扰上游。
            if let Some(cert) = &existing {
                if cert.status == "error" && within_backoff(cert)? {
                    summary.push(format!("{} 上次失败，6 小时内不重试", site.name));
                    continue;
                }
            }

            let should_issue = match &existing {
                Some(cert) => cert.status != "active" || cert_needs_renew(cert, renew_days),
                None => true,
            };

            if !should_issue {
                let days = existing
                    .as_ref()
                    .and_then(|c| days_left(&c.not_after))
                    .map(|d| d.to_string())
                    .unwrap_or_else(|| "未知".to_string());
                summary.push(format!("{} 剩余 {} 天，无需续期", site.name, days));
                continue;
            }

            info!("ACME 开始签发/续期: site={} domain={}", site.name, domain);
            if let Err(e) = self.issue_one(cfg, &site.name, &domain, &cert_name).await {
                error!("ACME 签发失败 site={} domain={}: {e:#}", site.name, domain);
                // 记录失败状态（保留旧证书内容为空时也可见错误）。
                let now = now_rfc3339();
                let old = self.store.get_cert(&cert_name)?.unwrap_or(CertRecord {
                    name: cert_name.clone(),
                    domain: domain.clone(),
                    source: "acme".to_string(),
                    cert_pem: String::new(),
                    key_pem: String::new(),
                    chain_pem: String::new(),
                    not_before: String::new(),
                    not_after: String::new(),
                    status: "error".to_string(),
                    last_error: String::new(),
                    created_at: now.clone(),
                    updated_at: now.clone(),
                });
                let mut failed = old;
                failed.status = "error".to_string();
                failed.last_error = format!("{e:#}");
                failed.updated_at = now_rfc3339();
                let _ = self.store.upsert_cert(&failed);
                let _ = self.store.audit(
                    "system",
                    "cert.acme.error",
                    &format!("{} {}", domain, failed.last_error),
                );
                first_error.get_or_insert(failed.last_error);
            }
        }

        // 独立申请的证书（req__*，不绑定站点）同样按窗口自动续期。
        for cert in self.store.list_certs()? {
            if cert.source != "acme" || !cert.name.starts_with(STANDALONE_PREFIX) {
                continue;
            }
            if cert.domain.trim().is_empty() {
                continue;
            }
            let cert = self.backfill_validity(&cert.name)?.unwrap_or(cert);
            if cert.status == "error" && within_backoff(&cert).unwrap_or(false) {
                summary.push(format!("{} 上次失败，6 小时内不重试", cert.name));
                continue;
            }
            if cert.status == "active" && !cert_needs_renew(&cert, renew_days) {
                let days = days_left(&cert.not_after)
                    .map(|d| d.to_string())
                    .unwrap_or_else(|| "未知".to_string());
                summary.push(format!("{} 剩余 {} 天，无需续期", cert.domain, days));
                continue;
            }
            info!(
                "ACME 开始续期独立证书: cert={} domain={}",
                cert.name, cert.domain
            );
            if let Err(e) = self
                .issue_one(cfg, &cert.name, &cert.domain, &cert.name)
                .await
            {
                error!(
                    "独立证书续期失败 cert={} domain={}: {e:#}",
                    cert.name, cert.domain
                );
                let mut failed = cert;
                failed.status = "error".to_string();
                failed.last_error = format!("{e:#}");
                failed.updated_at = now_rfc3339();
                let _ = self.store.upsert_cert(&failed);
                let _ = self.store.audit(
                    "system",
                    "cert.acme.error",
                    &format!("{} {}", failed.domain, failed.last_error),
                );
                first_error.get_or_insert(failed.last_error);
            }
        }

        match first_error {
            Some(msg) => Err(anyhow!(msg)),
            None => Ok(if summary.is_empty() {
                "没有需要续期的证书".to_string()
            } else {
                summary.join("；")
            }),
        }
    }

    /// 有效期缺失时从 PEM 回填（历史数据自愈），返回最新记录。
    fn backfill_validity(&self, cert_name: &str) -> Result<Option<CertRecord>> {
        let Some(mut cert) = self.store.get_cert(cert_name)? else {
            return Ok(None);
        };
        let missing = cert.not_after.trim().is_empty();
        if !missing || cert.cert_pem.is_empty() {
            return Ok(Some(cert));
        }
        if let Ok((not_before, not_after)) = tls::cert_validity(cert.cert_pem.as_bytes()) {
            cert.not_before = not_before;
            cert.not_after = not_after;
            cert.updated_at = now_rfc3339();
            self.store.upsert_cert(&cert)?;
        }
        Ok(Some(cert))
    }

    /// 为单个域名签发证书（HTTP-01）；label 仅用于日志。
    async fn issue_one(
        &self,
        cfg: &RuntimeConfig,
        label: &str,
        domain: &str,
        cert_name: &str,
    ) -> Result<()> {
        issue_cert(
            cfg,
            &self.store,
            &self.challenges,
            &self.cert_resolver,
            domain,
            cert_name,
            label,
        )
        .await
    }
}

/// 独立签发：为任意域名（独立证书或站点证书）走一次 HTTP-01 订单。
pub async fn issue_cert(
    cfg: &RuntimeConfig,
    store: &StateStore,
    challenges: &ChallengeMap,
    cert_resolver: &tls::ReloadableCertResolver,
    domain: &str,
    cert_name: &str,
    label: &str,
) -> Result<()> {
    {
        // 1) 创建/加载 ACME 账号（账号材料落盘到 accounts_dir）。
        let account = load_or_create_account(cfg).await?;

        // 2) 创建订单。
        let mut order = account
            .new_order(&NewOrder::new(&[Identifier::Dns(domain.to_string())]))
            .await
            .context("创建 ACME 订单失败")?;

        // 3) 处理授权与 HTTP-01 challenge（instant-acme 0.8 API）。
        let mut tokens: Vec<String> = Vec::new();
        let mut authorizations = order.authorizations();
        while let Some(result) = authorizations.next().await {
            let mut authz = result.context("获取 ACME 授权失败")?;
            match authz.status {
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Valid => continue,
                other => return Err(anyhow!("ACME 授权状态异常: {:?}", other)),
            }

            let mut challenge = authz
                .challenge(ChallengeType::Http01)
                .ok_or_else(|| anyhow!("ACME 未提供 HTTP-01 challenge"))?;

            let token = challenge.token.clone();
            let key_auth = challenge.key_authorization().as_str().to_string();
            challenges
                .write()
                .map_err(|_| anyhow!("challenge 锁 poisoned"))?
                .insert(token.clone(), key_auth);
            tokens.push(token);

            challenge
                .set_ready()
                .await
                .context("ACME challenge set_ready 失败")?;
            // authz/challenge 在此作用域结束后再轮询 order
        }

        // 等待订单进入 ready/valid（简化轮询）。
        let mut ok = false;
        for _ in 0..30 {
            sleep(Duration::from_secs(2)).await;
            order.refresh().await.context("刷新 ACME 订单失败")?;
            let status = order.state().status;
            if matches!(status, OrderStatus::Ready | OrderStatus::Valid) {
                ok = true;
                break;
            }
            if matches!(status, OrderStatus::Invalid) {
                return Err(anyhow!("ACME 订单状态 invalid（挑战验证失败）"));
            }
        }
        if let Ok(mut g) = challenges.write() {
            for t in &tokens {
                g.remove(t);
            }
        }
        if !ok {
            return Err(anyhow!("ACME 授权超时（HTTP-01）"));
        }

        // 4) 等待订单就绪。
        let mut ready = false;
        for _ in 0..20 {
            order.refresh().await.context("刷新 ACME 订单失败")?;
            match order.state().status {
                OrderStatus::Ready => {
                    ready = true;
                    break;
                }
                OrderStatus::Valid => {
                    ready = true;
                    break;
                }
                OrderStatus::Invalid => return Err(anyhow!("ACME 订单状态 invalid")),
                _ => sleep(Duration::from_secs(2)).await,
            }
        }
        if !ready {
            return Err(anyhow!("ACME 订单未就绪（超时）"));
        }

        // 5) 生成私钥 + CSR 并 finalize。
        let key_pair = rcgen::KeyPair::generate().context("生成证书私钥失败")?;
        let mut params =
            rcgen::CertificateParams::new(vec![domain.to_string()]).context("构建证书参数失败")?;
        // rcgen 默认 CN 为「rcgen self signed cert」，会让 ACME 校验直接拒绝；
        // CN 置空，仅以 SAN 声明域名（Let's Encrypt 只认 SAN）。
        params.distinguished_name = rcgen::DistinguishedName::new();
        let csr = params
            .serialize_request(&key_pair)
            .context("生成 CSR 失败")?;
        order
            .finalize_csr(csr.der())
            .await
            .context("ACME finalize 失败")?;
        // 轮询到证书可下载（或订单 valid）。
        let cert_chain_pem = loop {
            if let Some(chain) = order.certificate().await.context("获取 ACME 证书失败")? {
                break chain;
            }
            sleep(Duration::from_secs(1)).await;
        };
        let key_pem = key_pair.serialize_pem();

        // 7) 写入 .nodb（真源）并生成本地 PEM（派生物）。
        let now = now_rfc3339();
        // 从签发结果解析真实有效期，供续期判定与面板展示。
        let (not_before, not_after) = tls::cert_validity(cert_chain_pem.as_bytes())
            .unwrap_or_else(|_| (String::new(), String::new()));
        let record = CertRecord {
            name: cert_name.to_string(),
            domain: domain.to_string(),
            source: "acme".to_string(),
            cert_pem: cert_chain_pem.clone(),
            key_pem: key_pem.clone(),
            chain_pem: String::new(),
            not_before,
            not_after,
            status: "active".to_string(),
            last_error: String::new(),
            created_at: store
                .get_cert(cert_name)?
                .map(|c| c.created_at)
                .unwrap_or_else(|| now.clone()),
            updated_at: now,
        };
        store.upsert_cert(&record)?;
        let _ = tls::materialize_cert_files(
            &cfg.main.lets_encrypt.certs_dir,
            &record.name,
            &record.cert_pem,
            &record.key_pem,
        )?;
        store.audit(
            "system",
            "cert.acme.issued",
            &format!("label={} domain={}", label, domain),
        )?;

        // 8) 热更新 TLS（把当前 DB 中可用证书重新加载）。
        reconcile_tls(cfg, store, cert_resolver)?;
        info!("ACME 签发成功: label={} domain={}", label, domain);
        Ok(())
    }
}

/// 加载或创建 ACME 账号（账号凭据落盘）。
async fn load_or_create_account(cfg: &RuntimeConfig) -> Result<Account> {
    let dir = std::path::Path::new(&cfg.main.lets_encrypt.accounts_dir);
    std::fs::create_dir_all(dir)
        .with_context(|| format!("创建 ACME 账号目录失败: {}", dir.display()))?;
    let creds_path = dir.join("account.json");

    let directory = if cfg.main.lets_encrypt.mode == "staging" {
        LetsEncrypt::Staging.url().to_string()
    } else {
        LetsEncrypt::Production.url().to_string()
    };

    let account = if creds_path.exists() {
        let raw = std::fs::read_to_string(&creds_path).context("读取 ACME 账号凭据失败")?;
        let creds: AccountCredentials =
            serde_json::from_str(&raw).context("解析 ACME 账号凭据失败")?;
        Account::builder()
            .context("创建 ACME builder 失败")?
            .from_credentials(creds)
            .await
            .context("加载 ACME 账号失败")?
    } else {
        let (account, creds) = Account::builder()
            .context("创建 ACME builder 失败")?
            .create(
                &NewAccount {
                    contact: &[&format!("mailto:{}", cfg.main.lets_encrypt.email)],
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                directory,
                None,
            )
            .await
            .context("创建 ACME 账号失败")?;
        let raw = serde_json::to_string_pretty(&creds)?;
        std::fs::write(&creds_path, raw).context("保存 ACME 账号凭据失败")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&creds_path, std::fs::Permissions::from_mode(0o600));
        }
        account
    };
    Ok(account)
}

/// 从 .nodb 重新加载证书并热更新 TLS resolver（单向流）。
pub fn reconcile_tls(
    cfg: &RuntimeConfig,
    store: &StateStore,
    cert_resolver: &tls::ReloadableCertResolver,
) -> Result<()> {
    {
        let mut resolver = tls::SniCertResolver::new();
        for site in &cfg.sites {
            if !site.enabled {
                continue;
            }
            let cert_name = match site.https.mode.as_str() {
                "manual" => site.https.cert_name.clone(),
                "acme" => Some(format!("acme__{}", site.name)),
                _ => None,
            };
            let Some(cert_name) = cert_name else {
                continue;
            };
            let Some(cert) = store.get_cert(&cert_name)? else {
                continue;
            };
            if cert.status != "active" || cert.cert_pem.is_empty() || cert.key_pem.is_empty() {
                continue;
            }
            let loaded =
                tls::load_pem_from_bytes(cert.cert_pem.as_bytes(), cert.key_pem.as_bytes())?;
            if let Some(host) = &site.match_rule.host {
                resolver.add(host, loaded)?;
            } else if let Some(host) = &site.match_rule.host_wildcard {
                let lc =
                    tls::load_pem_from_bytes(cert.cert_pem.as_bytes(), cert.key_pem.as_bytes())?;
                resolver.add(host, lc)?;
            }
        }
        cert_resolver.replace(resolver);
        Ok(())
    }
}

/// 判定 ACME 是否具备运行条件；不具备时返回原因（面板可直接展示）。
pub fn ready_reason(cfg: &RuntimeConfig) -> std::result::Result<(), String> {
    if !cfg.main.lets_encrypt.enabled {
        return Err("未启用自动签发（lets_encrypt.enabled = false）".to_string());
    }
    if cfg.main.lets_encrypt.email.trim().is_empty() {
        return Err("缺少账号邮箱（lets_encrypt.email 为空）".to_string());
    }
    Ok(())
}

/// 用于判断“配置变化即立即重试”的签名。
fn config_signature(cfg: &RuntimeConfig) -> String {
    let mut names: Vec<String> = cfg
        .sites
        .iter()
        .filter(|s| s.enabled && s.https.mode == "acme")
        .map(|s| s.name.clone())
        .collect();
    names.sort();
    format!(
        "{}|{}|{}|{}",
        cfg.main.lets_encrypt.enabled,
        cfg.main.lets_encrypt.email,
        cfg.main.lets_encrypt.mode,
        names.join(",")
    )
}

/// 失败退避：错误状态且最近失败在 6 小时内则不再请求上游。
fn within_backoff(cert: &CertRecord) -> Result<bool> {
    let updated = time::OffsetDateTime::parse(
        cert.updated_at.trim(),
        &time::format_description::well_known::Rfc3339,
    )
    .context("解析证书更新时间失败")?;
    let elapsed = time::OffsetDateTime::now_utc() - updated;
    Ok(elapsed < time::Duration::seconds(FAILURE_BACKOFF_SECS))
}

/// 证书剩余天数（无法解析时返回 None）。
fn days_left(not_after: &str) -> Option<i64> {
    let not_after = time::OffsetDateTime::parse(
        not_after.trim(),
        &time::format_description::well_known::Rfc3339,
    )
    .ok()?;
    Some((not_after - time::OffsetDateTime::now_utc()).whole_days())
}

/// 当前时间加偏移量的 RFC3339（用于展示下次检查时间）。
fn now_rfc3339_offset(seconds: u64) -> String {
    let t = time::OffsetDateTime::now_utc() + time::Duration::seconds(seconds as i64);
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| String::new())
}

/// 判断证书是否需要续期（无法解析有效期时按需要续期处理，避免静默过期）。
fn cert_needs_renew(cert: &CertRecord, renew_before_days: u32) -> bool {
    if cert.not_after.trim().is_empty() {
        return true;
    }
    let Ok(not_after) = time::OffsetDateTime::parse(
        &cert.not_after,
        &time::format_description::well_known::Rfc3339,
    ) else {
        // 有效期无法解析时按需要续期处理（失败会被 6 小时退避兜住）。
        return true;
    };
    let now = time::OffsetDateTime::now_utc();
    let renew_window = time::Duration::days(renew_before_days as i64);
    now + renew_window >= not_after
}

/// 把域名转成证书名安全片段（`.` 等非字母数字替换为 `-`）。
pub fn cert_name_for_domain(domain: &str) -> String {
    let slug: String = domain
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let slug = slug.trim_matches('-').to_string();
    format!(
        "{STANDALONE_PREFIX}{}",
        if slug.is_empty() { "cert" } else { &slug }
    )
}

/// 当前时间 RFC3339。
fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CSR 的 CN 必须为空，仅用 SAN 声明域名（否则 ACME 会拒绝）。
    #[test]
    fn csr_has_no_common_name() {
        let mut params =
            rcgen::CertificateParams::new(vec!["test.example.com".to_string()]).expect("参数");
        params.distinguished_name = rcgen::DistinguishedName::new();
        let key = rcgen::KeyPair::generate().expect("私钥");
        let csr = params.serialize_request(&key).expect("生成 CSR");
        let der = csr.der();
        let text = String::from_utf8_lossy(der);
        assert!(!text.contains("rcgen self signed cert"));
        assert_eq!(params.distinguished_name.iter().count(), 0);
        // 域名仍须出现在 SAN（rcgen 由 CertificateParams::new 写入）。
        assert!(text.contains("test.example.com"));
    }

    /// 独立证书命名：域名转义为安全片段。
    #[test]
    fn standalone_cert_name() {
        assert_eq!(
            cert_name_for_domain("test.gaomia.site"),
            "req__test-gaomia-site"
        );
        assert_eq!(cert_name_for_domain("  A.B.C  "), "req__a-b-c");
        assert_eq!(cert_name_for_domain("***"), "req__cert");
    }

    /// 构造测试用证书记录。
    fn cert_with(not_after: String, status: &str, updated_at: String) -> CertRecord {
        CertRecord {
            name: "acme__demo".to_string(),
            domain: "example.com".to_string(),
            source: "acme".to_string(),
            cert_pem: String::new(),
            key_pem: String::new(),
            chain_pem: String::new(),
            not_before: String::new(),
            not_after,
            status: status.to_string(),
            last_error: String::new(),
            created_at: now_rfc3339(),
            updated_at,
        }
    }

    /// 生成指定有效期的自签证书 PEM。
    fn self_signed_pem(
        not_before: time::OffsetDateTime,
        not_after: time::OffsetDateTime,
    ) -> String {
        let mut params =
            rcgen::CertificateParams::new(vec!["example.com".to_string()]).expect("参数");
        params.not_before = not_before;
        params.not_after = not_after;
        let key = rcgen::KeyPair::generate().expect("私钥");
        params.self_signed(&key).expect("签发").pem()
    }

    /// 当前时间偏移（天）。
    fn offset_days(days: i64) -> time::OffsetDateTime {
        time::OffsetDateTime::now_utc() + time::Duration::days(days)
    }

    /// 当前时间偏移（天）的 RFC3339 文本。
    fn in_days(days: i64) -> String {
        offset_days(days)
            .format(&time::format_description::well_known::Rfc3339)
            .expect("格式")
    }

    #[test]
    /// 能从 PEM 解析出真实有效期。
    fn parses_cert_validity() {
        let pem = self_signed_pem(offset_days(-10), offset_days(80));
        let (not_before, not_after) = tls::cert_validity(pem.as_bytes()).expect("解析有效期");
        assert!(not_before.starts_with("20"), "not_before={not_before}");
        assert!(not_after.starts_with("20"), "not_after={not_after}");
        let days = days_left(&not_after).expect("剩余天数");
        assert!((79..=81).contains(&days), "days={days}");
    }

    #[test]
    /// 缺少有效期时视为需要续期（修复"永不续期"）。
    fn renews_when_validity_missing() {
        let cert = cert_with(String::new(), "active", now_rfc3339());
        assert!(cert_needs_renew(&cert, 30));
    }

    #[test]
    /// 30 天窗口边界：剩余 10 天需续期，剩余 40 天不需要。
    fn renew_window_boundaries() {
        let soon = cert_with(in_days(10), "active", now_rfc3339());
        let later = cert_with(in_days(40), "active", now_rfc3339());
        assert!(cert_needs_renew(&soon, 30));
        assert!(!cert_needs_renew(&later, 30));
        // 把窗口调到 5 天：剩余 10 天则不需要续期。
        assert!(!cert_needs_renew(&soon, 5));
    }

    #[test]
    /// 6 小时失败退避：2 小时内跳过，7 小时后放行。
    fn failure_backoff_window() {
        let recent = cert_with(in_days(10), "error", now_rfc3339());
        assert!(within_backoff(&recent).expect("退避判断"));
        let two_hours_ago = {
            let t = time::OffsetDateTime::now_utc() - time::Duration::hours(2);
            t.format(&time::format_description::well_known::Rfc3339)
                .expect("格式")
        };
        assert!(within_backoff(&cert_with(in_days(10), "error", two_hours_ago)).expect("退避判断"));
        let seven_hours_ago = {
            let t = time::OffsetDateTime::now_utc() - time::Duration::hours(7);
            t.format(&time::format_description::well_known::Rfc3339)
                .expect("格式")
        };
        assert!(
            !within_backoff(&cert_with(in_days(10), "error", seven_hours_ago)).expect("退避判断")
        );
    }
}
