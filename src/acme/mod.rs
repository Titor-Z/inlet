use crate::config::RuntimeConfig;
use crate::state::{CertRecord, StateStore};
use crate::tls;
use anyhow::{anyhow, Context, Result};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt,
    NewAccount, NewOrder, OrderStatus,
};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::time::sleep;
use tracing::{error, info, warn};

/// ACME 管理器（v0.1：HTTP-01 自动签发/续期）。
pub struct AcmeManager {
    /// 运行配置快照。
    cfg: RuntimeConfig,
    /// 状态存储（.nodb 真源）。
    store: StateStore,
    /// HTTP-01 challenge 内存表（token -> key_authorization）。
    challenges: Arc<RwLock<HashMap<String, String>>>,
    /// 可热更新的 TLS 证书解析器（用于签发后立即生效）。
    cert_resolver: Arc<tls::ReloadableCertResolver>,
}

impl AcmeManager {
    /// 根据配置创建 ACME 管理器；不满足条件时返回 None。
    pub fn from_config(
        cfg: &RuntimeConfig,
        store: StateStore,
        challenges: Arc<RwLock<HashMap<String, String>>>,
        cert_resolver: Arc<tls::ReloadableCertResolver>,
    ) -> Result<Option<Self>> {
        // 未启用全局 ACME 则不启动。
        if !cfg.main.lets_encrypt.enabled {
            return Ok(None);
        }
        // 无 ACME 站点则不启动。
        let has_acme_site = cfg.sites.iter().any(|s| s.enabled && s.https.mode == "acme");
        if !has_acme_site {
            return Ok(None);
        }
        // 邮箱必填（生产环境尤其重要）。
        if cfg.main.lets_encrypt.email.trim().is_empty() {
            warn!("lets_encrypt.email 为空，ACME 自动签发未启动");
            return Ok(None);
        }
        Ok(Some(Self {
            cfg: cfg.clone(),
            store,
            challenges,
            cert_resolver,
        }))
    }

    /// 启动循环：启动先检查一次，之后按固定间隔检查续期。
    pub async fn run_loop(self) {
        // 启动后稍等片刻，给 HTTP 监听先起来（challenge 需要 80 口）。
        sleep(Duration::from_secs(2)).await;
        loop {
            if let Err(e) = self.run_once().await {
                error!("ACME 检查执行失败: {e:#}");
            }
            // v0.1 简化：每 12 小时检查一次。
            sleep(Duration::from_secs(12 * 60 * 60)).await;
        }
    }

    /// 执行一轮证书检查与签发/续期。
    async fn run_once(&self) -> Result<()> {
        // 仅处理启用的 ACME 站点。
        for site in &self.cfg.sites {
            if !site.enabled || site.https.mode != "acme" {
                continue;
            }
            // v0.1：只处理精确 host（通配符需 DNS-01，后续版本）。
            let Some(domain) = site.match_rule.host.clone() else {
                warn!("站点 {} 的 ACME 模式暂仅支持精确 host，已跳过", site.name);
                continue;
            };

            let cert_name = format!("acme__{}", site.name);
            let should_issue = match self.store.get_cert(&cert_name)? {
                Some(existing) => {
                    // 有证书但临期则续期；错误状态也重试。
                    existing.status != "active" || cert_needs_renew(&existing, self.cfg.main.lets_encrypt.renew_before_days)
                }
                None => true,
            };

            if !should_issue {
                continue;
            }

            info!("ACME 开始签发/续期: site={} domain={}", site.name, domain);
            if let Err(e) = self.issue_one(&site.name, &domain, &cert_name).await {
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
                let _ = self.store.audit("system", "cert.acme.error", &format!("{} {}", domain, failed.last_error));
            }
        }
        Ok(())
    }

    /// 为单个站点签发证书（HTTP-01）。
    async fn issue_one(&self, site_name: &str, domain: &str, cert_name: &str) -> Result<()> {
        // 1) 创建/加载 ACME 账号（账号材料落盘到 accounts_dir）。
        let account = self.load_or_create_account().await?;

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
            self.challenges
                .write()
                .map_err(|_| anyhow!("challenge 锁 poisoned"))?
                .insert(token.clone(), key_auth);
            tokens.push(token);

            challenge.set_ready().await.context("ACME challenge set_ready 失败")?;
            // authz/challenge 在此作用域结束后再轮询 order
        }
        drop(authorizations);

        // 等待订单进入 ready/valid（简化轮询）。
        let mut ok = false;
        for _ in 0..30 {
            sleep(Duration::from_secs(2)).await;
            order.refresh().await.context("刷新 ACME 订单失败")?;
            let status = order.state().status.clone();
            if matches!(status, OrderStatus::Ready | OrderStatus::Valid) {
                ok = true;
                break;
            }
            if matches!(status, OrderStatus::Invalid) {
                return Err(anyhow!("ACME 订单状态 invalid（挑战验证失败）"));
            }
        }
        if let Ok(mut g) = self.challenges.write() {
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
                OrderStatus::Ready => { ready = true; break; }
                OrderStatus::Valid => { ready = true; break; }
                OrderStatus::Invalid => return Err(anyhow!("ACME 订单状态 invalid")),
                _ => sleep(Duration::from_secs(2)).await,
            }
        }
        if !ready {
            return Err(anyhow!("ACME 订单未就绪（超时）"));
        }

        // 5) 生成私钥 + CSR 并 finalize。
        let key_pair = rcgen::KeyPair::generate().context("生成证书私钥失败")?;
        let params = rcgen::CertificateParams::new(vec![domain.to_string()]).context("构建证书参数失败")?;
        let csr = params.serialize_request(&key_pair).context("生成 CSR 失败")?;
        order.finalize_csr(csr.der()).await.context("ACME finalize 失败")?;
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
        let record = CertRecord {
            name: cert_name.to_string(),
            domain: domain.to_string(),
            source: "acme".to_string(),
            cert_pem: cert_chain_pem.clone(),
            key_pem: key_pem.clone(),
            chain_pem: String::new(),
            not_before: String::new(),
            not_after: String::new(),
            status: "active".to_string(),
            last_error: String::new(),
            created_at: self.store.get_cert(cert_name)?.map(|c| c.created_at).unwrap_or_else(|| now.clone()),
            updated_at: now,
        };
        self.store.upsert_cert(&record)?;
        let _ = tls::materialize_cert_files(&self.cfg.main.lets_encrypt.certs_dir, &record.name, &record.cert_pem, &record.key_pem)?;
        self.store.audit("system", "cert.acme.issued", &format!("site={} domain={}", site_name, domain))?;

        // 8) 热更新 TLS（把当前 DB 中可用证书重新加载）。
        self.reload_tls_from_db()?;
        info!("ACME 签发成功: site={} domain={}", site_name, domain);
        Ok(())
    }

    /// 加载或创建 ACME 账号（账号凭据落盘）。
    async fn load_or_create_account(&self) -> Result<Account> {
        let dir = std::path::Path::new(&self.cfg.main.lets_encrypt.accounts_dir);
        std::fs::create_dir_all(dir).with_context(|| format!("创建 ACME 账号目录失败: {}", dir.display()))?;
        let creds_path = dir.join("account.json");

        let directory = if self.cfg.main.lets_encrypt.mode == "staging" {
            LetsEncrypt::Staging.url().to_string()
        } else {
            LetsEncrypt::Production.url().to_string()
        };

        let account = if creds_path.exists() {
            let raw = std::fs::read_to_string(&creds_path).context("读取 ACME 账号凭据失败")?;
            let creds: AccountCredentials = serde_json::from_str(&raw).context("解析 ACME 账号凭据失败")?;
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
                        contact: &[&format!("mailto:{}", self.cfg.main.lets_encrypt.email)],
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
    fn reload_tls_from_db(&self) -> Result<()> {
        let mut resolver = tls::SniCertResolver::new();
        for site in &self.cfg.sites {
            if !site.enabled { continue; }
            let cert_name = match site.https.mode.as_str() {
                "manual" => site.https.cert_name.clone(),
                "acme" => Some(format!("acme__{}", site.name)),
                _ => None,
            };
            let Some(cert_name) = cert_name else { continue; };
            let Some(cert) = self.store.get_cert(&cert_name)? else { continue; };
            if cert.status != "active" || cert.cert_pem.is_empty() || cert.key_pem.is_empty() { continue; }
            let loaded = tls::load_pem_from_bytes(cert.cert_pem.as_bytes(), cert.key_pem.as_bytes())?;
            if let Some(host) = &site.match_rule.host {
                resolver.add(host, loaded)?;
            } else if let Some(host) = &site.match_rule.host_wildcard {
                let lc = tls::load_pem_from_bytes(cert.cert_pem.as_bytes(), cert.key_pem.as_bytes())?;
                resolver.add(host, lc)?;
            }
        }
        self.cert_resolver.replace(resolver);
        Ok(())
    }
}

/// 判断证书是否需要续期（v0.1 简化：无到期时间则不自动续期）。
fn cert_needs_renew(cert: &CertRecord, renew_before_days: u32) -> bool {
    if cert.not_after.trim().is_empty() {
        return false;
    }
    let Ok(not_after) = time::OffsetDateTime::parse(&cert.not_after, &time::format_description::well_known::Rfc3339) else {
        return false;
    };
    let now = time::OffsetDateTime::now_utc();
    let renew_window = time::Duration::days(renew_before_days as i64);
    now + renew_window >= not_after
}

/// 当前时间 RFC3339。
fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}
