use anyhow::{Context, Result, anyhow};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::fs;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

/// TLS 证书加载结果（从 PEM 字节解析）。
pub struct LoadedCert {
    /// 证书链。
    pub certs: Vec<CertificateDer<'static>>,
    /// 私钥。
    pub key: PrivateKeyDer<'static>,
}

/// 从 PEM 字节加载证书链与私钥。
pub fn load_pem_from_bytes(cert_pem: &[u8], key_pem: &[u8]) -> Result<LoadedCert> {
    // 解析证书链。
    let mut cert_reader = BufReader::new(cert_pem);
    let certs = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| "解析证书 PEM 失败")?;
    if certs.is_empty() {
        return Err(anyhow!("证书为空"));
    }
    // 解析私钥（兼容 pkcs8 / rsa / ec）。
    let mut key_reader = BufReader::new(key_pem);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .with_context(|| "解析私钥 PEM 失败")?
        .ok_or_else(|| anyhow!("未找到私钥"))?;
    Ok(LoadedCert { certs, key })
}

/// 解析证书有效期（取链中叶证书），返回 RFC3339 的 (not_before, not_after)。
pub fn cert_validity(cert_pem: &[u8]) -> Result<(String, String)> {
    let mut reader = BufReader::new(cert_pem);
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| "解析证书 PEM 失败")?;
    let leaf = certs.first().ok_or_else(|| anyhow!("证书为空"))?;
    let (_, parsed) = x509_parser::parse_x509_certificate(leaf.as_ref())
        .map_err(|e| anyhow!("解析 X.509 证书失败: {e}"))?;
    let validity = parsed.validity();
    Ok((
        format_time(validity.not_before.to_datetime()),
        format_time(validity.not_after.to_datetime()),
    ))
}

/// 时间格式化为 RFC3339（UTC）。
fn format_time(t: time::OffsetDateTime) -> String {
    t.to_offset(time::UtcOffset::UTC)
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| String::new())
}

/// 将证书材料从 .nodb 真源生成到本地 PEM 文件（单向流派生物）。
/// 返回 (cert_path, key_path)。
pub fn materialize_cert_files(
    certs_dir: &str,
    name: &str,
    cert_pem: &str,
    key_pem: &str,
) -> Result<(PathBuf, PathBuf)> {
    // 空材料（尚未签发）不落盘，避免生成 0 字节 PEM 误导人工排查。
    if cert_pem.trim().is_empty() || key_pem.trim().is_empty() {
        return Err(anyhow!("证书材料为空，跳过派生文件生成"));
    }
    // 确保证书目录存在。
    let dir = Path::new(certs_dir);
    fs::create_dir_all(dir).with_context(|| format!("创建证书目录失败: {}", dir.display()))?;
    // 使用安全文件名（仅保留简单字符）。
    let safe = sanitize_name(name);
    let cert_path = dir.join(format!("{}.fullchain.pem", safe));
    let key_path = dir.join(format!("{}.privkey.pem", safe));

    // 原子写入：先写临时文件再 rename。
    atomic_write(&cert_path, cert_pem.as_bytes())?;
    atomic_write(&key_path, key_pem.as_bytes())?;

    // 尽量收紧私钥权限（Unix）。
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
        let _ = fs::set_permissions(&cert_path, fs::Permissions::from_mode(0o644));
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }

    Ok((cert_path, key_path))
}

/// 原子写入文件。
fn atomic_write(path: &Path, content: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, content).with_context(|| format!("写入临时文件失败: {}", tmp.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("替换文件失败: {}", path.display()))?;
    Ok(())
}

/// 清理证书名为安全文件名。
fn sanitize_name(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "cert".to_string()
    } else {
        out
    }
}

/// 基于 SNI 的证书选择器。
#[derive(Debug, Default)]
pub struct SniCertResolver {
    /// 域名到证书的映射。
    map: HashMap<String, Arc<CertifiedKey>>,
}

impl SniCertResolver {
    /// 创建空的解析器。
    pub fn new() -> Self {
        Self {
            map: HashMap::new(),
        }
    }

    /// 添加域名证书。
    pub fn add(&mut self, domain: &str, cert: LoadedCert) -> Result<()> {
        let key = rustls::crypto::ring::sign::any_supported_type(&cert.key)
            .map_err(|_| anyhow!("不支持的私钥类型"))?;
        let ck = Arc::new(CertifiedKey::new(cert.certs, key));
        self.map.insert(domain.to_lowercase(), ck);
        Ok(())
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name()?.to_lowercase();
        // 精确匹配。
        if let Some(k) = self.map.get(&sni) {
            return Some(k.clone());
        }
        // 简单通配符匹配：*.example.com
        for (pattern, k) in &self.map {
            if let Some(rest) = pattern.strip_prefix("*.") {
                if let Some((_, host_rest)) = sni.split_once('.') {
                    if host_rest == rest {
                        return Some(k.clone());
                    }
                }
            }
        }
        None
    }
}

/// 可热更新的证书解析器（单向流：DB 更新后重建内部 resolver）。
#[derive(Debug)]
pub struct ReloadableCertResolver {
    /// 当前生效的解析器。
    inner: RwLock<Arc<SniCertResolver>>,
}

impl ReloadableCertResolver {
    /// 创建可热更新解析器。
    pub fn new(resolver: SniCertResolver) -> Self {
        Self {
            inner: RwLock::new(Arc::new(resolver)),
        }
    }

    /// 替换内部解析器（热更新）。
    pub fn replace(&self, resolver: SniCertResolver) {
        if let Ok(mut guard) = self.inner.write() {
            *guard = Arc::new(resolver);
        }
    }

    /// 当前是否已有可用证书（实时值，供握手错误分级与面板展示）。
    pub fn has_cert(&self) -> bool {
        match self.inner.read() {
            Ok(guard) => !guard.is_empty(),
            Err(_) => false,
        }
    }
}

impl ResolvesServerCert for ReloadableCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let guard = self.inner.read().ok()?;
        guard.resolve(client_hello)
    }
}

/// 构建支持 SNI + 热更新的服务端 TLS 配置。
pub fn build_sni_server_config(
    resolver: Arc<ReloadableCertResolver>,
) -> Result<Arc<rustls::ServerConfig>> {
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    // 启用 ALPN（先支持 http/1.1）。
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}
