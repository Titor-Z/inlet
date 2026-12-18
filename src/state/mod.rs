use anyhow::{Context, Result, anyhow};
use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng},
};
use nodblite::{Database, Document};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use time::OffsetDateTime;
use uuid::Uuid;

/// nosqlite 状态存储（唯一数据库：.nodb）。
#[derive(Clone)]
pub struct StateStore {
    /// nodblite 数据库句柄（内部加锁，满足当前进程内并发访问）。
    db: Arc<Mutex<Database>>,
}

/// 用户记录。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserRecord {
    /// 用户 ID。
    pub id: String,
    /// 用户名。
    pub username: String,
    /// 密码哈希（argon2id）。
    pub password_hash: String,
    /// 角色：admin/editor/viewer。
    pub role: String,
    /// 是否启用。
    pub enabled: bool,
    /// 创建时间（RFC3339）。
    pub created_at: String,
}

/// 会话记录。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    /// 会话 token（随机字符串）。
    pub token: String,
    /// CSRF token（随会话生成，表单必须携带）。
    #[serde(default)]
    pub csrf: String,
    /// 用户 ID。
    pub user_id: String,
    /// 用户名（冗余字段，便于展示）。
    pub username: String,
    /// 角色（冗余字段，便于鉴权）。
    pub role: String,
    /// 过期时间（RFC3339）。
    pub expires_at: String,
    /// 创建时间（RFC3339）。
    pub created_at: String,
}

/// 审计记录。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    /// 审计 ID。
    pub id: String,
    /// 时间（RFC3339）。
    pub at: String,
    /// 操作用户（可为空，如系统事件）。
    pub actor: String,
    /// 动作名称。
    pub action: String,
    /// 详情。
    pub detail: String,
}

/// 临时 IP 封禁记录（.nodb 运行态）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpBanRecord {
    /// 被封禁的 IP（唯一）。
    pub ip: String,
    /// 封禁原因。
    pub reason: String,
    /// 创建时间（RFC3339）。
    pub created_at: String,
    /// 过期时间（RFC3339；空字符串表示永久）。
    pub expires_at: String,
}

/// 证书记录（.nodb 真源）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertRecord {
    /// 证书名称（唯一，站点通过 cert_name 引用）。
    pub name: String,
    /// 绑定域名（主域名/展示用）。
    pub domain: String,
    /// 来源：manual_upload/acme。
    pub source: String,
    /// 证书 PEM（fullchain）。
    pub cert_pem: String,
    /// 私钥 PEM。
    pub key_pem: String,
    /// 可选证书链 PEM。
    pub chain_pem: String,
    /// 生效时间（RFC3339，可空）。
    pub not_before: String,
    /// 过期时间（RFC3339，可空）。
    pub not_after: String,
    /// 状态：active/pending/error。
    pub status: String,
    /// 最近错误信息。
    pub last_error: String,
    /// 创建时间（RFC3339）。
    pub created_at: String,
    /// 更新时间（RFC3339）。
    pub updated_at: String,
}

impl StateStore {
    /// 打开（或创建）状态数据库。
    pub fn open(db_path: &str) -> Result<Self> {
        // 确保数据库父目录存在。
        let path = Path::new(db_path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("创建状态库目录失败: {}", parent.display()))?;
        }
        // 使用 nodblite 打开 .nodb 文件（唯一数据库）。
        let db = if path.exists() {
            Database::open(path).map_err(|e| anyhow!("打开 nodblite 数据库失败: {e}"))?
        } else {
            Database::create(path).map_err(|e| anyhow!("创建 nodblite 数据库失败: {e}"))?
        };
        Ok(Self {
            db: Arc::new(Mutex::new(db)),
        })
    }

    /// 是否已存在至少一个管理员。
    pub fn has_admin(&self) -> Result<bool> {
        let db = self.db.lock().map_err(|_| anyhow!("状态库锁 poisoned"))?;
        let docs = db
            .find("users", &nodblite::query::Filter::match_all())
            .map_err(|e| anyhow!("读取用户失败: {e}"))?;
        for doc in docs {
            if doc.get("role").and_then(|v| v.as_str()) == Some("admin") {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// 创建管理员（仅当不存在管理员时允许）。
    pub fn ensure_admin(&self, username: &str, password: &str) -> Result<()> {
        if username.trim().is_empty() || password.trim().is_empty() {
            return Err(anyhow!("用户名或密码不能为空"));
        }
        if self.has_admin()? {
            return Err(anyhow!("管理员已存在，拒绝重复初始化"));
        }
        let password_hash = hash_password(password)?;
        let user = UserRecord {
            id: Uuid::new_v4().to_string(),
            username: username.to_string(),
            password_hash,
            role: "admin".to_string(),
            enabled: true,
            created_at: now_rfc3339(),
        };
        self.insert_user(&user)?;
        self.audit(
            "system",
            "admin.init",
            &format!("初始化管理员 {}", username),
        )?;
        Ok(())
    }

    /// 插入用户记录。
    pub fn insert_user(&self, user: &UserRecord) -> Result<()> {
        // 用户名唯一检查。
        if self.find_user_by_username(&user.username)?.is_some() {
            return Err(anyhow!("用户名已存在: {}", user.username));
        }
        let db = self.db.lock().map_err(|_| anyhow!("状态库锁 poisoned"))?;
        let mut doc = Document::from_value(serde_json::to_value(user)?)?;
        db.insert("users", &mut doc)
            .map_err(|e| anyhow!("写入用户失败: {e}"))?;
        Ok(())
    }

    /// 按用户名查找用户。
    pub fn find_user_by_username(&self, username: &str) -> Result<Option<UserRecord>> {
        let db = self.db.lock().map_err(|_| anyhow!("状态库锁 poisoned"))?;
        let docs = db
            .find("users", &nodblite::query::Filter::match_all())
            .map_err(|e| anyhow!("读取用户失败: {e}"))?;
        for doc in docs {
            let u: UserRecord = serde_json::from_value(serde_json::Value::Object(doc))?;
            if u.username == username {
                return Ok(Some(u));
            }
        }
        Ok(None)
    }

    /// 列出用户（不返回密码哈希字段给前端时由上层处理）。
    pub fn list_users(&self) -> Result<Vec<UserRecord>> {
        let db = self.db.lock().map_err(|_| anyhow!("状态库锁 poisoned"))?;
        let docs = db
            .find("users", &nodblite::query::Filter::match_all())
            .map_err(|e| anyhow!("读取用户失败: {e}"))?;
        let mut out = Vec::new();
        for doc in docs {
            out.push(serde_json::from_value::<UserRecord>(
                serde_json::Value::Object(doc),
            )?);
        }
        Ok(out)
    }

    /// 按 ID 获取用户。
    pub fn get_user(&self, id: &str) -> Result<Option<UserRecord>> {
        Ok(self.list_users()?.into_iter().find(|u| u.id == id))
    }

    /// 更新用户：密码/角色/启用状态任选，`None` 表示保持不变。
    pub fn update_user(
        &self,
        id: &str,
        password: Option<&str>,
        role: Option<&str>,
        enabled: Option<bool>,
    ) -> Result<UserRecord> {
        let mut user = self
            .get_user(id)?
            .ok_or_else(|| anyhow!("用户不存在: {id}"))?;
        if let Some(pw) = password {
            user.password_hash = hash_password(pw)?;
        }
        if let Some(role) = role {
            user.role = role.to_string();
        }
        if let Some(enabled) = enabled {
            user.enabled = enabled;
        }
        let db = self.db.lock().map_err(|_| anyhow!("状态库锁 poisoned"))?;
        let filter = nodblite::query::Filter::from_value(&serde_json::json!({ "id": id }))
            .map_err(|e| anyhow!("构建用户查询失败: {e}"))?;
        db.delete("users", &filter)
            .map_err(|e| anyhow!("更新用户失败: {e}"))?;
        let mut doc = Document::from_value(serde_json::to_value(&user)?)?;
        db.insert("users", &mut doc)
            .map_err(|e| anyhow!("更新用户失败: {e}"))?;
        Ok(user)
    }

    /// 删除用户记录。
    pub fn delete_user(&self, id: &str) -> Result<()> {
        let db = self.db.lock().map_err(|_| anyhow!("状态库锁 poisoned"))?;
        let filter = nodblite::query::Filter::from_value(&serde_json::json!({ "id": id }))
            .map_err(|e| anyhow!("构建用户查询失败: {e}"))?;
        db.delete("users", &filter)
            .map_err(|e| anyhow!("删除用户失败: {e}"))?;
        Ok(())
    }

    /// 统计处于启用状态的管理员数量（用于保护最后一个管理员）。
    pub fn count_enabled_admins(&self) -> Result<usize> {
        Ok(self
            .list_users()?
            .into_iter()
            .filter(|u| u.role == "admin" && u.enabled)
            .count())
    }

    /// 列出某用户的全部会话（按创建时间倒序）。
    pub fn list_sessions_for_user(&self, user_id: &str) -> Result<Vec<SessionRecord>> {
        let db = self.db.lock().map_err(|_| anyhow!("状态库锁 poisoned"))?;
        let docs = db
            .find("sessions", &nodblite::query::Filter::match_all())
            .map_err(|e| anyhow!("读取会话失败: {e}"))?;
        let mut out = Vec::new();
        for doc in docs {
            let s: SessionRecord = serde_json::from_value(serde_json::Value::Object(doc))?;
            if s.user_id == user_id && !is_expired(&s.expires_at) {
                out.push(s);
            }
        }
        out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(out)
    }

    /// 删除某用户全部会话，可通过 `keep_token` 保留当前会话。
    pub fn delete_sessions_for_user(
        &self,
        user_id: &str,
        keep_token: Option<&str>,
    ) -> Result<usize> {
        let sessions = self.list_sessions_for_user(user_id)?;
        let mut removed = 0;
        for session in sessions {
            if keep_token == Some(session.token.as_str()) {
                continue;
            }
            self.delete_session(&session.token)?;
            removed += 1;
        }
        Ok(removed)
    }

    /// 验证用户名密码，成功返回用户。
    pub fn verify_login(&self, username: &str, password: &str) -> Result<Option<UserRecord>> {
        let Some(user) = self.find_user_by_username(username)? else {
            return Ok(None);
        };
        if !user.enabled {
            return Ok(None);
        }
        let ok = verify_password(password, &user.password_hash)?;
        if ok { Ok(Some(user)) } else { Ok(None) }
    }

    /// 创建会话并返回 token。
    pub fn create_session(&self, user: &UserRecord, ttl_hours: u64) -> Result<SessionRecord> {
        let now = OffsetDateTime::now_utc();
        let expires = now + time::Duration::hours(ttl_hours as i64);
        let session = SessionRecord {
            token: Uuid::new_v4().to_string() + &Uuid::new_v4().to_string(),
            csrf: Uuid::new_v4().to_string() + &Uuid::new_v4().to_string(),
            user_id: user.id.clone(),
            username: user.username.clone(),
            role: user.role.clone(),
            expires_at: expires
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_else(|_| now_rfc3339()),
            created_at: now_rfc3339(),
        };
        let db = self.db.lock().map_err(|_| anyhow!("状态库锁 poisoned"))?;
        let mut doc = Document::from_value(serde_json::to_value(&session)?)?;
        db.insert("sessions", &mut doc)
            .map_err(|e| anyhow!("写入会话失败: {e}"))?;
        Ok(session)
    }

    /// 按 token 获取有效会话。
    pub fn get_session(&self, token: &str) -> Result<Option<SessionRecord>> {
        let db = self.db.lock().map_err(|_| anyhow!("状态库锁 poisoned"))?;
        let docs = db
            .find("sessions", &nodblite::query::Filter::match_all())
            .map_err(|e| anyhow!("读取会话失败: {e}"))?;
        for doc in docs {
            let s: SessionRecord = serde_json::from_value(serde_json::Value::Object(doc))?;
            if s.token == token {
                // 过期会话视为无效（简化处理，不在此处物理删除）。
                if is_expired(&s.expires_at) {
                    return Ok(None);
                }
                return Ok(Some(s));
            }
        }
        Ok(None)
    }

    /// 删除会话（退出登录时服务端失效）。
    pub fn delete_session(&self, token: &str) -> Result<()> {
        let db = self.db.lock().map_err(|_| anyhow!("状态库锁 poisoned"))?;
        let filter = nodblite::query::Filter::from_value(&serde_json::json!({ "token": token }))
            .map_err(|e| anyhow!("构建会话查询失败: {e}"))?;
        db.delete("sessions", &filter)
            .map_err(|e| anyhow!("删除会话失败: {e}"))?;
        Ok(())
    }

    /// 写入审计日志。
    pub fn audit(&self, actor: &str, action: &str, detail: &str) -> Result<()> {
        let record = AuditRecord {
            id: Uuid::new_v4().to_string(),
            at: now_rfc3339(),
            actor: actor.to_string(),
            action: action.to_string(),
            detail: detail.to_string(),
        };
        let db = self.db.lock().map_err(|_| anyhow!("状态库锁 poisoned"))?;
        let mut doc = Document::from_value(serde_json::to_value(&record)?)?;
        db.insert("audits", &mut doc)
            .map_err(|e| anyhow!("写入审计失败: {e}"))?;
        Ok(())
    }

    /// 列出最近审计记录（简化：返回全部，由上层截取）。
    pub fn list_audits(&self) -> Result<Vec<AuditRecord>> {
        let db = self.db.lock().map_err(|_| anyhow!("状态库锁 poisoned"))?;
        let docs = db
            .find("audits", &nodblite::query::Filter::match_all())
            .map_err(|e| anyhow!("读取审计失败: {e}"))?;
        let mut out = Vec::new();
        for doc in docs {
            out.push(serde_json::from_value::<AuditRecord>(
                serde_json::Value::Object(doc),
            )?);
        }
        // 按时间倒序。
        out.sort_by(|a, b| b.at.cmp(&a.at));
        Ok(out)
    }

    /// 保存证书记录（单向流真源：.nodb）。同名证书将被替换。
    pub fn upsert_cert(&self, cert: &CertRecord) -> Result<()> {
        let db = self.db.lock().map_err(|_| anyhow!("状态库锁 poisoned"))?;
        // 先删除同名记录（简化实现，保证唯一）。
        let filter = nodblite::query::Filter::from_value(&serde_json::json!({"name": cert.name}))
            .map_err(|e| anyhow!("构建证书查询失败: {e}"))?;
        let _ = db
            .delete("certs", &filter)
            .map_err(|e| anyhow!("清理旧证书记录失败: {e}"))?;
        let mut doc = Document::from_value(serde_json::to_value(cert)?)?;
        db.insert("certs", &mut doc)
            .map_err(|e| anyhow!("写入证书记录失败: {e}"))?;
        Ok(())
    }

    /// 列出全部证书记录（按名称排序）。
    pub fn list_certs(&self) -> Result<Vec<CertRecord>> {
        let db = self.db.lock().map_err(|_| anyhow!("状态库锁 poisoned"))?;
        let docs = db
            .find("certs", &nodblite::query::Filter::match_all())
            .map_err(|e| anyhow!("读取证书失败: {e}"))?;
        let mut out: Vec<CertRecord> = Vec::new();
        for doc in docs {
            out.push(serde_json::from_value(serde_json::Value::Object(doc))?);
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// 删除证书记录（仅人工导入/未被引用的证书允许）。
    pub fn delete_cert(&self, name: &str) -> Result<()> {
        let db = self.db.lock().map_err(|_| anyhow!("状态库锁 poisoned"))?;
        let filter = nodblite::query::Filter::from_value(&serde_json::json!({ "name": name }))
            .map_err(|e| anyhow!("构建证书查询失败: {e}"))?;
        db.delete("certs", &filter)
            .map_err(|e| anyhow!("删除证书记录失败: {e}"))?;
        Ok(())
    }

    /// 保存 IP 封禁记录（同名 IP 覆盖）。
    pub fn upsert_ip_ban(&self, ban: &IpBanRecord) -> Result<()> {
        let db = self.db.lock().map_err(|_| anyhow!("状态库锁 poisoned"))?;
        let filter = nodblite::query::Filter::from_value(&serde_json::json!({"ip": ban.ip}))
            .map_err(|e| anyhow!("构建封禁查询失败: {e}"))?;
        let _ = db
            .delete("ip_bans", &filter)
            .map_err(|e| anyhow!("清理旧封禁记录失败: {e}"))?;
        let mut doc = Document::from_value(serde_json::to_value(ban)?)?;
        db.insert("ip_bans", &mut doc)
            .map_err(|e| anyhow!("写入封禁记录失败: {e}"))?;
        Ok(())
    }

    /// 列出全部 IP 封禁记录。
    pub fn list_ip_bans(&self) -> Result<Vec<IpBanRecord>> {
        let db = self.db.lock().map_err(|_| anyhow!("状态库锁 poisoned"))?;
        let docs = db
            .find("ip_bans", &nodblite::query::Filter::match_all())
            .map_err(|e| anyhow!("读取封禁记录失败: {e}"))?;
        let mut out = Vec::new();
        for doc in docs {
            out.push(serde_json::from_value::<IpBanRecord>(
                serde_json::Value::Object(doc),
            )?);
        }
        out.sort_by(|a, b| a.ip.cmp(&b.ip));
        Ok(out)
    }

    /// 删除 IP 封禁记录。
    pub fn delete_ip_ban(&self, ip: &str) -> Result<()> {
        let db = self.db.lock().map_err(|_| anyhow!("状态库锁 poisoned"))?;
        let filter = nodblite::query::Filter::from_value(&serde_json::json!({"ip": ip}))
            .map_err(|e| anyhow!("构建封禁查询失败: {e}"))?;
        db.delete("ip_bans", &filter)
            .map_err(|e| anyhow!("删除封禁记录失败: {e}"))?;
        Ok(())
    }

    /// 按名称获取证书记录。
    pub fn get_cert(&self, name: &str) -> Result<Option<CertRecord>> {
        let db = self.db.lock().map_err(|_| anyhow!("状态库锁 poisoned"))?;
        let docs = db
            .find("certs", &nodblite::query::Filter::match_all())
            .map_err(|e| anyhow!("读取证书失败: {e}"))?;
        for doc in docs {
            let c: CertRecord = serde_json::from_value(serde_json::Value::Object(doc))?;
            if c.name == name {
                return Ok(Some(c));
            }
        }
        Ok(None)
    }
}

/// 生成密码哈希（argon2id）。
pub(crate) fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow!("密码哈希失败: {e}"))?
        .to_string();
    Ok(hash)
}

/// 校验密码。
pub(crate) fn verify_password(password: &str, password_hash: &str) -> Result<bool> {
    let parsed = PasswordHash::new(password_hash).map_err(|e| anyhow!("密码哈希格式错误: {e}"))?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

/// 获取当前时间 RFC3339 字符串。
fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

/// 判断 RFC3339 时间是否已过期。
fn is_expired(value: &str) -> bool {
    let Ok(t) = OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339) else {
        return true;
    };
    t < OffsetDateTime::now_utc()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 建立临时状态库（进程内唯一文件）。
    fn temp_store(tag: &str) -> StateStore {
        let path = std::env::temp_dir().join(format!("inlet-state-{tag}-{}.nodb", Uuid::new_v4()));
        StateStore::open(path.to_str().expect("路径")).expect("打开状态库")
    }

    /// 密码哈希可校验且同一密码两次哈希不同（带盐）。
    #[test]
    fn hashes_and_verifies_password() {
        let a = hash_password("secret123").expect("哈希");
        let b = hash_password("secret123").expect("哈希");
        assert_ne!(a, b);
        assert!(verify_password("secret123", &a).expect("校验"));
        assert!(!verify_password("secret124", &a).expect("校验"));
    }

    /// 创建/更新/删除用户与唯一性校验。
    #[test]
    fn manages_users() {
        let store = temp_store("users");
        store.ensure_admin("root", "secret123").expect("初始化");
        let root = store
            .find_user_by_username("root")
            .expect("查询")
            .expect("存在");
        assert!(store.insert_user(&root).is_err(), "用户名应唯一");

        let created = UserRecord {
            id: Uuid::new_v4().to_string(),
            username: "alice".into(),
            password_hash: hash_password("alicepass").expect("哈希"),
            role: "viewer".into(),
            enabled: true,
            created_at: now_rfc3339(),
        };
        store.insert_user(&created).expect("创建");
        let updated = store
            .update_user(&created.id, Some("newpass12"), Some("editor"), Some(false))
            .expect("更新");
        assert_eq!(updated.role, "editor");
        assert!(!updated.enabled);
        assert!(
            store
                .verify_login("alice", "newpass12")
                .expect("校验")
                .is_none()
        );
        store
            .update_user(&created.id, None, None, Some(true))
            .expect("启用");
        assert!(
            store
                .verify_login("alice", "newpass12")
                .expect("校验")
                .is_some()
        );
        store.delete_user(&created.id).expect("删除");
        assert!(store.get_user(&created.id).expect("查询").is_none());
    }

    /// 只统计启用状态的管理员。
    #[test]
    fn counts_enabled_admins() {
        let store = temp_store("admins");
        store.ensure_admin("root", "secret123").expect("初始化");
        assert_eq!(store.count_enabled_admins().expect("统计"), 1);
        let root = store
            .find_user_by_username("root")
            .expect("查询")
            .expect("存在");
        store
            .update_user(&root.id, None, None, Some(false))
            .expect("禁用");
        assert_eq!(store.count_enabled_admins().expect("统计"), 0);
    }

    /// 会话可按用户批量失效，且能保留当前会话。
    #[test]
    fn invalidates_user_sessions() {
        let store = temp_store("sessions");
        store.ensure_admin("root", "secret123").expect("初始化");
        let root = store
            .find_user_by_username("root")
            .expect("查询")
            .expect("存在");
        let a = store.create_session(&root, 24).expect("会话");
        let b = store.create_session(&root, 24).expect("会话");
        assert_eq!(
            store.list_sessions_for_user(&root.id).expect("列表").len(),
            2
        );
        let removed = store
            .delete_sessions_for_user(&root.id, Some(&a.token))
            .expect("失效");
        assert_eq!(removed, 1);
        assert!(store.get_session(&a.token).expect("查询").is_some());
        assert!(store.get_session(&b.token).expect("查询").is_none());
    }
}
