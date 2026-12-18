//! IP 访问控制：CIDR 规则校验/匹配与临时封禁管理。

use crate::state::{IpBanRecord, StateStore};
use anyhow::{Context, Result, anyhow};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use time::OffsetDateTime;

/// 将 IPv4 映射的 IPv6 地址（::ffff:a.b.c.d）归一化为 IPv4。
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    }
}

/// 单条 IP/CIDR 规则。
#[derive(Debug, Clone, Copy)]
pub struct IpRule {
    /// 网络地址。
    addr: IpAddr,
    /// 前缀长度。
    prefix: u8,
}

impl IpRule {
    /// 解析 `IP` 或 `IP/前缀` 形式规则。
    pub fn parse(raw: &str) -> Result<Self> {
        let text = raw.trim();
        if text.is_empty() {
            return Err(anyhow!("规则不能为空"));
        }
        let (ip_text, prefix_text) = match text.split_once('/') {
            Some((ip, prefix)) => (ip, Some(prefix)),
            None => (text, None),
        };
        let addr: IpAddr = normalize_ip(
            ip_text
                .parse()
                .with_context(|| format!("IP 地址不合法: {text}"))?,
        );
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix_text {
            Some(p) => p
                .parse::<u8>()
                .with_context(|| format!("前缀长度不合法: {text}"))?,
            None => max,
        };
        if prefix > max {
            return Err(anyhow!("前缀长度超出范围: {text}"));
        }
        Ok(Self { addr, prefix })
    }

    /// 判断 IP 是否落在规则内。
    pub fn matches(&self, ip: IpAddr) -> bool {
        match (self.addr, normalize_ip(ip)) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX.checked_shl(32 - self.prefix as u32).unwrap_or(0);
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX.checked_shl(128 - self.prefix as u32).unwrap_or(0);
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

/// 校验 IP/CIDR 规则列表。
pub fn validate_ip_rules(rules: &[String]) -> Result<()> {
    for rule in rules {
        IpRule::parse(rule).with_context(|| format!("IP 规则不合法: {rule}"))?;
    }
    Ok(())
}

/// 判断 IP 是否命中规则列表（非法规则跳过）。
pub fn matches_any(rules: &[String], ip: IpAddr) -> bool {
    rules
        .iter()
        .filter_map(|r| IpRule::parse(r).ok())
        .any(|rule| rule.matches(ip))
}

/// 计算 RFC3339 过期时间（secs = 0 表示永久）。
fn expires_at(secs: u64) -> String {
    if secs == 0 {
        return String::new();
    }
    (OffsetDateTime::now_utc() + time::Duration::seconds(secs as i64))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

/// 判断封禁记录是否已过期（空过期时间为永久）。
fn is_expired(record: &IpBanRecord) -> bool {
    if record.expires_at.is_empty() {
        return false;
    }
    match OffsetDateTime::parse(
        &record.expires_at,
        &time::format_description::well_known::Rfc3339,
    ) {
        Ok(at) => at <= OffsetDateTime::now_utc(),
        Err(_) => true,
    }
}

/// 临时封禁管理器（内存缓存 + .nodb 持久化）。
#[derive(Clone)]
pub struct IpBanStore {
    /// 状态库句柄。
    state: StateStore,
    /// 活跃封禁缓存（IP -> 记录）。
    bans: Arc<RwLock<HashMap<String, IpBanRecord>>>,
}

impl IpBanStore {
    /// 创建管理器并从 .nodb 加载未过期记录。
    pub fn new(state: StateStore) -> Self {
        let mut map = HashMap::new();
        if let Ok(records) = state.list_ip_bans() {
            for record in records {
                if is_expired(&record) {
                    let _ = state.delete_ip_ban(&record.ip);
                } else {
                    map.insert(record.ip.clone(), record);
                }
            }
        }
        Self {
            state,
            bans: Arc::new(RwLock::new(map)),
        }
    }

    /// 列出活跃封禁（按 IP 排序）。
    pub fn list(&self) -> Vec<IpBanRecord> {
        let mut list: Vec<IpBanRecord> = self
            .bans
            .read()
            .map(|map| map.values().cloned().collect())
            .unwrap_or_default();
        list.sort_by(|a, b| a.ip.cmp(&b.ip));
        list
    }

    /// 判断 IP 是否处于封禁中（顺带清理已过期记录）。
    pub fn is_banned(&self, ip: &str) -> bool {
        let ip = parse_ip(ip)
            .map(|addr| addr.to_string())
            .unwrap_or_else(|_| ip.to_string());
        let ip = ip.as_str();
        let expired = {
            let Ok(map) = self.bans.read() else {
                return false;
            };
            match map.get(ip) {
                Some(record) => is_expired(record),
                None => return false,
            }
        };
        if expired {
            let _ = self.unban(ip);
            return false;
        }
        true
    }

    /// 新增或更新一条临时封禁（secs = 0 表示永久；IP 必须为单个地址或 CIDR 先拒绝）。
    pub fn ban(&self, ip: &str, secs: u64, reason: &str) -> Result<IpBanRecord> {
        let ip = parse_ip(ip)
            .with_context(|| "封禁目标必须为单个 IP 地址")?
            .to_string();
        let record = IpBanRecord {
            ip: ip.clone(),
            reason: reason.trim().to_string(),
            created_at: OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default(),
            expires_at: expires_at(secs),
        };
        self.state.upsert_ip_ban(&record)?;
        if let Ok(mut map) = self.bans.write() {
            map.insert(record.ip.clone(), record.clone());
        }
        Ok(record)
    }

    /// 解除封禁（不存在也视为成功）。
    pub fn unban(&self, ip: &str) -> Result<()> {
        let ip = parse_ip(ip)
            .map(|addr| addr.to_string())
            .unwrap_or_else(|_| ip.to_string());
        self.state.delete_ip_ban(&ip)?;
        if let Ok(mut map) = self.bans.write() {
            map.remove(&ip);
        }
        Ok(())
    }
}

/// 将 CIDR 规则的掩码与网络地址归一化（仅测试/显式校验用）。
pub fn parse_ip(raw: &str) -> Result<IpAddr> {
    raw.trim()
        .parse::<IpAddr>()
        .map(normalize_ip)
        .with_context(|| format!("IP 地址不合法: {raw}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_cidr_rules() {
        let v4 = IpRule::parse("192.168.1.0/24").unwrap();
        assert!(v4.matches("192.168.1.99".parse().unwrap()));
        assert!(v4.matches("::ffff:192.168.1.99".parse().unwrap()));
        assert!(!v4.matches("192.168.2.1".parse().unwrap()));
        let single = IpRule::parse("10.0.0.5").unwrap();
        assert!(single.matches("10.0.0.5".parse().unwrap()));
        assert!(!single.matches("10.0.0.6".parse().unwrap()));
        let v6 = IpRule::parse("2001:db8::/32").unwrap();
        assert!(v6.matches("2001:db8::1".parse().unwrap()));
        assert!(!v6.matches("2001:db9::1".parse().unwrap()));
    }

    #[test]
    fn rejects_invalid_rules() {
        assert!(IpRule::parse("not-an-ip").is_err());
        assert!(IpRule::parse("10.0.0.0/33").is_err());
    }
}
