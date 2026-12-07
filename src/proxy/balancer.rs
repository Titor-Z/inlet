use crate::config::UpstreamTarget;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// 连续失败多少次进入冷却。
const FAILURE_THRESHOLD: u32 = 3;
/// 冷却时长：期间该上游不参与选路（被动健康检查，不主动探测）。
const COOLDOWN: Duration = Duration::from_secs(30);

/// 单个上游的健康状态。
#[derive(Default)]
struct Health {
    /// 连续失败次数。
    failures: u32,
    /// 冷却截止时间（None 表示健康）。
    until: Option<Instant>,
}

/// 加权轮询 + 被动健康检查的负载均衡器。
#[derive(Default)]
pub struct Balancer {
    /// 每个站点当前轮询游标。
    cursors: Mutex<HashMap<String, usize>>,
    /// 按上游 URL 记录健康状态（跨站点共享）。
    health: Mutex<HashMap<String, Health>>,
}

impl Balancer {
    /// 选路：健康主上游（加权轮询）→ 健康备份上游 → 全部冷却时的兜底。
    pub fn pick(&self, site: &str, targets: &[UpstreamTarget]) -> Option<UpstreamTarget> {
        if targets.is_empty() {
            return None;
        }
        let primaries: Vec<&UpstreamTarget> = targets.iter().filter(|t| !t.backup).collect();
        let backups: Vec<&UpstreamTarget> = targets.iter().filter(|t| t.backup).collect();

        if let Some(t) = self.pick_weighted(site, &primaries) {
            return Some(t.clone());
        }
        if let Some(t) = self.pick_weighted(site, &backups) {
            return Some(t.clone());
        }
        // 全部冷却：返回主上游集合中的第一个，避免站点整体 502。
        primaries
            .first()
            .or_else(|| backups.first())
            .map(|t| (*t).clone())
    }

    /// 加权轮询选择健康上游。
    fn pick_weighted(&self, site: &str, pool: &[&UpstreamTarget]) -> Option<UpstreamTarget> {
        if pool.is_empty() {
            return None;
        }
        // 展开为按权重重复的槽位，便于取模轮询。
        let mut slots: Vec<&UpstreamTarget> = Vec::new();
        for target in pool {
            if !self.is_healthy(&target.url) {
                continue;
            }
            for _ in 0..target.weight.max(1) {
                slots.push(target);
            }
        }
        if slots.is_empty() {
            return None;
        }
        let mut cursors = self.cursors.lock().unwrap();
        let cursor = cursors.entry(site.to_string()).or_insert(0);
        let index = *cursor % slots.len();
        *cursor = cursor.wrapping_add(1);
        Some(slots[index].clone())
    }

    /// 上游是否处于健康（非冷却）状态。
    pub fn is_healthy(&self, url: &str) -> bool {
        let health = self.health.lock().unwrap();
        match health.get(url).and_then(|h| h.until) {
            Some(until) => Instant::now() >= until,
            None => true,
        }
    }

    /// 记录一次失败；达到阈值后进入冷却。
    pub fn mark_failure(&self, url: &str) {
        let mut health = self.health.lock().unwrap();
        let entry = health.entry(url.to_string()).or_default();
        entry.failures += 1;
        if entry.failures >= FAILURE_THRESHOLD {
            entry.until = Some(Instant::now() + COOLDOWN);
            entry.failures = 0;
        }
    }

    /// 记录一次成功；清零失败计数并解除冷却。
    pub fn mark_success(&self, url: &str) {
        let mut health = self.health.lock().unwrap();
        if let Some(entry) = health.get_mut(url) {
            entry.failures = 0;
            entry.until = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 构造测试目标。
    fn target(url: &str, weight: u32, backup: bool) -> UpstreamTarget {
        UpstreamTarget {
            url: url.to_string(),
            weight,
            backup,
        }
    }

    #[test]
    /// 权重 2:1 的请求分布约为 2:1。
    fn weighted_round_robin() {
        let balancer = Balancer::default();
        let targets = [target("http://a", 2, false), target("http://b", 1, false)];
        let mut counts = HashMap::new();
        for _ in 0..30 {
            let picked = balancer.pick("s", &targets).expect("应有上游");
            *counts.entry(picked.url).or_insert(0) += 1;
        }
        assert_eq!(counts["http://a"], 20);
        assert_eq!(counts["http://b"], 10);
    }

    #[test]
    /// 主上游全部冷却后落到备份上游。
    fn falls_back_to_backup() {
        let balancer = Balancer::default();
        let targets = [
            target("http://a", 1, false),
            target("http://b", 1, false),
            target("http://backup", 1, true),
        ];
        for _ in 0..FAILURE_THRESHOLD {
            balancer.mark_failure("http://a");
            balancer.mark_failure("http://b");
        }
        let picked = balancer.pick("s", &targets).expect("应有上游");
        assert_eq!(picked.url, "http://backup");
    }

    #[test]
    /// 未达阈值不会误判为不可用。
    fn threshold_not_reached() {
        let balancer = Balancer::default();
        balancer.mark_failure("http://a");
        balancer.mark_failure("http://a");
        assert!(balancer.is_healthy("http://a"));
        balancer.mark_failure("http://a");
        assert!(!balancer.is_healthy("http://a"));
        balancer.mark_success("http://a");
        assert!(balancer.is_healthy("http://a"));
    }
}
