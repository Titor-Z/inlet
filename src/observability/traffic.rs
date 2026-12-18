//! 访问洞察采集与存储。
//! 逐请求事件写入内存环形缓冲与独立 JSONL 归档，不写入 .nodb。
//! 可疑事件另写一份 JSONL，并通过审计接口落 .nodb 摘要。

use crate::config::ObservabilityConfig;
use crate::state::StateStore;
use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::mpsc;
use tracing::warn;

/// 单条访问事件（面板与归档共享结构）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessEvent {
    /// 事件唯一序号（进程内递增，供增量轮询）。
    pub seq: u64,
    /// 发生时间（RFC3339，UTC）。
    pub at: String,
    /// 客户端真实 IP（TCP peer）。
    pub ip: String,
    /// X-Forwarded-For 附注（仅展示，不作为真实来源）。
    pub via: String,
    /// 请求 Host。
    pub host: String,
    /// HTTP 方法。
    pub method: String,
    /// 请求路径与查询（已截断、已清理控制字符）。
    pub path: String,
    /// 响应状态码。
    pub status: u16,
    /// 处理耗时（毫秒）。
    pub duration_ms: u64,
    /// 命中的站点名（无匹配时为 -）。
    pub site: String,
    /// 上游地址（无上游时为 -）。
    pub upstream: String,
    /// User-Agent（已截断、已清理控制字符）。
    pub ua: String,
    /// 是否 TLS 连接。
    pub tls: bool,
    /// 命中的可疑规则名列表。
    pub rules: Vec<String>,
}

/// 单条可疑事件。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuspiciousEvent {
    /// 事件唯一序号。
    pub seq: u64,
    /// 发生时间（RFC3339，UTC）。
    pub at: String,
    /// 客户端 IP。
    pub ip: String,
    /// 请求 Host。
    pub host: String,
    /// 请求路径。
    pub path: String,
    /// 命中的规则名。
    pub rule: String,
    /// 客观事实描述。
    pub detail: String,
}

/// 面板概览统计。
#[derive(Debug, Clone, Serialize)]
pub struct TrafficStats {
    /// 当天累计访问事件数（内存聚合 + 当天归档预热）。
    pub total: usize,
    /// 当前内存环形缓冲中的事件数。
    pub memory: usize,
    /// 内存中的可疑事件数。
    pub suspicious: usize,
    /// 当天独立 IP 数。
    pub unique_ips: usize,
    /// 当天 404 数。
    pub not_found: usize,
    /// 当天 4xx 数。
    pub errors_4xx: usize,
    /// 当天 5xx 数。
    pub errors_5xx: usize,
    /// 当天平均耗时（毫秒）。
    pub avg_duration_ms: u64,
    /// 来源 IP Top10。
    pub top_ips: Vec<CountEntry>,
    /// 访问路径 Top10。
    pub top_paths: Vec<CountEntry>,
    /// 状态分布。
    pub statuses: Vec<CountEntry>,
    /// 站点分布。
    pub sites: Vec<CountEntry>,
    /// 上游分布。
    pub upstreams: Vec<CountEntry>,
    /// 耗时分桶分布。
    pub latency: Vec<CountEntry>,
    /// 最近 60 分钟时间桶（每分钟）。
    pub buckets: Vec<TimeBucket>,
    /// 是否抓取请求体（当前版本恒为 false）。
    pub capture_body: bool,
}

/// 计数条目（用于 Top 列表与分布）。
#[derive(Debug, Clone, Serialize)]
pub struct CountEntry {
    /// 名称（IP / 路径 / 状态码文本）。
    pub name: String,
    /// 次数。
    pub count: usize,
}

/// 时间桶（按分钟聚合）。
#[derive(Debug, Clone, Serialize)]
pub struct TimeBucket {
    /// 本地分钟键（YYYY-MM-DDTHH:MM，UTC+8）。
    pub minute: String,
    /// 请求数。
    pub count: usize,
    /// 错误数（4xx/5xx）。
    pub errors: usize,
    /// 平均耗时（毫秒）。
    pub avg_ms: u64,
}

/// 归档存储概览（面板日期选择与清理入口使用）。
#[derive(Debug, Clone, Serialize)]
pub struct TrafficStorage {
    /// 已有归档的日期（倒序）。
    pub dates: Vec<String>,
    /// 归档文件数。
    pub files: usize,
    /// 归档总字节数。
    pub bytes: u64,
    /// 当前保留天数配置。
    pub retention_days: u64,
    /// 当前单文件上限配置（MB）。
    pub max_file_mb: u64,
    /// 当前内存缓冲容量。
    pub memory_capacity: usize,
}

/// 历史查询结果（含分页信息）。
#[derive(Debug, Clone, Serialize)]
pub struct TrafficQueryResult {
    /// 当前页事件（新到旧）。
    pub items: Vec<AccessEvent>,
    /// 命中总数。
    pub total: usize,
    /// 每页条数。
    pub limit: usize,
    /// 当前偏移。
    pub offset: usize,
    /// 是否还有更多。
    pub has_more: bool,
}

/// 历史查询条件。
#[derive(Debug, Clone, Default)]
pub struct TrafficQuery {
    /// 指定归档日期（YYYY-MM-DD，空表示当天）。
    pub date: String,
    /// IP 子串匹配。
    pub ip: String,
    /// Host 子串匹配。
    pub host: String,
    /// 路径子串匹配。
    pub path: String,
    /// 状态码精确匹配。
    pub status: Option<u16>,
    /// 站点子串匹配。
    pub site: String,
    /// 规则名匹配。
    pub rule: String,
    /// 每页条数。
    pub limit: usize,
    /// 偏移量。
    pub offset: usize,
}

/// 后台写入任务收到的消息。
enum WriteMessage {
    /// 一条访问事件。
    Access(AccessEvent),
    /// 一条可疑事件。
    Suspicious(SuspiciousEvent),
}

/// 采集器的可热更新限额（配置保存后立即生效）。
struct TrafficLimits {
    /// 内存环形缓冲容量。
    capacity: AtomicUsize,
    /// 404 爆发窗口（秒）。
    burst_window: AtomicU64,
    /// 404 爆发阈值。
    burst_threshold: AtomicUsize,
    /// 归档保留天数。
    retention_days: AtomicU64,
    /// 单个归档文件上限（字节）。
    max_file_bytes: AtomicU64,
}

impl TrafficLimits {
    /// 从配置构造限额。
    fn from_config(cfg: &ObservabilityConfig) -> Self {
        Self {
            capacity: AtomicUsize::new(cfg.memory_events.max(100)),
            burst_window: AtomicU64::new(cfg.suspicious_404_window_secs.max(1)),
            burst_threshold: AtomicUsize::new(cfg.suspicious_404_threshold.max(1)),
            retention_days: AtomicU64::new(cfg.retention_days.max(1)),
            max_file_bytes: AtomicU64::new(cfg.max_file_mb.max(1) * 1024 * 1024),
        }
    }

    /// 用新配置更新限额。
    fn apply(&self, cfg: &ObservabilityConfig) {
        self.capacity
            .store(cfg.memory_events.max(100), Ordering::Relaxed);
        self.burst_window
            .store(cfg.suspicious_404_window_secs.max(1), Ordering::Relaxed);
        self.burst_threshold
            .store(cfg.suspicious_404_threshold.max(1), Ordering::Relaxed);
        self.retention_days
            .store(cfg.retention_days.max(1), Ordering::Relaxed);
        self.max_file_bytes
            .store(cfg.max_file_mb.max(1) * 1024 * 1024, Ordering::Relaxed);
    }
}

/// 单个时间桶的累计值。
#[derive(Default)]
struct BucketAcc {
    /// 请求数。
    count: usize,
    /// 错误数。
    errors: usize,
    /// 总耗时（毫秒）。
    duration_ms: u64,
}

/// 当天聚合统计（随事件增量更新，不保存逐条事件）。
struct Agg {
    /// 聚合所属本地日期（YYYY-MM-DD）。
    date: String,
    /// 当天请求总数。
    total: usize,
    /// 独立 IP。
    unique_ips: HashSet<String>,
    /// 404 数。
    not_found: usize,
    /// 4xx 数。
    errors_4xx: usize,
    /// 5xx 数。
    errors_5xx: usize,
    /// 总耗时（毫秒）。
    total_duration_ms: u64,
    /// IP 计数。
    ips: HashMap<String, usize>,
    /// 路径计数。
    paths: HashMap<String, usize>,
    /// 状态码计数。
    statuses: HashMap<String, usize>,
    /// 站点计数。
    sites: HashMap<String, usize>,
    /// 上游计数。
    upstreams: HashMap<String, usize>,
    /// 耗时分桶计数（<=50 / <=200 / <=1000 / >1000ms）。
    latency: [usize; 4],
    /// 分钟桶。
    buckets: BTreeMap<String, BucketAcc>,
}

impl Agg {
    /// 创建指定日期的空聚合。
    fn new(date: String) -> Self {
        Self {
            date,
            total: 0,
            unique_ips: HashSet::new(),
            not_found: 0,
            errors_4xx: 0,
            errors_5xx: 0,
            total_duration_ms: 0,
            ips: HashMap::new(),
            paths: HashMap::new(),
            statuses: HashMap::new(),
            sites: HashMap::new(),
            upstreams: HashMap::new(),
            latency: [0; 4],
            buckets: BTreeMap::new(),
        }
    }

    /// 累计一条事件。
    fn apply(&mut self, event: &AccessEvent) {
        self.total += 1;
        self.unique_ips.insert(event.ip.clone());
        *self.ips.entry(event.ip.clone()).or_default() += 1;
        *self.paths.entry(path_only(&event.path)).or_default() += 1;
        *self.statuses.entry(event.status.to_string()).or_default() += 1;
        *self.sites.entry(event.site.clone()).or_default() += 1;
        *self.upstreams.entry(event.upstream.clone()).or_default() += 1;
        self.total_duration_ms += event.duration_ms;
        self.latency[latency_bucket(event.duration_ms)] += 1;
        match event.status {
            404 => self.not_found += 1,
            400..=499 => self.errors_4xx += 1,
            500..=599 => self.errors_5xx += 1,
            _ => {}
        }
        if let Some(minute) = local_minute(&event.at) {
            let bucket = self.buckets.entry(minute).or_default();
            bucket.count += 1;
            bucket.duration_ms += event.duration_ms;
            if event.status >= 400 {
                bucket.errors += 1;
            }
            // 只保留最近 120 个分钟桶。
            while self.buckets.len() > 120 {
                if let Some(first) = self.buckets.keys().next().cloned() {
                    self.buckets.remove(&first);
                }
            }
        }
    }
}

/// 归档文件增量解析缓存（避免每次查询整文件重读）。
#[derive(Default)]
struct FileCache {
    /// 已读取到的字节偏移。
    read_len: u64,
    /// 已解析的事件。
    events: Vec<AccessEvent>,
}

/// 访问洞察存储（面板与代理共享）。
#[derive(Clone)]
pub struct TrafficStore {
    /// 内存环形缓冲（最新事件在尾部）。
    buffer: Arc<std::sync::Mutex<VecDeque<AccessEvent>>>,
    /// 可疑事件缓冲。
    suspicious: Arc<std::sync::Mutex<VecDeque<SuspiciousEvent>>>,
    /// 异步写入通道。
    sender: mpsc::UnboundedSender<WriteMessage>,
    /// 归档目录。
    dir: PathBuf,
    /// 可热更新限额。
    limits: Arc<TrafficLimits>,
    /// 事件序号生成器。
    seq: Arc<std::sync::atomic::AtomicU64>,
    /// 404 爆发检测器。
    burst: Arc<std::sync::Mutex<BurstDetector>>,
    /// 当天聚合统计。
    agg: Arc<std::sync::Mutex<Agg>>,
    /// 归档解析缓存。
    cache: Arc<std::sync::Mutex<HashMap<PathBuf, FileCache>>>,
    /// 状态库（仅写可疑事件审计）。
    state: StateStore,
}

/// 404 爆发检测器（按 IP 记录最近 404 时间）。
#[derive(Default)]
struct BurstDetector {
    /// IP -> 最近 404 时间戳列表（Unix 秒）。
    hits: HashMap<String, Vec<i64>>,
}

impl BurstDetector {
    /// 记录一次 404，返回是否在窗口内超过阈值。
    fn record(&mut self, ip: &str, now: i64, window: u64, threshold: usize) -> bool {
        let entry = self.hits.entry(ip.to_string()).or_default();
        entry.retain(|t| now - *t < window as i64);
        entry.push(now);
        entry.len() >= threshold
    }

    /// 清理过期记录（避免长期运行的内存增长）。
    fn prune(&mut self, now: i64, window: u64) {
        self.hits.retain(|_, times| {
            times.retain(|t| now - *t < window as i64);
            !times.is_empty()
        });
    }
}

impl TrafficStore {
    /// 创建存储并启动后台写入与清理任务。
    pub fn new(cfg: &ObservabilityConfig, data_dir: &str, state: StateStore) -> Result<Self> {
        let dir = Path::new(data_dir).join("traffic");
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("创建访问日志目录失败: {}", dir.display()))?;
        let limits = Arc::new(TrafficLimits::from_config(cfg));
        cleanup_dir(&dir, limits.retention_days.load(Ordering::Relaxed));
        let (sender, receiver) = mpsc::unbounded_channel();
        let writer_dir = dir.clone();
        let writer_limits = limits.clone();
        tokio::spawn(async move {
            write_loop(receiver, &writer_dir, &writer_limits).await;
        });
        // 定时清理过期归档（启动时已清理一次）。
        let clean_dir = dir.clone();
        let clean_limits = limits.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(3600));
            tick.tick().await;
            loop {
                tick.tick().await;
                cleanup_dir(
                    &clean_dir,
                    clean_limits.retention_days.load(Ordering::Relaxed),
                );
            }
        });
        let capacity = cfg.memory_events.max(100);
        let today_key = today();
        // 从当天归档预热内存缓冲与聚合统计（含轮转文件）。
        let mut all_today: Vec<AccessEvent> = Vec::new();
        for file in archive_files(&dir, "access", &today_key) {
            if let Ok(content) = std::fs::read_to_string(&file) {
                for line in content.lines() {
                    if let Ok(event) = serde_json::from_str::<AccessEvent>(line) {
                        all_today.push(event);
                    }
                }
            }
        }
        let buffer: VecDeque<AccessEvent> = all_today
            .iter()
            .rev()
            .take(capacity)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        let suspicious: VecDeque<SuspiciousEvent> =
            Self::load_events(&dir.join(today_file("suspicious")), capacity);
        let mut agg = Agg::new(today_key);
        for event in &all_today {
            agg.apply(event);
        }
        let max_seq = all_today
            .iter()
            .map(|e| e.seq)
            .chain(suspicious.iter().map(|e| e.seq))
            .max()
            .unwrap_or(0);
        Ok(Self {
            buffer: Arc::new(std::sync::Mutex::new(buffer)),
            suspicious: Arc::new(std::sync::Mutex::new(suspicious)),
            sender,
            dir,
            limits,
            seq: Arc::new(std::sync::atomic::AtomicU64::new(max_seq + 1)),
            burst: Arc::new(std::sync::Mutex::new(BurstDetector::default())),
            agg: Arc::new(std::sync::Mutex::new(agg)),
            cache: Arc::new(std::sync::Mutex::new(HashMap::new())),
            state,
        })
    }

    /// 配置保存后热更新限额。
    pub fn reconfigure(&self, cfg: &ObservabilityConfig) {
        self.limits.apply(cfg);
        let capacity = self.limits.capacity.load(Ordering::Relaxed);
        if let Ok(mut buf) = self.buffer.lock() {
            while buf.len() > capacity {
                buf.pop_front();
            }
        }
        cleanup_dir(
            &self.dir,
            self.limits.retention_days.load(Ordering::Relaxed),
        );
    }

    /// 记录一条访问事件，并按需生成可疑事件（非阻塞）。
    /// 返回本次命中的全部规则（含传入附加规则与 404 爆发），供调用方联动。
    pub fn record(&self, mut event: AccessEvent) -> Vec<String> {
        event.seq = self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut rules = event.rules.clone();
        for rule in classify(&event) {
            if !rules.contains(&rule) {
                rules.push(rule);
            }
        }
        event.rules = rules.clone();
        let capacity = self.limits.capacity.load(Ordering::Relaxed);
        // 写内存缓冲（仅保留最近 N 条）。
        if let Ok(mut buf) = self.buffer.lock() {
            while buf.len() >= capacity {
                buf.pop_front();
            }
            buf.push_back(event.clone());
        }
        // 异步归档，不阻塞请求路径。
        if self
            .sender
            .send(WriteMessage::Access(event.clone()))
            .is_err()
        {
            warn!("访问日志写入通道已关闭");
        }
        self.update_agg(&event);
        // 404 爆发检测。
        let now = unix_seconds();
        let window = self.limits.burst_window.load(Ordering::Relaxed);
        let threshold = self.limits.burst_threshold.load(Ordering::Relaxed);
        let burst = {
            let mut detector = self.burst.lock().unwrap_or_else(|e| e.into_inner());
            let hit = event.status == 404 && detector.record(&event.ip, now, window, threshold);
            detector.prune(now, window);
            hit
        };
        let mut all_rules = rules;
        if burst {
            all_rules.push("not_found_burst".to_string());
        }
        for rule in &all_rules {
            let detail = rule_detail(rule, &event, window, threshold);
            let suspicious = SuspiciousEvent {
                seq: self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                at: event.at.clone(),
                ip: event.ip.clone(),
                host: event.host.clone(),
                path: event.path.clone(),
                rule: rule.clone(),
                detail,
            };
            if let Ok(mut list) = self.suspicious.lock() {
                while list.len() >= capacity {
                    list.pop_front();
                }
                list.push_back(suspicious.clone());
            }
            if self
                .sender
                .send(WriteMessage::Suspicious(suspicious.clone()))
                .is_err()
            {
                warn!("可疑事件写入通道已关闭");
            }
            let _ = self.state.audit(
                "system",
                &format!("traffic.suspicious.{rule}"),
                &format!("{} {}", event.ip, event.path),
            );
        }
        all_rules
    }

    /// 将事件累计到当天聚合（跨天时自动重置）。
    fn update_agg(&self, event: &AccessEvent) {
        let date = today();
        let mut agg = self.agg.lock().unwrap_or_else(|e| e.into_inner());
        if agg.date != date {
            *agg = Agg::new(date);
        }
        agg.apply(event);
    }

    /// 读取增量访问事件（seq 大于 since）。
    pub fn stream(&self, since: u64, limit: usize) -> Vec<AccessEvent> {
        let buf = self.buffer.lock().unwrap_or_else(|e| e.into_inner());
        buf.iter()
            .filter(|e| e.seq > since)
            .rev()
            .take(limit.clamp(1, 500))
            .cloned()
            .collect()
    }

    /// 读取可疑事件（可选仅返回最新）。
    pub fn suspicious_events(&self, limit: usize) -> Vec<SuspiciousEvent> {
        let list = self.suspicious.lock().unwrap_or_else(|e| e.into_inner());
        list.iter()
            .rev()
            .take(limit.clamp(1, 500))
            .cloned()
            .collect()
    }

    /// 计算概览统计（基于当天聚合）。
    pub fn stats(&self) -> TrafficStats {
        let agg = self.agg.lock().unwrap_or_else(|e| e.into_inner());
        let memory = self.buffer.lock().unwrap_or_else(|e| e.into_inner()).len();
        let suspicious = self
            .suspicious
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        let avg_duration_ms = if agg.total == 0 {
            0
        } else {
            agg.total_duration_ms / agg.total as u64
        };
        let latency = vec![
            CountEntry {
                name: "≤50ms".to_string(),
                count: agg.latency[0],
            },
            CountEntry {
                name: "50-200ms".to_string(),
                count: agg.latency[1],
            },
            CountEntry {
                name: "200ms-1s".to_string(),
                count: agg.latency[2],
            },
            CountEntry {
                name: ">1s".to_string(),
                count: agg.latency[3],
            },
        ];
        // 以最近一小时为窗口补齐空分钟，便于前端画趋势。
        let mut buckets = Vec::new();
        for (minute, acc) in agg.buckets.iter() {
            buckets.push(TimeBucket {
                minute: minute.clone(),
                count: acc.count,
                errors: acc.errors,
                avg_ms: if acc.count == 0 {
                    0
                } else {
                    acc.duration_ms / acc.count as u64
                },
            });
        }
        TrafficStats {
            total: agg.total,
            memory,
            suspicious,
            unique_ips: agg.unique_ips.len(),
            not_found: agg.not_found,
            errors_4xx: agg.errors_4xx,
            errors_5xx: agg.errors_5xx,
            avg_duration_ms,
            top_ips: top_entries(&agg.ips, 10),
            top_paths: top_entries(&agg.paths, 10),
            statuses: top_entries(&agg.statuses, 20),
            sites: top_entries(&agg.sites, 10),
            upstreams: top_entries(&agg.upstreams, 10),
            latency,
            buckets,
            capture_body: false,
        }
    }

    /// 归档存储概览。
    pub fn storage(&self) -> TrafficStorage {
        let mut dates = BTreeSet::new();
        let mut files = 0usize;
        let mut bytes = 0u64;
        if let Ok(entries) = std::fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("jsonl") {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                files += 1;
                bytes += entry.metadata().map(|m| m.len()).unwrap_or(0);
                if let Some(date) = archive_date_of(name) {
                    dates.insert(date);
                }
            }
        }
        TrafficStorage {
            dates: dates.into_iter().rev().collect(),
            files,
            bytes,
            retention_days: self.limits.retention_days.load(Ordering::Relaxed),
            max_file_mb: self.limits.max_file_bytes.load(Ordering::Relaxed) / (1024 * 1024),
            memory_capacity: self.limits.capacity.load(Ordering::Relaxed),
        }
    }

    /// 清空当天与历史归档文件，返回删除数量。
    pub fn purge_archives(&self) -> usize {
        let mut removed = 0usize;
        if let Ok(entries) = std::fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                let is_archive = (name.starts_with("access-") || name.starts_with("suspicious-"))
                    && name.ends_with(".jsonl");
                if is_archive && std::fs::remove_file(&path).is_ok() {
                    removed += 1;
                }
            }
        }
        self.cache.lock().unwrap_or_else(|e| e.into_inner()).clear();
        removed
    }

    /// 查询归档历史（默认当天，返回分页信息）。
    pub fn query(&self, query: &TrafficQuery) -> Result<TrafficQueryResult> {
        let matched = self.filtered(query)?;
        let total = matched.len();
        let limit = query.limit.clamp(1, 500);
        let offset = query.offset;
        let items: Vec<AccessEvent> = matched.into_iter().skip(offset).take(limit).collect();
        let has_more = offset + items.len() < total;
        Ok(TrafficQueryResult {
            items,
            total,
            limit,
            offset,
            has_more,
        })
    }

    /// 按条件导出全部命中事件（最多 10000 条，避免响应过大）。
    pub fn query_export(&self, query: &TrafficQuery) -> Result<Vec<AccessEvent>> {
        let mut matched = self.filtered(query)?;
        matched.truncate(10_000);
        Ok(matched)
    }

    /// 按条件过滤归档事件（新到旧）。
    fn filtered(&self, query: &TrafficQuery) -> Result<Vec<AccessEvent>> {
        let date = if query.date.is_empty() {
            today()
        } else {
            query.date.clone()
        };
        if !valid_date(&date) {
            return Err(anyhow!("日期格式应为 YYYY-MM-DD"));
        }
        let files = archive_files(&self.dir, "access", &date);
        let mut matched = Vec::new();
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        for file in files.into_iter().rev() {
            let entry = cache.entry(file.clone()).or_default();
            refresh_cache(&file, entry);
            for event in entry.events.iter().rev() {
                if !query.ip.is_empty() && !event.ip.contains(&query.ip) {
                    continue;
                }
                if !query.host.is_empty() && !event.host.contains(&query.host) {
                    continue;
                }
                if !query.path.is_empty() && !event.path.contains(&query.path) {
                    continue;
                }
                if query.status.is_some_and(|s| s != event.status) {
                    continue;
                }
                if !query.site.is_empty() && !event.site.contains(&query.site) {
                    continue;
                }
                if !query.rule.is_empty() && !event.rules.iter().any(|r| r == &query.rule) {
                    continue;
                }
                matched.push(event.clone());
            }
        }
        Ok(matched)
    }

    /// 清空内存缓冲与计数（不删除磁盘归档）。
    pub fn clear(&self) {
        if let Ok(mut buf) = self.buffer.lock() {
            buf.clear();
        }
        if let Ok(mut list) = self.suspicious.lock() {
            list.clear();
        }
        let mut detector = self.burst.lock().unwrap_or_else(|e| e.into_inner());
        detector.hits.clear();
    }

    /// 从 JSONL 装载尾部记录。
    fn load_events<T: serde::de::DeserializeOwned>(path: &Path, capacity: usize) -> VecDeque<T> {
        let content = match std::fs::read_to_string(path) {
            Ok(v) => v,
            Err(_) => return VecDeque::new(),
        };
        content
            .lines()
            .filter_map(|line| serde_json::from_str::<T>(line).ok())
            .rev()
            .take(capacity)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect()
    }
}

/// 用新增字节增量刷新归档缓存。
fn refresh_cache(path: &Path, entry: &mut FileCache) {
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    if meta.len() < entry.read_len {
        entry.read_len = 0;
        entry.events.clear();
    }
    if meta.len() == entry.read_len {
        return;
    }
    let Ok(mut file) = std::fs::File::open(path) else {
        return;
    };
    if file.seek(SeekFrom::Start(entry.read_len)).is_err() {
        return;
    }
    let mut buf = Vec::new();
    if file.read_to_end(&mut buf).is_err() {
        return;
    }
    let text = String::from_utf8_lossy(&buf);
    for line in text.lines() {
        if let Ok(event) = serde_json::from_str::<AccessEvent>(line) {
            entry.events.push(event);
        }
    }
    entry.read_len = meta.len();
}

/// 后台批量写入循环（按条追加，退出时 flush）。
async fn write_loop(
    mut receiver: mpsc::UnboundedReceiver<WriteMessage>,
    dir: &Path,
    limits: &TrafficLimits,
) {
    let mut pending: Vec<String> = Vec::with_capacity(256);
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            message = receiver.recv() => {
                match message {
                    Some(WriteMessage::Access(event)) => {
                        if let Ok(line) = serde_json::to_string(&event) {
                            pending.push(line);
                        }
                    }
                    Some(WriteMessage::Suspicious(event)) => {
                        if let Ok(line) = serde_json::to_string(&event) {
                            pending.push(format!("SUSPICIOUS\t{line}"));
                        }
                    }
                    None => {
                        flush(dir, &mut pending, limits.max_file_bytes.load(Ordering::Relaxed));
                        break;
                    }
                }
                if pending.len() >= 200 {
                    flush(dir, &mut pending, limits.max_file_bytes.load(Ordering::Relaxed));
                }
            }
            _ = tick.tick() => flush(dir, &mut pending, limits.max_file_bytes.load(Ordering::Relaxed)),
        }
    }
}

/// 将缓冲行追加到当日归档文件（访问与可疑分文件）。
fn flush(dir: &Path, pending: &mut Vec<String>, max_bytes: u64) {
    if pending.is_empty() {
        return;
    }
    let access = dir.join(today_file("access"));
    let suspicious = dir.join(today_file("suspicious"));
    let mut access_lines = Vec::new();
    let mut suspicious_lines = Vec::new();
    for line in pending.drain(..) {
        if let Some(rest) = line.strip_prefix("SUSPICIOUS\t") {
            suspicious_lines.push(rest.to_string());
        } else {
            access_lines.push(line);
        }
    }
    append_lines(&access, &access_lines, max_bytes);
    append_lines(&suspicious, &suspicious_lines, max_bytes);
}

/// 追加行到文件，超出单文件上限时先轮转；失败只告警。
fn append_lines(path: &Path, lines: &[String], max_bytes: u64) {
    if lines.is_empty() {
        return;
    }
    if max_bytes > 0 {
        let over = std::fs::metadata(path)
            .map(|m| m.len() >= max_bytes)
            .unwrap_or(false);
        if over {
            let rotated = rotated_path(path);
            let _ = std::fs::rename(path, rotated);
        }
    }
    use std::io::Write;
    let result = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut file| {
            for line in lines {
                writeln!(file, "{line}")?;
            }
            Ok(())
        });
    if let Err(e) = result {
        warn!("访问日志归档失败 {}: {e}", path.display());
    }
}

/// 生成轮转文件名（原文件名去掉 .jsonl 后追加毫秒时间戳）。
fn rotated_path(path: &Path) -> PathBuf {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("archive");
    let suffix = OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000;
    path.with_file_name(format!("{stem}-{suffix}.jsonl"))
}

/// 列出指定日期某类归档文件（含轮转文件，按文件名排序）。
fn archive_files(dir: &Path, kind: &str, date: &str) -> Vec<PathBuf> {
    let prefix = format!("{kind}-{date}");
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                        return false;
                    };
                    name.starts_with(&prefix)
                        && name.ends_with(".jsonl")
                        && p.extension().and_then(|s| s.to_str()) == Some("jsonl")
                })
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    files
}

/// 清理超出保留期的归档文件。
fn cleanup_dir(dir: &Path, retention_days: u64) {
    let cutoff = OffsetDateTime::now_utc()
        .to_offset(local_offset())
        .date()
        .checked_sub(time::Duration::days(retention_days as i64))
        .map(|d| d.to_string())
        .unwrap_or_default();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !name.ends_with(".jsonl") {
            continue;
        }
        let Some(date) = archive_date_of(name) else {
            continue;
        };
        if date < cutoff {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// 从归档文件名提取日期（YYYY-MM-DD）。
fn archive_date_of(name: &str) -> Option<String> {
    let rest = name
        .strip_prefix("access-")
        .or_else(|| name.strip_prefix("suspicious-"))?;
    let date = rest.get(0..10)?;
    valid_date(date).then(|| date.to_string())
}

/// 校验日期字符串格式（YYYY-MM-DD）。
fn valid_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit())
}

/// 当天归档文件名。
fn today_file(kind: &str) -> String {
    format!("{kind}-{}.jsonl", today())
}

/// 本地时区偏移（UTC+8）。
fn local_offset() -> time::UtcOffset {
    time::UtcOffset::from_hms(8, 0, 0).unwrap_or(time::UtcOffset::UTC)
}

/// 当前本地日期（YYYY-MM-DD，按 UTC+8）。
fn today() -> String {
    OffsetDateTime::now_utc()
        .to_offset(local_offset())
        .date()
        .to_string()
}

/// 将 RFC3339 时间转换为本地分钟键（YYYY-MM-DDTHH:MM）。
fn local_minute(at: &str) -> Option<String> {
    let parsed = OffsetDateTime::parse(at, &time::format_description::well_known::Rfc3339).ok()?;
    let local = parsed.to_offset(local_offset());
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}",
        local.year(),
        local.month() as u8,
        local.day(),
        local.hour(),
        local.minute()
    ))
}

/// 当前 Unix 秒。
fn unix_seconds() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

/// 清理文本：去控制字符、截断字节长度。
pub fn sanitize(value: &str, max_bytes: usize) -> String {
    let cleaned: String = value.chars().filter(|c| !c.is_control()).collect();
    if cleaned.len() <= max_bytes {
        return cleaned;
    }
    let mut end = max_bytes;
    while end > 0 && !cleaned.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &cleaned[..end])
}

/// 提取路径（去掉查询串）。
fn path_only(path: &str) -> String {
    path.split('?').next().unwrap_or(path).to_string()
}

/// 耗时所属分桶下标。
fn latency_bucket(ms: u64) -> usize {
    match ms {
        0..=50 => 0,
        51..=200 => 1,
        201..=1000 => 2,
        _ => 3,
    }
}

/// 取计数最高的条目。
fn top_entries(counts: &HashMap<String, usize>, limit: usize) -> Vec<CountEntry> {
    let mut entries: Vec<CountEntry> = counts
        .iter()
        .map(|(name, count)| CountEntry {
            name: name.clone(),
            count: *count,
        })
        .collect();
    entries.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    entries.truncate(limit);
    entries
}

/// 轻量 URL 百分号解码（仅将 %XX 转为对应字节，供规则匹配使用）。
fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_value(bytes[i + 1]), hex_value(bytes[i + 2]))
        {
            out.push(hi * 16 + lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 十六进制字符转数值。
fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// 根据访问事件识别可疑规则（纯函数，便于单测）。
pub fn classify(event: &AccessEvent) -> Vec<String> {
    let target = percent_decode(&event.path).to_ascii_lowercase();
    let mut rules = Vec::new();
    if SCAN_PATHS.iter().any(|p| target.contains(p)) {
        rules.push("scan_path".to_string());
    }
    if target.contains("../") || target.contains("..%2f") || target.contains("%2e%2e%2f") {
        rules.push("traversal".to_string());
    }
    if SQLI_MARKERS.iter().any(|m| target.contains(m)) {
        rules.push("sqli".to_string());
    }
    if XSS_MARKERS.iter().any(|m| target.contains(m)) {
        rules.push("xss".to_string());
    }
    rules
}

/// 规则命中事实描述。
fn rule_detail(rule: &str, event: &AccessEvent, window: u64, threshold: usize) -> String {
    match rule {
        "scan_path" => format!("请求路径命中常见探测路径: {}", sanitize(&event.path, 200)),
        "traversal" => format!("请求路径包含目录遍历特征: {}", sanitize(&event.path, 200)),
        "sqli" => format!("请求参数包含 SQL 语句特征: {}", sanitize(&event.path, 200)),
        "xss" => format!("请求参数包含脚本注入特征: {}", sanitize(&event.path, 200)),
        "not_found_burst" => format!(
            "同一 IP 在 {window} 秒内产生不少于 {threshold} 次 404；本次路径 {}",
            sanitize(&event.path, 200)
        ),
        _ => String::new(),
    }
}

/// 常见探测路径特征。
const SCAN_PATHS: &[&str] = &[
    "/.env",
    "/wp-login.php",
    "/wp-admin",
    "/phpmyadmin",
    "/xmlrpc.php",
    "/.git/",
    "/actuator/",
    "/admin.php",
];

/// SQL 注入常见特征。
const SQLI_MARKERS: &[&str] = &["' or 1=1", "union select", "sleep(", "'--", "or '1'='1"];

/// XSS 常见特征。
const XSS_MARKERS: &[&str] = &["<script", "onerror=", "<img src=x", "javascript:"];

#[cfg(test)]
mod tests {
    use super::*;

    /// 构造测试事件。
    fn event(path: &str) -> AccessEvent {
        AccessEvent {
            seq: 1,
            at: String::new(),
            ip: "1.2.3.4".to_string(),
            via: String::new(),
            host: "demo.test".to_string(),
            method: "GET".to_string(),
            path: path.to_string(),
            status: 200,
            duration_ms: 10,
            site: "demo".to_string(),
            upstream: "-".to_string(),
            ua: String::new(),
            tls: false,
            rules: Vec::new(),
        }
    }

    #[test]
    fn classify_detects_scan_path() {
        let rules = classify(&event("/.env"));
        assert!(rules.contains(&"scan_path".to_string()));
    }

    #[test]
    fn classify_detects_traversal() {
        let rules = classify(&event("/../../etc/passwd"));
        assert!(rules.contains(&"traversal".to_string()));
    }

    #[test]
    fn classify_detects_sqli() {
        let rules = classify(&event("/?id=1%27%20or%201=1"));
        assert!(rules.contains(&"sqli".to_string()));
    }

    #[test]
    fn classify_detects_xss() {
        let rules = classify(&event("/?q=%3Cscript%3Ealert(1)%3C/script%3E"));
        assert!(rules.contains(&"xss".to_string()));
    }

    #[test]
    fn classify_ignores_normal_path() {
        assert!(classify(&event("/api/posts?page=2")).is_empty());
    }

    #[test]
    fn sanitize_removes_control_chars_and_truncates() {
        let value = format!("abc\u{0007}def{}", "x".repeat(100));
        let cleaned = sanitize(&value, 10);
        assert!(!cleaned.contains('\u{0007}'));
        assert!(cleaned.ends_with('…'));
    }

    #[test]
    fn burst_detector_counts_window() {
        let mut detector = BurstDetector::default();
        assert!(!detector.record("1.2.3.4", 100, 60, 3));
        detector.record("1.2.3.4", 110, 60, 3);
        assert!(detector.record("1.2.3.4", 120, 60, 3));
    }

    #[test]
    fn validates_date_and_archive_name() {
        assert!(valid_date("2026-12-17"));
        assert!(!valid_date("../../etc"));
        assert_eq!(
            archive_date_of("access-2026-12-17-1700000000.jsonl").as_deref(),
            Some("2026-12-17")
        );
        assert_eq!(
            archive_date_of("suspicious-2026-12-17.jsonl").as_deref(),
            Some("2026-12-17")
        );
    }
}
