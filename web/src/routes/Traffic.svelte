<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import {
    Activity,
    RefreshCw,
    Trash2,
    ShieldAlert,
    Globe2,
    Pause,
    Play,
    Download,
    Clock,
  } from "lucide-svelte";
  import {
    api,
    type AccessEvent,
    type SuspiciousEvent,
    type TimeBucket,
    type TrafficQueryResult,
    type TrafficStats,
    type TrafficStorage,
  } from "../lib/api";

  /** 实时流轮询间隔（毫秒）。 */
  const POLL_MS = 2000;
  /** 历史查询每页条数。 */
  const PAGE_SIZE = 100;

  /** 临时封禁记录。 */
  interface IpBanRecord {
    ip: string;
    reason: string;
    created_at: string;
    expires_at: string;
  }

  /** IP 访问控制视图。 */
  interface IpSecurityView {
    whitelist: string[];
    blacklist: string[];
    auto_ban_secs: number;
    bans: IpBanRecord[];
  }

  /** 常用状态码筛选项。 */
  const STATUS_OPTIONS = ["200", "204", "301", "302", "304", "400", "401", "403", "404", "429", "500", "502", "503", "504"];

  /** 可疑规则筛选项（与后端规则名一致）。 */
  const RULE_OPTIONS = [
    { value: "scan_path", label: "探测路径" },
    { value: "traversal", label: "目录遍历" },
    { value: "sqli", label: "SQL 特征" },
    { value: "xss", label: "脚本特征" },
    { value: "not_found_burst", label: "404 密集" },
  ];

  let stats = $state<TrafficStats | null>(null);
  let storage = $state<TrafficStorage | null>(null);
  let stream = $state<AccessEvent[]>([]);
  let suspicious = $state<SuspiciousEvent[]>([]);
  let history = $state<AccessEvent[]>([]);
  let historyTotal = $state(0);
  let historyOffset = $state(0);
  let historyLoading = $state(false);
  let lastSeq = $state(0);
  let error = $state<string | null>(null);
  let loading = $state(true);
  let pollFailed = $state(false);
  let paused = $state(false);
  let filterStream = $state("");
  let expandedSeq = $state<number | null>(null);
  let suspiciousView = $state<"raw" | "grouped">("raw");

  // IP 访问控制
  let security = $state<IpSecurityView | null>(null);
  let ipWhitelist = $state("");
  let ipBlacklist = $state("");
  let autoBanSecs = $state(0);
  let banIp = $state("");
  let banSecs = $state(3600);
  let banReason = $state("");
  let ipBusy = $state(false);
  let ipNotice = $state<string | null>(null);
  let ipError = $state<string | null>(null);

  // 历史筛选条件
  let filterDate = $state(localToday());
  let filterIp = $state("");
  let filterPath = $state("");
  let filterHost = $state("");
  let filterSite = $state("");
  let filterStatus = $state("");
  let filterRule = $state("");

  let timer: ReturnType<typeof setInterval> | undefined;

  /** 本地日期（YYYY-MM-DD，按浏览器时区）。 */
  function localToday(): string {
    const now = new Date();
    const pad = (n: number) => String(n).padStart(2, "0");
    return `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}`;
  }

  /** 拉取概览与可疑事件（轮询与手动刷新共用）。 */
  async function refresh(): Promise<void> {
    try {
      const [s, ev] = await Promise.all([
        api.get<TrafficStats>("/traffic/stats"),
        api.get<{ items: SuspiciousEvent[] }>("/traffic/events?limit=200"),
      ]);
      stats = s;
      suspicious = ev.items;
      error = null;
    } catch (e) {
      error = e instanceof Error ? e.message : "读取访问数据失败";
    } finally {
      loading = false;
    }
  }

  /** 读取归档存储概览（日期列表、占用、清理配置）。 */
  async function loadStorage(): Promise<void> {
    try {
      storage = await api.get<TrafficStorage>("/traffic/storage");
    } catch {
      /* 存储概览失败不阻断主视图 */
    }
  }

  /** 拉取增量访问流（只取上次序号之后的新事件）。 */
  async function poll(): Promise<void> {
    if (paused) return;
    try {
      const data = await api.get<{ items: AccessEvent[] }>(
        `/traffic/stream?since=${lastSeq}&limit=200`,
      );
      pollFailed = false;
      if (data.items.length > 0) {
        lastSeq = Math.max(lastSeq, ...data.items.map((item) => item.seq));
        stream = [...data.items.reverse(), ...stream].slice(0, 200);
      }
    } catch {
      // 轮询失败提示但不打断当前视图。
      pollFailed = true;
    }
  }

  /** 构造当前历史筛选参数。 */
  function historyParams(): URLSearchParams {
    const params = new URLSearchParams();
    if (filterDate) params.set("date", filterDate);
    if (filterIp) params.set("ip", filterIp);
    if (filterPath) params.set("path", filterPath);
    if (filterHost) params.set("host", filterHost);
    if (filterSite) params.set("site", filterSite);
    if (filterStatus) params.set("status", filterStatus);
    if (filterRule) params.set("rule", filterRule);
    return params;
  }

  /** 按当前筛选与偏移查询归档历史。 */
  async function queryHistory(offset = 0): Promise<void> {
    const params = historyParams();
    params.set("limit", String(PAGE_SIZE));
    params.set("offset", String(offset));
    historyLoading = true;
    try {
      const data = await api.get<TrafficQueryResult>(`/traffic/query?${params}`);
      history = data.items;
      historyTotal = data.total;
      historyOffset = data.offset;
      error = null;
    } catch (e) {
      error = e instanceof Error ? e.message : "查询访问历史失败";
    } finally {
      historyLoading = false;
    }
  }

  /** 读取 IP 访问控制现状。 */
  async function loadSecurity(): Promise<void> {
    try {
      const data = await api.get<IpSecurityView>("/security/ip");
      security = data;
      ipWhitelist = data.whitelist.join("\n");
      ipBlacklist = data.blacklist.join("\n");
      autoBanSecs = data.auto_ban_secs;
    } catch (e) {
      ipError = e instanceof Error ? e.message : "读取 IP 规则失败";
    }
  }

  /** 保存白名单/黑名单/自动封禁配置。 */
  async function saveIpRules(): Promise<void> {
    ipBusy = true;
    ipNotice = null;
    ipError = null;
    try {
      const lines = (text: string) => text.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      const data = await api.post<IpSecurityView>("/security/ip/rules", {
        whitelist: lines(ipWhitelist),
        blacklist: lines(ipBlacklist),
        auto_ban_secs: Number(autoBanSecs) || 0,
      });
      security = data;
      ipNotice = "规则已保存并生效";
      await refresh();
    } catch (e) {
      ipError = e instanceof Error ? e.message : "保存失败";
    } finally {
      ipBusy = false;
    }
  }

  /** 新增临时封禁。 */
  async function banIpNow(ip: string, secs: number, reason: string): Promise<void> {
    ipNotice = null;
    ipError = null;
    try {
      const data = await api.post<IpSecurityView>("/security/ip/bans", { ip, secs, reason });
      security = data;
      ipNotice = `已封禁 ${ip}`;
    } catch (e) {
      ipError = e instanceof Error ? e.message : "封禁失败";
    }
  }

  /** 提交手动封禁表单。 */
  async function submitBan(): Promise<void> {
    if (!banIp.trim()) {
      ipError = "请输入要封禁的 IP";
      return;
    }
    await banIpNow(banIp.trim(), Number(banSecs), banReason.trim() || "面板手动封禁");
    banIp = "";
    banReason = "";
  }

  /** 解除临时封禁。 */
  async function unbanIp(ip: string): Promise<void> {
    ipNotice = null;
    ipError = null;
    try {
      const data = await api.del<IpSecurityView>(`/security/ip/bans/${encodeURIComponent(ip)}`);
      security = data;
      ipNotice = `已解除封禁 ${ip}`;
    } catch (e) {
      ipError = e instanceof Error ? e.message : "解除失败";
    }
  }

  /** 清空内存缓冲（保留磁盘归档）。 */
  async function clearMemory(): Promise<void> {
    if (!confirm("清空当前内存中的访问记录？磁盘归档不会被删除。")) return;
    try {
      await api.post("/traffic/clear");
      stream = [];
      lastSeq = 0;
      expandedSeq = null;
      await refresh();
    } catch (e) {
      error = e instanceof Error ? e.message : "清空失败";
    }
  }

  /** 删除磁盘归档文件（不可恢复）。 */
  async function clearArchives(): Promise<void> {
    if (!confirm("删除全部访问日志归档文件？该操作不可恢复。")) return;
    try {
      await api.post("/traffic/clear-archive");
      await loadStorage();
      await queryHistory(0);
    } catch (e) {
      error = e instanceof Error ? e.message : "清理归档失败";
    }
  }

  /** 按 IP 联动历史查询。 */
  function drillIp(ip: string): void {
    filterIp = ip;
    filterDate = localToday();
    void queryHistory(0);
  }

  /** 切换暂停：恢复时立即补拉增量。 */
  function togglePause(): void {
    paused = !paused;
    if (!paused) void poll();
  }

  /** 导出当前筛选结果为指定格式。 */
  function exportUrl(format: "csv" | "json"): string {
    const params = historyParams();
    params.set("format", format);
    return `/api/traffic/export?${params}`;
  }

  /** 状态徽标样式（按语义分色）。 */
  function statusBadge(status: number): string {
    if (status >= 500) return "badge-bad";
    if (status >= 400) return "badge-warn";
    if (status >= 300) return "badge-neutral";
    return "badge-ok";
  }

  /** 规则徽标文案（直接展示客观规则名）。 */
  function ruleBadge(rule: string): string {
    switch (rule) {
      case "scan_path":
        return "探测路径";
      case "traversal":
        return "目录遍历";
      case "sqli":
        return "SQL 特征";
      case "xss":
        return "脚本特征";
      case "not_found_burst":
        return "404 密集";
      case "ip_blocked":
        return "IP 封禁";
      default:
        return rule;
    }
  }

  /** 本地短时间（到秒）。 */
  function timeText(value: string): string {
    const d = new Date(value);
    return Number.isNaN(d.getTime()) ? "-" : d.toLocaleTimeString();
  }

  /** 本地日期时间（月-日 时:分:秒）。 */
  function dateTimeText(value: string): string {
    const d = new Date(value);
    if (Number.isNaN(d.getTime())) return "-";
    return d.toLocaleString(undefined, {
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  }

  /** 字节数转可读文本。 */
  function bytesText(bytes: number): string {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
  }

  /** 百分比文本（分母为 0 时返回 0%）。 */
  function pct(part: number, total: number): string {
    return total === 0 ? "0%" : `${((part / total) * 100).toFixed(1)}%`;
  }

  /** 来源分布最大值（用于条形长度归一化）。 */
  const maxIpCount = $derived(
    Math.max(1, ...(stats?.top_ips.map((item) => item.count) ?? [1])),
  );

  /** 热门路径最大值。 */
  const maxPathCount = $derived(
    Math.max(1, ...(stats?.top_paths.map((item) => item.count) ?? [1])),
  );

  /** 当天错误总数（4xx + 5xx）。 */
  const errorCount = $derived((stats?.errors_4xx ?? 0) + (stats?.errors_5xx ?? 0));

  /** 实时流按关键字过滤（IP/路径/主机/方法/站点）。 */
  const visibleStream = $derived.by(() => {
    const keyword = filterStream.trim().toLowerCase();
    if (!keyword) return stream;
    return stream.filter((item) =>
      [item.ip, item.path, item.host, item.method, item.site]
        .join(" ")
        .toLowerCase()
        .includes(keyword),
    );
  });

  /** 可疑事件按 IP 聚合（次数、最近时间、命中规则、最近路径）。 */
  const suspiciousGroups = $derived.by(() => {
    const map = new Map<
      string,
      { ip: string; count: number; lastAt: string; lastPath: string; rules: Set<string> }
    >();
    for (const item of suspicious) {
      const hit = map.get(item.ip) ?? {
        ip: item.ip,
        count: 0,
        lastAt: item.at,
        lastPath: item.path,
        rules: new Set<string>(),
      };
      hit.count += 1;
      hit.rules.add(item.rule);
      if (item.at > hit.lastAt) {
        hit.lastAt = item.at;
        hit.lastPath = item.path;
      }
      map.set(item.ip, hit);
    }
    return [...map.values()]
      .map((g) => ({ ...g, ruleList: [...g.rules] }))
      .sort((a, b) => b.count - a.count);
  });

  /** 趋势图数据（最近 60 个分钟桶）。 */
  const buckets = $derived<TimeBucket[]>(stats?.buckets.slice(-60) ?? []);
  const maxBucket = $derived(Math.max(1, ...buckets.map((b) => b.count)));

  /** 趋势图柱宽与间距（viewBox 600x96）。 */
  const trendBars = $derived.by(() => {
    if (buckets.length === 0) return [];
    const slot = 600 / buckets.length;
    const width = Math.max(1, slot - 2);
    return buckets.map((b, i) => ({
      ...b,
      x: i * slot,
      width,
      height: Math.max(1, (b.count / maxBucket) * 80),
      errorHeight: b.errors > 0 ? Math.max(1, (b.errors / maxBucket) * 80) : 0,
    }));
  });

  onMount(() => {
    void refresh();
    void loadStorage();
    void loadSecurity();
    void poll();
    void queryHistory(0);
    timer = setInterval(() => {
      void poll();
      void refresh();
    }, POLL_MS);
  });

  onDestroy(() => {
    if (timer !== undefined) clearInterval(timer);
  });
</script>

<div class="space-y-4">
  {#if error}
    <div class="card p-4 text-[13px] text-[var(--bad)]">{error}</div>
  {/if}
  {#if pollFailed}
    <div class="card p-3 text-xs text-[var(--warn)]">实时刷新中断，正在重试…</div>
  {/if}

  <section class="grid grid-cols-2 gap-4 lg:grid-cols-4">
    <div class="card p-4">
      <div class="muted text-xs">今日请求</div>
      <div class="num mt-1">{stats?.total ?? "—"}</div>
      <div class="muted mt-1 text-xs">
        内存 {stats?.memory ?? 0}/{storage?.memory_capacity ?? "—"} · 均值 {stats?.avg_duration_ms ?? 0}ms
      </div>
    </div>
    <div class="card p-4">
      <div class="muted text-xs">独立 IP</div>
      <div class="num mt-1">{stats?.unique_ips ?? "—"}</div>
      <div class="muted mt-1 text-xs">当天累计</div>
    </div>
    <div class="card p-4">
      <div class="muted text-xs">错误率（4xx/5xx）</div>
      <div class="num mt-1 text-[var(--warn)]">{stats ? pct(errorCount, stats.total) : "—"}</div>
      <div class="muted mt-1 text-xs">
        4xx {stats?.errors_4xx ?? 0} · 5xx {stats?.errors_5xx ?? 0} · 404 {stats?.not_found ?? 0}
      </div>
    </div>
    <div class="card p-4">
      <div class="muted text-xs">可疑事件</div>
      <div class="num mt-1 text-[var(--bad)]">{stats?.suspicious ?? "—"}</div>
      <div class="muted mt-1 text-xs">内存中最近记录</div>
    </div>
  </section>

  <section class="card overflow-hidden">
    <div class="card-head">
      <div class="flex items-center gap-2">
        <Clock size={16} />
        <span>请求趋势</span>
        <span class="muted text-xs">最近 {buckets.length} 分钟</span>
      </div>
      <div class="muted flex items-center gap-3 text-xs">
        <span class="flex items-center gap-1">
          <span class="inline-block h-2 w-2 rounded-sm bg-[var(--primary)]"></span>请求
        </span>
        <span class="flex items-center gap-1">
          <span class="inline-block h-2 w-2 rounded-sm bg-[var(--bad)]"></span>错误
        </span>
        <span class="num">峰值 {maxBucket}</span>
      </div>
    </div>
    <div class="p-4">
      {#if trendBars.length === 0}
        <div class="muted py-8 text-center text-xs">暂无趋势数据</div>
      {:else}
        <svg viewBox="0 0 600 96" preserveAspectRatio="none" class="h-28 w-full" role="img" aria-label="请求趋势">
          {#each trendBars as bar (bar.minute)}
            <rect x={bar.x} y={96 - bar.height} width={bar.width} height={bar.height} rx="1" fill="var(--primary)">
              <title>{bar.minute.slice(11)} · {bar.count} 次 · 错误 {bar.errors} · 均值 {bar.avg_ms}ms</title>
            </rect>
            {#if bar.errorHeight > 0}
              <rect x={bar.x} y={96 - bar.errorHeight} width={bar.width} height={bar.errorHeight} rx="1" fill="var(--bad)">
                <title>{bar.minute.slice(11)} · 错误 {bar.errors}</title>
              </rect>
            {/if}
          {/each}
        </svg>
        <div class="muted mt-1 flex justify-between text-[11px]">
          <span>{buckets[0]?.minute.slice(11) ?? ""}</span>
          <span>{buckets[buckets.length - 1]?.minute.slice(11) ?? ""}</span>
        </div>
      {/if}
    </div>
  </section>

  <section class="grid gap-4 lg:grid-cols-[minmax(0,1fr)_340px]">
    <div class="card overflow-hidden">
      <div class="card-head">
        <div class="flex items-center gap-2">
          <Activity size={16} />
          <span>实时访问</span>
          <span class="badge badge-neutral">{visibleStream.length}</span>
        </div>
        <div class="flex items-center gap-2">
          <input
            class="field h-8 w-36 text-xs"
            placeholder="筛选 IP / 路径"
            bind:value={filterStream}
          />
          <button class="btn btn-ghost btn-sm" type="button" onclick={togglePause}>
            {#if paused}<Play size={14} />继续{:else}<Pause size={14} />暂停{/if}
          </button>
          <button class="btn btn-ghost btn-sm" type="button" onclick={() => void clearMemory()}>
            <Trash2 size={14} />
            清空
          </button>
        </div>
      </div>
      <div class="max-h-[460px] overflow-auto">
        <table class="table">
          <thead>
            <tr>
              <th>时间</th>
              <th>来源 IP</th>
              <th>请求</th>
              <th>状态</th>
              <th>耗时</th>
              <th>标记</th>
            </tr>
          </thead>
          <tbody>
            {#each visibleStream as item (item.seq)}
              <tr
                class="cursor-pointer"
                onclick={() => (expandedSeq = expandedSeq === item.seq ? null : item.seq)}
              >
                <td class="muted whitespace-nowrap">{timeText(item.at)}</td>
                <td class="font-medium whitespace-nowrap">{item.ip}</td>
                <td class="max-w-80 truncate" title={item.path}>
                  <span class="font-medium">{item.method}</span>
                  {item.path}
                </td>
                <td><span class="badge {statusBadge(item.status)}">{item.status}</span></td>
                <td class="muted whitespace-nowrap">{item.duration_ms}ms</td>
                <td>
                  {#each item.rules as rule}
                    <span class="badge badge-bad">{ruleBadge(rule)}</span>
                  {/each}
                  {#if item.rules.length === 0}
                    <span class="muted text-xs">—</span>
                  {/if}
                </td>
              </tr>
              {#if expandedSeq === item.seq}
                <tr>
                  <td colspan="6" class="bg-[var(--surface-2)] text-xs">
                    <div class="grid gap-2 py-1 sm:grid-cols-2">
                      <div><span class="muted">Host：</span>{item.host || "-"}</div>
                      <div><span class="muted">站点：</span>{item.site}</div>
                      <div><span class="muted">上游：</span>{item.upstream}</div>
                      <div><span class="muted">TLS：</span>{item.tls ? "是" : "否"}</div>
                      <div class="truncate" title={item.via}><span class="muted">XFF 附注：</span>{item.via || "-"}</div>
                      <div class="truncate" title={item.ua}><span class="muted">UA：</span>{item.ua || "-"}</div>
                      <div class="sm:col-span-2 break-all"><span class="muted">完整路径：</span>{item.path}</div>
                    </div>
                  </td>
                </tr>
              {/if}
            {:else}
              <tr>
                <td class="muted py-8 text-center" colspan="6">
                  {loading ? "加载中" : "暂无实时访问，向站点发一个请求试试"}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </div>

    <div class="card overflow-hidden">
      <div class="card-head">
        <div class="flex items-center gap-2">
          <Globe2 size={16} />
          <span>分布概览</span>
        </div>
        <span class="muted text-xs">当天</span>
      </div>
      <div class="max-h-[460px] space-y-5 overflow-auto p-4">
        <div>
          <div class="muted mb-2 text-xs">来源 IP Top 10</div>
          <div class="space-y-2.5">
            {#each stats?.top_ips ?? [] as item (item.name)}
              <button
                type="button"
                class="block w-full text-left"
                onclick={() => drillIp(item.name)}
                title="查看该 IP 的历史请求"
              >
                <div class="flex items-center justify-between gap-2 text-xs">
                  <span class="muted truncate font-mono">{item.name}</span>
                  <span class="num text-xs">{item.count}</span>
                </div>
                <div class="mt-1 h-1.5 w-full rounded bg-[var(--surface-2)]">
                  <div
                    class="h-1.5 rounded bg-[var(--primary)]"
                    style={`width:${Math.max(2, (item.count / maxIpCount) * 100)}%`}
                  ></div>
                </div>
              </button>
            {:else}
              <div class="muted py-3 text-center text-xs">暂无来源数据</div>
            {/each}
          </div>
        </div>

        <div>
          <div class="muted mb-2 text-xs">热门路径 Top 10</div>
          <div class="space-y-2.5">
            {#each stats?.top_paths ?? [] as item (item.name)}
              <button
                type="button"
                class="block w-full text-left"
                onclick={() => {
                  filterPath = item.name;
                  filterDate = localToday();
                  void queryHistory(0);
                }}
                title="查看该路径的历史请求"
              >
                <div class="flex items-center justify-between gap-2 text-xs">
                  <span class="muted truncate font-mono">{item.name}</span>
                  <span class="num text-xs">{item.count}</span>
                </div>
                <div class="mt-1 h-1.5 w-full rounded bg-[var(--surface-2)]">
                  <div
                    class="h-1.5 rounded bg-[var(--primary)]"
                    style={`width:${Math.max(2, (item.count / maxPathCount) * 100)}%`}
                  ></div>
                </div>
              </button>
            {:else}
              <div class="muted py-3 text-center text-xs">暂无路径数据</div>
            {/each}
          </div>
        </div>

        <div>
          <div class="muted mb-2 text-xs">状态分布</div>
          <div class="flex flex-wrap gap-1.5">
            {#each stats?.statuses ?? [] as item (item.name)}
              <span class="badge {statusBadge(Number(item.name))}">{item.name} · {item.count}</span>
            {:else}
              <span class="muted text-xs">暂无状态数据</span>
            {/each}
          </div>
        </div>

        <div>
          <div class="muted mb-2 text-xs">耗时分布</div>
          <div class="space-y-1.5">
            {#each stats?.latency ?? [] as item (item.name)}
              <div class="flex items-center justify-between gap-2 text-xs">
                <span class="muted">{item.name}</span>
                <span class="num">{item.count}</span>
              </div>
            {/each}
          </div>
        </div>
      </div>
    </div>
  </section>

  <section class="card overflow-hidden">
    <div class="card-head">
      <div class="flex items-center gap-2">
        <ShieldAlert size={16} />
        <span>可疑事件</span>
        <span class="badge badge-bad">{suspicious.length}</span>
      </div>
      <div class="flex items-center gap-2">
        <div class="flex rounded border border-[var(--line)] text-xs">
          <button
            class="px-2 py-1 {suspiciousView === 'raw' ? 'bg-[var(--surface-2)]' : 'muted'}"
            type="button"
            onclick={() => (suspiciousView = "raw")}
          >明细</button>
          <button
            class="px-2 py-1 {suspiciousView === 'grouped' ? 'bg-[var(--surface-2)]' : 'muted'}"
            type="button"
            onclick={() => (suspiciousView = "grouped")}
          >按 IP</button>
        </div>
        <button class="btn btn-ghost btn-sm" type="button" onclick={() => void refresh()}>
          <RefreshCw size={14} />
          刷新
        </button>
      </div>
    </div>
    <div class="max-h-[340px] overflow-auto">
      {#if suspiciousView === "grouped"}
        <table class="table">
          <thead>
            <tr>
              <th>来源 IP</th>
              <th>命中次数</th>
              <th>规则</th>
              <th>最近请求</th>
              <th>最近时间</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {#each suspiciousGroups as item (item.ip)}
              <tr>
                <td class="font-medium whitespace-nowrap">{item.ip}</td>
                <td class="num">{item.count}</td>
                <td>
                  {#each item.ruleList as rule}
                    <span class="badge badge-warn">{ruleBadge(rule)}</span>
                  {/each}
                </td>
                <td class="max-w-80 truncate" title={item.lastPath}>{item.lastPath}</td>
                <td class="muted whitespace-nowrap">{dateTimeText(item.lastAt)}</td>
                <td class="text-right whitespace-nowrap">
                  <button class="btn btn-ghost btn-sm" type="button" onclick={() => drillIp(item.ip)}>
                    历史
                  </button>
                  <button
                    class="btn btn-ghost btn-sm"
                    type="button"
                    onclick={() => void banIpNow(item.ip, 3600, "可疑规则命中封禁")}
                  >封禁 1h</button>
                </td>
              </tr>
            {:else}
              <tr>
                <td class="muted py-8 text-center" colspan="6">未发现规则命中</td>
              </tr>
            {/each}
          </tbody>
        </table>
      {:else}
        <table class="table">
          <thead>
            <tr>
              <th>时间</th>
              <th>来源 IP</th>
              <th>规则</th>
              <th>请求路径</th>
              <th>事实</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {#each suspicious as item (item.seq)}
              <tr>
                <td class="muted whitespace-nowrap">{timeText(item.at)}</td>
                <td class="font-medium whitespace-nowrap">{item.ip}</td>
                <td><span class="badge badge-warn">{ruleBadge(item.rule)}</span></td>
                <td class="max-w-80 truncate" title={item.path}>{item.path}</td>
                <td class="muted max-w-96 truncate" title={item.detail}>{item.detail}</td>
                <td class="text-right whitespace-nowrap">
                  <button class="btn btn-ghost btn-sm" type="button" onclick={() => drillIp(item.ip)}>
                    历史
                  </button>
                  <button
                    class="btn btn-ghost btn-sm"
                    type="button"
                    onclick={() => void banIpNow(item.ip, 3600, `可疑规则命中：${item.rule}`)}
                  >封禁 1h</button>
                </td>
              </tr>
            {:else}
              <tr>
                <td class="muted py-8 text-center" colspan="6">未发现规则命中</td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}
    </div>
  </section>

  <section class="card overflow-hidden">
    <div class="card-head">
      <div class="flex items-center gap-2">
        <ShieldAlert size={16} />
        <span>IP 访问管理</span>
        <span class="badge badge-neutral">{security?.bans.length ?? 0} 个临时封禁</span>
      </div>
      <button class="btn btn-ghost btn-sm" type="button" onclick={() => void loadSecurity()}>
        <RefreshCw size={14} />
        刷新
      </button>
    </div>
    <div class="grid gap-5 p-4 lg:grid-cols-2">
      <div class="space-y-3">
        <label class="block">
          <span class="label">白名单（每行一个 IP 或 CIDR，优先于黑名单与封禁）</span>
          <textarea class="field h-24 font-mono text-xs" bind:value={ipWhitelist} placeholder="127.0.0.1&#10;192.168.1.0/24"></textarea>
        </label>
        <label class="block">
          <span class="label">黑名单（每行一个 IP 或 CIDR）</span>
          <textarea class="field h-24 font-mono text-xs" bind:value={ipBlacklist} placeholder="203.0.113.5&#10;198.51.100.0/24"></textarea>
        </label>
        <label class="block">
          <span class="label">命中可疑规则后自动封禁（秒，0 表示关闭）</span>
          <input class="field w-40" type="number" min="0" bind:value={autoBanSecs} />
        </label>
        <button class="btn" type="button" disabled={ipBusy} onclick={() => void saveIpRules()}>
          {ipBusy ? "保存中" : "保存规则"}
        </button>
      </div>
      <div class="space-y-3">
        <div class="text-xs font-medium">手动封禁</div>
        <div class="flex flex-wrap gap-2">
          <input class="field w-36" placeholder="IP" bind:value={banIp} />
          <select class="field w-28" bind:value={banSecs}>
            <option value={600}>10 分钟</option>
            <option value={3600}>1 小时</option>
            <option value={86400}>1 天</option>
            <option value={0}>永久</option>
          </select>
          <input class="field w-40" placeholder="原因（可选）" bind:value={banReason} />
          <button class="btn" type="button" onclick={() => void submitBan()}>封禁</button>
        </div>
        <div class="max-h-48 overflow-auto border border-[var(--line)] rounded">
          <table class="table">
            <thead>
              <tr>
                <th>IP</th>
                <th>原因</th>
                <th>到期</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {#each security?.bans ?? [] as item (item.ip)}
                <tr>
                  <td class="font-medium font-mono">{item.ip}</td>
                  <td class="muted max-w-40 truncate" title={item.reason}>{item.reason || "-"}</td>
                  <td class="muted whitespace-nowrap">{item.expires_at ? dateTimeText(item.expires_at) : "永久"}</td>
                  <td class="text-right">
                    <button class="btn btn-ghost btn-sm" type="button" onclick={() => void unbanIp(item.ip)}>解除</button>
                  </td>
                </tr>
              {:else}
                <tr>
                  <td class="muted py-4 text-center" colspan="4">暂无临时封禁</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      </div>
    </div>
    {#if ipError}
      <div class="border-t border-[var(--line)] px-4 py-2 text-[13px] text-[var(--bad)]">{ipError}</div>
    {/if}
    {#if ipNotice}
      <div class="border-t border-[var(--line)] px-4 py-2 text-[13px] text-[var(--ok)]">{ipNotice}</div>
    {/if}
  </section>

  <section class="card overflow-hidden">
    <div class="card-head">
      <div class="flex items-center gap-2">
        <RefreshCw size={16} />
        <span>历史查询</span>
        <span class="muted text-xs">{historyTotal} 条</span>
      </div>
      <div class="flex items-center gap-2">
        <a class="btn btn-ghost btn-sm" href={exportUrl("csv")} download>
          <Download size={14} />
          CSV
        </a>
        <a class="btn btn-ghost btn-sm" href={exportUrl("json")} download>
          <Download size={14} />
          JSON
        </a>
        <button class="btn btn-ghost btn-sm" type="button" onclick={() => void queryHistory(0)}>
          查询
        </button>
      </div>
    </div>
    <div class="flex flex-wrap gap-2 border-b border-[var(--line)] p-3">
      <select class="field w-40" bind:value={filterDate}>
        {#if filterDate && !(storage?.dates ?? []).includes(filterDate)}
          <option value={filterDate}>{filterDate}</option>
        {/if}
        {#each storage?.dates ?? [] as date}
          <option value={date}>{date}</option>
        {/each}
      </select>
      <input
        class="field w-36"
        placeholder="IP 包含"
        bind:value={filterIp}
        onkeydown={(e) => e.key === "Enter" && void queryHistory(0)}
      />
      <input
        class="field w-44"
        placeholder="路径包含"
        bind:value={filterPath}
        onkeydown={(e) => e.key === "Enter" && void queryHistory(0)}
      />
      <input
        class="field w-36"
        placeholder="Host 包含"
        bind:value={filterHost}
        onkeydown={(e) => e.key === "Enter" && void queryHistory(0)}
      />
      <input
        class="field w-32"
        placeholder="站点包含"
        bind:value={filterSite}
        onkeydown={(e) => e.key === "Enter" && void queryHistory(0)}
      />
      <select class="field w-28" bind:value={filterStatus}>
        <option value="">全部状态</option>
        {#each STATUS_OPTIONS as code}
          <option value={code}>{code}</option>
        {/each}
      </select>
      <select class="field w-36" bind:value={filterRule}>
        <option value="">全部规则</option>
        {#each RULE_OPTIONS as rule}
          <option value={rule.value}>{rule.label}</option>
        {/each}
      </select>
    </div>
    <div class="max-h-[400px] overflow-auto">
      <table class="table">
        <thead>
          <tr>
            <th>时间</th>
            <th>来源 IP</th>
            <th>请求</th>
            <th>状态</th>
            <th>站点</th>
            <th>上游</th>
            <th>耗时</th>
          </tr>
        </thead>
        <tbody>
          {#each history as item (item.seq)}
            <tr>
              <td class="muted whitespace-nowrap">{dateTimeText(item.at)}</td>
              <td class="font-medium whitespace-nowrap">{item.ip}</td>
              <td class="max-w-80 truncate" title={item.path}>{item.method} {item.path}</td>
              <td><span class="badge {statusBadge(item.status)}">{item.status}</span></td>
              <td class="muted">{item.site}</td>
              <td class="muted max-w-48 truncate">{item.upstream}</td>
              <td class="muted whitespace-nowrap">{item.duration_ms}ms</td>
            </tr>
          {:else}
            <tr>
              <td class="muted py-8 text-center" colspan="7">
                {historyLoading ? "查询中" : "暂无匹配记录"}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    <div class="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--line)] px-3 py-2">
      <div class="muted text-xs">
        {#if storage}
          归档 {storage.files} 个文件 · {bytesText(storage.bytes)} · 保留 {storage.retention_days} 天 · 单文件上限 {storage.max_file_mb} MB
        {:else}
          归档信息读取中
        {/if}
      </div>
      <div class="flex items-center gap-2">
        <button class="btn btn-ghost btn-sm" type="button" onclick={() => void clearArchives()}>
          <Trash2 size={14} />
          清理归档
        </button>
        <span class="muted text-xs">
          {historyTotal === 0 ? "0" : `${historyOffset + 1}-${Math.min(historyOffset + history.length, historyTotal)}`} / {historyTotal}
        </span>
        <button
          class="btn btn-ghost btn-sm"
          type="button"
          disabled={historyOffset <= 0 || historyLoading}
          onclick={() => void queryHistory(Math.max(0, historyOffset - PAGE_SIZE))}
        >上一页</button>
        <button
          class="btn btn-ghost btn-sm"
          type="button"
          disabled={historyOffset + history.length >= historyTotal || historyLoading}
          onclick={() => void queryHistory(historyOffset + PAGE_SIZE)}
        >下一页</button>
      </div>
    </div>
  </section>
</div>
