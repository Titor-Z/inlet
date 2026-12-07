<script lang="ts">
  import { onMount } from "svelte";
  import { api, type PanelStatus } from "../lib/api";

  let status = $state<PanelStatus | null>(null);
  let error = $state<string | null>(null);

  onMount(async () => {
    try {
      status = await api.get<PanelStatus>("/status");
    } catch (e) {
      error = e instanceof Error ? e.message : "读取状态失败";
    }
  });

  /** ACME 状态文案与徽标样式。 */
  const cert = $derived.by(() => {
    const s = status?.acme.status;
    if (!s) return { text: "读取中", cls: "badge-neutral", detail: "" };
    if (s.state === "error") return { text: "签发异常", cls: "badge-bad", detail: s.last_error };
    if (s.state === "running") return { text: "自动化运行中", cls: "badge-ok", detail: s.detail };
    return { text: "自动化待命", cls: "badge-warn", detail: s.detail };
  });

  /** 证书剩余天数的徽标样式。 */
  function daysBadge(days: number | null, windowDays: number): string {
    if (days === null) return "badge-neutral";
    if (days <= 7) return "badge-bad";
    if (days <= windowDays) return "badge-warn";
    return "badge-ok";
  }

  /** RFC3339 转本地短时间。 */
  function shortTime(value: string): string {
    if (!value) return "-";
    const d = new Date(value);
    if (Number.isNaN(d.getTime())) return "-";
    return d.toLocaleString(undefined, { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });
  }

  /** 站点行内展示的 host。 */
  function hostOf(site: NonNullable<PanelStatus>["sites"][number]): string {
    return site.host ?? site.host_wildcard ?? site.host_regex ?? "-";
  }

  /** 站点行内展示的 path。 */
  function pathOf(site: NonNullable<PanelStatus>["sites"][number]): string {
    return site.path_prefix ?? site.path_wildcard ?? site.path_regex ?? "/";
  }
</script>

{#if error}
  <div class="card p-4 text-sm text-[var(--bad)]">{error}</div>
{:else if !status}
  <div class="card p-4 muted text-sm">加载中</div>
{:else}
  <div class="space-y-4">
    <section class="grid gap-4 sm:grid-cols-3">
      <div class="card p-4">
        <div class="muted text-xs">HTTP</div>
        <div class="num mt-1">{status.listen.http}</div>
        <div class="muted mt-1 text-xs">配置 {status.config.http}</div>
      </div>
      <div class="card p-4">
        <div class="muted text-xs">HTTPS</div>
        <div class="num mt-1">{status.listen.https}</div>
        <div class="muted mt-1 text-xs">配置 {status.config.https}</div>
      </div>
      <div class="card p-4">
        <div class="muted text-xs">面板</div>
        <div class="num mt-1">{status.listen.admin}</div>
        <div class="muted mt-1 text-xs">配置 {status.config.admin}</div>
      </div>
    </section>

    <section class="card">
      <div class="card-head">
        <div class="flex items-center gap-2">
          <span>证书自动化</span>
          <span class="badge {cert.cls}">{cert.text}</span>
        </div>
        <div class="muted flex items-center gap-2 text-xs">
          <span class="badge badge-neutral">{status.acme.mode}</span>
          <span>{status.acme.email || "未配置邮箱"}</span>
          {#if status.acme.status.next_check_at}
            <span>· 下次 {shortTime(status.acme.status.next_check_at)}</span>
          {/if}
        </div>
      </div>
      {#if cert.detail}
        <div class="muted border-b border-[var(--line)] px-4 py-2 text-xs">{cert.detail}</div>
      {/if}
      <table class="table">
        <thead>
          <tr>
            <th>域名</th>
            <th>站点</th>
            <th>来源</th>
            <th>到期</th>
            <th class="text-right">剩余</th>
          </tr>
        </thead>
        <tbody>
          {#each status.certs as c (c.site)}
            <tr>
              <td class="font-medium">{c.domain}</td>
              <td class="muted">{c.site}</td>
              <td class="muted">{c.source}</td>
              <td class="muted">{c.not_after ? shortTime(c.not_after) : "-"}</td>
              <td class="text-right">
                <span class="badge {daysBadge(c.days_left, status.acme.renew_before_days)}">
                  {c.days_left === null ? "未知" : `${c.days_left} 天`}
                </span>
              </td>
            </tr>
          {:else}
            <tr>
              <td class="muted py-6 text-center" colspan="5">暂无证书</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </section>

    <section class="card">
      <div class="card-head">
        <span>站点</span>
        <span class="muted text-xs">{status.sites.length} 个</span>
      </div>
      <table class="table">
        <thead>
          <tr>
            <th>名称</th>
            <th>Host</th>
            <th>Path</th>
            <th>上游</th>
            <th class="text-right">HTTPS</th>
          </tr>
        </thead>
        <tbody>
          {#each status.sites as site (site.name)}
            <tr>
              <td class="font-medium">{site.name}</td>
              <td>{hostOf(site)}</td>
              <td class="muted font-mono text-[13px]">{pathOf(site)}</td>
              <td class="muted truncate">{site.upstream}</td>
              <td class="text-right"><span class="badge badge-neutral">{site.https_mode}</span></td>
            </tr>
          {:else}
            <tr>
              <td class="muted py-6 text-center" colspan="5">conf.d 中暂无站点</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </section>
  </div>
{/if}
