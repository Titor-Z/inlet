<script lang="ts">
  import { onMount } from "svelte";
  import { RefreshCw } from "lucide-svelte";
  import { api, type AuditRecord } from "../lib/api";

  /** 每页条数。 */
  const PAGE = 50;

  let items = $state<AuditRecord[]>([]);
  let total = $state(0);
  let offset = $state(0);
  let kind = $state("");
  let error = $state<string | null>(null);
  let loaded = $state(false);

  /** 载入当前页（可带类型过滤）。 */
  async function reload(): Promise<void> {
    try {
      const query = new URLSearchParams({
        limit: String(PAGE),
        offset: String(offset),
        ...(kind ? { kind } : {}),
      });
      const data = await api.get<{ items: AuditRecord[]; total: number }>(`/audits?${query}`);
      items = data.items;
      total = data.total;
    } catch (e) {
      error = e instanceof Error ? e.message : "读取审计失败";
    } finally {
      loaded = true;
    }
  }

  onMount(reload);

  /** 切换过滤条件时回到第一页。 */
  async function filter(value: string): Promise<void> {
    kind = value;
    offset = 0;
    await reload();
  }

  /** 翻页。 */
  async function page(next: number): Promise<void> {
    offset = Math.max(0, next);
    await reload();
  }

  /** 本地时间（到秒）。 */
  function timeText(value: string): string {
    const d = new Date(value);
    return Number.isNaN(d.getTime()) ? value : d.toLocaleString();
  }

  /** 动作类型的徽标样式。 */
  function kindBadge(action: string): string {
    if (action.includes("error") || action.includes("failed") || action.includes("reject")) return "badge-bad";
    if (action.includes("delete")) return "badge-warn";
    if (action.startsWith("auth")) return "badge-neutral";
    return "badge-ok";
  }
</script>

{#if error}
  <div class="card p-4 text-[13px] text-[var(--bad)]">{error}</div>
{:else}
  <div class="space-y-4">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <div class="flex items-center gap-2">
        <select class="field w-40" value={kind} onchange={(e) => filter(e.currentTarget.value)}>
          <option value="">全部类型</option>
          <option value="site">站点</option>
          <option value="cert">证书</option>
          <option value="auth">登录</option>
          <option value="settings">设置</option>
          <option value="csrf">安全</option>
        </select>
        <span class="muted text-xs">{loaded ? `共 ${total} 条` : "加载中"}</span>
      </div>
      <button class="btn btn-ghost btn-sm" type="button" onclick={() => reload()}>
        <RefreshCw size={14} />
        刷新
      </button>
    </div>

    <div class="card overflow-x-auto">
      <table class="table">
        <thead>
          <tr>
            <th>时间</th>
            <th>操作者</th>
            <th>动作</th>
            <th>详情</th>
          </tr>
        </thead>
        <tbody>
          {#each items as item (item.id)}
            <tr>
              <td class="muted whitespace-nowrap">{timeText(item.at)}</td>
              <td class="font-medium">{item.actor}</td>
              <td><span class="badge {kindBadge(item.action)}">{item.action}</span></td>
              <td class="muted">{item.detail}</td>
            </tr>
          {:else}
            <tr>
              <td class="muted py-8 text-center" colspan="4">暂无记录</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>

    {#if total > PAGE}
      <div class="flex items-center justify-between">
        <span class="muted text-xs">第 {offset + 1}–{Math.min(offset + PAGE, total)} 条</span>
        <div class="flex gap-2">
          <button class="btn btn-ghost btn-sm" type="button" disabled={offset === 0} onclick={() => page(offset - PAGE)}>
            上一页
          </button>
          <button
            class="btn btn-ghost btn-sm"
            type="button"
            disabled={offset + PAGE >= total}
            onclick={() => page(offset + PAGE)}
          >
            下一页
          </button>
        </div>
      </div>
    {/if}
  </div>
{/if}
