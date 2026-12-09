<script lang="ts">
  import { onMount } from "svelte";
  import { Upload, RefreshCw, Trash2, X, Sparkles } from "lucide-svelte";
  import { api, type CertEntry } from "../lib/api";
  import { session } from "../lib/session.svelte";

  let certs = $state<CertEntry[]>([]);
  let error = $state<string | null>(null);
  let loaded = $state(false);
  /** 写权限（viewer 只读）。 */
  const canEdit = $derived(session.user?.role !== "viewer");
  let notice = $state<string | null>(null);

  /** 上传对话框。 */
  let open = $state(false);
  let busy = $state(false);
  let form = $state({ name: "", domain: "", cert_pem: "", key_pem: "" });
  let formError = $state<string | null>(null);
  /** 前端预览的有效期（后端会再校验一次）。 */
  let preview = $state<{ not_before: string; not_after: string } | null>(null);

  /** 申请抽屉状态。 */
  let applyOpen = $state(false);
  let applyDomain = $state("");
  let applying = $state(false);
  let applyError = $state<string | null>(null);

  /** 载入证书列表。 */
  async function reload(): Promise<void> {
    try {
      const data = await api.get<{ certs: CertEntry[] }>("/certs");
      certs = data.certs;
    } catch (e) {
      error = e instanceof Error ? e.message : "读取证书失败";
    } finally {
      loaded = true;
    }
  }

  onMount(reload);

  /** 从 PEM 片段解析有效期（仅用于预览，权威解析在后端）。 */
  function parsePreview(pem: string): void {
    preview = null;
    const base64 = pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
    if (!base64) return;
    try {
      const der = Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
      // 有效期段：SEQUENCE { UTCTime, UTCTime } — 直接从 DER 中找两个时间串。
      const text = new TextDecoder("latin1").decode(der);
      const times = text.match(/(\d{12}Z|\d{14}Z)/g);
      if (!times || times.length < 2) return;
      const toIso = (t: string): string => {
        const year = t.length === 12 ? Number(`20${t.slice(0, 2)}`) : Number(t.slice(0, 4));
        const rest = t.length === 12 ? t.slice(2) : t.slice(4);
        return `${year}-${rest.slice(0, 2)}-${rest.slice(2, 4)}T${rest.slice(4, 6)}:${rest.slice(6, 8)}:${rest.slice(8, 10)}Z`;
      };
      preview = { not_before: toIso(times[0]), not_after: toIso(times[1]) };
    } catch {
      preview = null;
    }
  }

  /** 提交导入。 */
  async function submit(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    busy = true;
    formError = null;
    try {
      await api.post("/certs", form);
      open = false;
      form = { name: "", domain: "", cert_pem: "", key_pem: "" };
      preview = null;
      notice = "证书已导入";
      setTimeout(() => (notice = null), 2500);
      await reload();
    } catch (e) {
      formError = e instanceof Error ? e.message : "导入失败";
    } finally {
      busy = false;
    }
  }

  /** 申请单域名证书（HTTP-01，需 80 端口可达）。 */
  async function apply(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    applying = true;
    applyError = null;
    try {
      const cert = await api.post<{ domain: string; days_left: number | null }>("/certs/apply", {
        domain: applyDomain,
      });
      applyOpen = false;
      applyDomain = "";
      notice = `已签发 ${cert.domain}，剩余 ${cert.days_left ?? "?"} 天`;
      setTimeout(() => (notice = null), 4000);
      await reload();
    } catch (e) {
      applyError = e instanceof Error ? e.message : "申请失败";
    } finally {
      applying = false;
    }
  }

  /** 立即续期（ACME 站点）。 */
  async function renew(cert: CertEntry): Promise<void> {
    try {
      await api.post(`/certs/${encodeURIComponent(cert.name)}/renew`);
      notice = "已加入续期队列，稍后刷新查看";
      setTimeout(() => (notice = null), 2500);
    } catch (e) {
      error = e instanceof Error ? e.message : "续期失败";
    }
  }

  /** 删除证书。 */
  async function remove(cert: CertEntry): Promise<void> {
    if (!confirm(`删除证书 ${cert.name}？`)) return;
    try {
      await api.del(`/certs/${encodeURIComponent(cert.name)}`);
      await reload();
    } catch (e) {
      error = e instanceof Error ? e.message : "删除失败";
    }
  }

  /** 剩余天数徽标样式。 */
  function daysBadge(days: number | null): string {
    if (days === null) return "badge-neutral";
    if (days <= 7) return "badge-bad";
    if (days <= 30) return "badge-warn";
    return "badge-ok";
  }

  /** RFC3339 转本地日期。 */
  function dateText(value: string): string {
    if (!value) return "-";
    const d = new Date(value);
    return Number.isNaN(d.getTime()) ? "-" : d.toLocaleDateString();
  }
</script>

{#if error}
  <div class="card p-4 text-[13px] text-[var(--bad)]">{error}</div>
{:else}
  <div class="space-y-4">
    <div class="flex items-center justify-between">
      <div class="muted text-xs">
        {loaded ? `${certs.length} 张证书` : "加载中"}
        {#if notice}<span class="badge badge-ok ml-2">{notice}</span>{/if}
      </div>
      {#if canEdit}
        <div class="flex gap-2">
          <button class="btn btn-ghost btn-sm" type="button" onclick={() => (open = true)}>
            <Upload size={15} />
            上传证书
          </button>
          <button class="btn btn-sm" type="button" onclick={() => (applyOpen = true)}>
            <Sparkles size={15} />
            申请证书
          </button>
        </div>
      {/if}
    </div>

    <div class="card overflow-x-auto">
      <table class="table">
        <thead>
          <tr>
            <th>名称</th>
            <th>域名</th>
            <th>来源</th>
            <th>生效</th>
            <th>到期</th>
            <th>剩余</th>
            <th>引用站点</th>
            <th class="text-right">操作</th>
          </tr>
        </thead>
        <tbody>
          {#each certs as cert (cert.name)}
            <tr>
              <td class="font-medium font-mono text-[13px]">{cert.name}</td>
              <td>{cert.domain || "-"}</td>
              <td><span class="badge badge-neutral">{cert.source === "acme" ? "自动签发" : "手动上传"}</span></td>
              <td class="muted">{dateText(cert.not_before)}</td>
              <td class="muted">{dateText(cert.not_after)}</td>
              <td><span class="badge {daysBadge(cert.days_left)}">{cert.days_left === null ? "未知" : `${cert.days_left} 天`}</span></td>
              <td class="muted">{cert.referenced_by.join(", ") || "-"}</td>
              <td class="text-right">
                {#if canEdit}
                <div class="inline-flex gap-1">
                  {#if cert.source === "acme"}
                    <button class="btn btn-ghost btn-sm" type="button" onclick={() => renew(cert)} title="立即续期">
                      <RefreshCw size={14} />
                    </button>
                  {/if}
                  <button class="btn btn-danger btn-sm" type="button" onclick={() => remove(cert)} title="删除">
                    <Trash2 size={14} />
                  </button>
                </div>
                {/if}
              </td>
            </tr>
          {:else}
            <tr>
              <td class="muted py-8 text-center" colspan="8">
                暂无证书。ACME 站点首次签发后会自动出现在这里。
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  </div>

  {#if open}
    <div class="fixed inset-0 z-20 flex justify-end bg-black/20" role="presentation" onclick={() => (open = false)}>
      <form
        class="h-full w-full max-w-[560px] overflow-y-auto border-l border-[var(--line)] bg-[var(--surface)]"
        role="presentation"
        onclick={(e) => e.stopPropagation()}
        onsubmit={submit}
      >
        <div class="flex h-14 items-center justify-between border-b border-[var(--line)] px-4">
          <span class="font-semibold">上传证书</span>
          <button class="btn btn-ghost btn-sm" type="button" onclick={() => (open = false)} aria-label="关闭">
            <X size={15} />
          </button>
        </div>

        <div class="space-y-4 p-4">
          <div class="grid gap-3 sm:grid-cols-2">
            <label class="block">
              <span class="label">证书名称</span>
              <input class="field" bind:value={form.name} placeholder="my-site" required />
            </label>
            <label class="block">
              <span class="label">域名</span>
              <input class="field" bind:value={form.domain} placeholder="example.com" required />
            </label>
          </div>

          <label class="block">
            <span class="label">证书链 PEM</span>
            <textarea
              class="field h-40 font-mono text-[12px]"
              bind:value={form.cert_pem}
              oninput={() => parsePreview(form.cert_pem)}
              placeholder="-----BEGIN CERTIFICATE-----"
              required
            ></textarea>
          </label>

          {#if preview}
            <div class="muted text-xs">
              预览有效期 {dateText(preview.not_before)} → {dateText(preview.not_after)}
            </div>
          {/if}

          <label class="block">
            <span class="label">私钥 PEM</span>
            <textarea
              class="field h-32 font-mono text-[12px]"
              bind:value={form.key_pem}
              placeholder="-----BEGIN PRIVATE KEY-----"
              required
            ></textarea>
          </label>

          {#if formError}
            <div class="text-[13px] text-[var(--bad)]">{formError}</div>
          {/if}
        </div>

        <div class="sticky bottom-0 flex items-center justify-end gap-2 border-t border-[var(--line)] bg-[var(--surface)] px-4 py-3">
          <button class="btn btn-ghost" type="button" onclick={() => (open = false)}>取消</button>
          <button class="btn" type="submit" disabled={busy}>{busy ? "导入中" : "导入"}</button>
        </div>
      </form>
    </div>
  {/if}

  {#if applyOpen}
    <div class="fixed inset-0 z-20 flex justify-end bg-black/20" role="presentation" onclick={() => (applyOpen = false)}>
      <form
        class="h-full w-full max-w-[480px] overflow-y-auto border-l border-[var(--line)] bg-[var(--surface)]"
        role="presentation"
        onclick={(e) => e.stopPropagation()}
        onsubmit={apply}
      >
        <div class="flex h-14 items-center justify-between border-b border-[var(--line)] px-4">
          <span class="font-semibold">申请证书</span>
          <button class="btn btn-ghost btn-sm" type="button" onclick={() => (applyOpen = false)} aria-label="关闭">
            <X size={15} />
          </button>
        </div>

        <div class="space-y-4 p-4">
          <label class="block">
            <span class="label">域名</span>
            <input class="field" bind:value={applyDomain} placeholder="test.gaomia.site" required />
          </label>
          <p class="muted text-[13px]">
            域名需已解析到本机，且公网 80 端口可访问。每个子域名单独申请一张证书，泛域名暂不支持。
          </p>

          {#if applyError}
            <div class="text-[13px] text-[var(--bad)]">{applyError}</div>
          {/if}
        </div>

        <div class="sticky bottom-0 flex items-center justify-end gap-2 border-t border-[var(--line)] bg-[var(--surface)] px-4 py-3">
          <button class="btn btn-ghost" type="button" onclick={() => (applyOpen = false)}>取消</button>
          <button class="btn" type="submit" disabled={applying}>{applying ? "签发中，最长约 2 分钟" : "开始申请"}</button>
        </div>
      </form>
    </div>
  {/if}
{/if}
