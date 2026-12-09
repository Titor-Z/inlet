<script lang="ts">
  import { onMount } from "svelte";
  import { Plus, Pencil, Trash2, X, ChevronDown } from "lucide-svelte";
  import { api, type SiteInput, type SiteSummary, type UpstreamEntry, type CertEntry } from "../lib/api";
  import { session } from "../lib/session.svelte";

  let sites = $state<SiteSummary[]>([]);
  let certs = $state<CertEntry[]>([]);
  let loaded = $state(false);
  let error = $state<string | null>(null);

  /** 抽屉状态。 */
  let open = $state(false);
  /** 编辑中的旧名称（null 表示新建）。 */
  let editing = $state<string | null>(null);
  /** 表单模型。 */
  let form = $state<SiteInput>(blank());
  /** 高级区是否展开。 */
  let advanced = $state(false);
  /** 保存中标志。 */
  let busy = $state(false);
  let formError = $state<string | null>(null);
  let saved = $state(false);
  /** 写权限（viewer 只读）。 */
  const canEdit = $derived(session.user?.role !== "viewer");

  /** 空表单。 */
  function blank(): SiteInput {
    return {
      name: "",
      enabled: true,
      host: "",
      host_wildcard: "",
      host_regex: "",
      path_prefix: "",
      url: "",
      upstreams: [],
      https_mode: "off",
      cert_name: "",
      redirect_http: false,
      websocket: false,
      gzip: "auto",
    };
  }

  /** 载入站点与证书列表。 */
  async function reload(): Promise<void> {
    try {
      const [siteData, certData] = await Promise.all([
        api.get<{ sites: SiteSummary[] }>("/sites"),
        api.get<{ certs: CertEntry[] }>("/certs"),
      ]);
      sites = siteData.sites;
      certs = certData.certs.filter((c) => c.status === "active");
    } catch (e) {
      error = e instanceof Error ? e.message : "读取数据失败";
    } finally {
      loaded = true;
    }
  }

  onMount(reload);

  /** 打开新建抽屉。 */
  function create(): void {
    editing = null;
    form = blank();
    advanced = false;
    formError = null;
    open = true;
  }

  /** 打开编辑抽屉。 */
  function edit(site: SiteSummary): void {
    editing = site.name;
    form = {
      name: site.name,
      enabled: site.enabled,
      host: site.host ?? "",
      host_wildcard: site.host_wildcard ?? "",
      host_regex: site.host_regex ?? "",
      path_prefix: site.path_prefix ?? "",
      url: site.upstreams.length > 1 ? "" : (site.upstreams[0]?.url ?? ""),
      upstreams: site.upstreams.length > 1 ? [...site.upstreams] : [],
      https_mode: site.https_mode,
      cert_name: site.https_mode === "manual" ? (site.cert_name ?? "") : "",
      redirect_http: site.redirect_http,
      websocket: site.websocket,
      gzip: site.gzip,
    };
    advanced = form.upstreams.length > 0 || form.path_prefix !== "/" || !site.enabled;
    formError = null;
    open = true;
  }

  /** 保存（新建走 POST，编辑走 PUT）。 */
  async function save(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    busy = true;
    formError = null;
    try {
      const payload = {
        ...form,
        host: form.host.trim(),
        upstreams: form.upstreams.filter((u) => u.url.trim() !== ""),
        path_prefix: form.path_prefix.trim() || null,
        cert_name: form.https_mode === "manual" ? form.cert_name || null : null,
      };
      if (editing) await api.put(`/sites/${encodeURIComponent(editing)}`, payload);
      else await api.post("/sites", payload);
      open = false;
      saved = true;
      setTimeout(() => (saved = false), 2000);
      await reload();
    } catch (e) {
      formError = e instanceof Error ? e.message : "保存失败";
    } finally {
      busy = false;
    }
  }

  /** 删除站点。 */
  async function remove(site: SiteSummary): Promise<void> {
    if (!confirm(`删除站点 ${site.name}？该操作会移除 conf.d 中的配置。`)) return;
    try {
      await api.del(`/sites/${encodeURIComponent(site.name)}`);
      await reload();
    } catch (e) {
      error = e instanceof Error ? e.message : "删除失败";
    }
  }

  /** 新增一行上游。 */
  function addUpstream(): void {
    form.upstreams = [...form.upstreams, { url: "", weight: 1, backup: false } satisfies UpstreamEntry];
  }

  /** 删除指定上游行。 */
  function dropUpstream(index: number): void {
    form.upstreams = form.upstreams.filter((_, i) => i !== index);
  }

  /** 主域名（用于表格与标题）。 */
  function hostOf(site: SiteSummary): string {
    return site.host ?? site.host_wildcard ?? site.host_regex ?? "-";
  }

  /** HTTPS 列展示文本。 */
  function httpsLabel(site: SiteSummary): string {
    if (site.https_mode === "off") return "关";
    return site.https_mode === "acme" ? "自动签发" : "证书";
  }

  /** 证书下拉里的显示文本。 */
  function certLabel(cert: CertEntry): string {
    const days = cert.days_left === null ? "" : `（剩 ${cert.days_left} 天）`;
    return `${cert.domain}${days}`;
  }

  /** 上游预览：无协议时补 http://。 */
  function upstreamPreview(value: string): string {
    const trimmed = value.trim();
    if (!trimmed) return "";
    return /^[a-z]+:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`;
  }

  /** 协议分段按钮切换。 */
  function setScheme(mode: "off" | "acme" | "manual"): void {
    form.https_mode = mode;
    if (mode === "off") form.redirect_http = false;
    if (mode !== "manual") form.cert_name = "";
  }
</script>

{#if error}
  <div class="card p-4 text-[13px] text-[var(--bad)]">{error}</div>
{:else}
  <div class="space-y-4">
    <div class="flex items-center justify-between">
      <div class="muted text-xs">
        {loaded ? `${sites.length} 个站点` : "加载中"}
        {#if saved}<span class="badge badge-ok ml-2">已生效</span>{/if}
      </div>
      {#if canEdit}
        <button class="btn btn-sm" type="button" onclick={create}>
          <Plus size={15} />
          新建站点
        </button>
      {/if}
    </div>

    <div class="card overflow-x-auto">
      <table class="table">
        <thead>
          <tr>
            <th>域名</th>
            <th>上游</th>
            <th>HTTPS</th>
            <th>状态</th>
            <th class="text-right">操作</th>
          </tr>
        </thead>
        <tbody>
          {#each sites as site (site.name)}
            <tr title={site.name}>
              <td class="font-medium">{hostOf(site)}</td>
              <td class="muted max-w-[260px] truncate font-mono text-[13px]">{site.upstream}</td>
              <td>
                <span class="badge" class:badge-ok={site.https_mode === "acme"} class:badge-neutral={site.https_mode !== "acme"}>
                  {httpsLabel(site)}
                </span>
              </td>
              <td>
                {#if site.enabled}
                  <span class="badge badge-ok">启用</span>
                {:else}
                  <span class="badge badge-neutral">停用</span>
                {/if}
              </td>
              <td class="text-right">
                {#if canEdit}
                  <div class="inline-flex gap-1">
                    <button class="btn btn-ghost btn-sm" type="button" onclick={() => edit(site)} title="编辑">
                      <Pencil size={14} />
                    </button>
                    <button class="btn btn-danger btn-sm" type="button" onclick={() => remove(site)} title="删除">
                      <Trash2 size={14} />
                    </button>
                  </div>
                {/if}
              </td>
            </tr>
          {:else}
            <tr>
              <td class="muted py-8 text-center" colspan="5">暂无站点，点击右上角新建</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  </div>

  {#if open}
    <div class="fixed inset-0 z-20 flex justify-end bg-black/20" role="presentation" onclick={() => (open = false)}>
      <form
        class="h-full w-full max-w-[520px] overflow-y-auto border-l border-[var(--line)] bg-[var(--surface)]"
        role="presentation"
        onclick={(e) => e.stopPropagation()}
        onsubmit={save}
      >
        <div class="flex h-14 items-center justify-between border-b border-[var(--line)] px-4">
          <span class="font-semibold">{editing ? `编辑 ${editing}` : "新建站点"}</span>
          <button class="btn btn-ghost btn-sm" type="button" onclick={() => (open = false)} aria-label="关闭">
            <X size={15} />
          </button>
        </div>

        <div class="space-y-4 p-4">
          <label class="block">
            <span class="label">域名</span>
            <input class="field" bind:value={form.host} placeholder="hub.gaomia.site" required />
          </label>

          <div>
            <span class="label">协议</span>
            <div class="flex gap-1">
              <button
                type="button"
                class="btn btn-sm flex-1"
                class:btn-ghost={form.https_mode !== "off"}
                onclick={() => setScheme("off")}
              >
                HTTP
              </button>
              <button
                type="button"
                class="btn btn-sm flex-1"
                class:btn-ghost={form.https_mode !== "manual"}
                onclick={() => setScheme("manual")}
              >
                HTTPS
              </button>
            </div>
          </div>

          <div>
            <span class="label">上游</span>
            {#if form.upstreams.length === 0}
              <input class="field" bind:value={form.url} placeholder="111.111.111.111:90" required />
              <p class="muted mt-1 font-mono text-[11px]">{upstreamPreview(form.url)}</p>
            {:else}
              <div class="space-y-2">
                {#each form.upstreams as upstream, index (index)}
                  <div class="flex items-center gap-2">
                    <input class="field flex-1" bind:value={upstream.url} placeholder="http://127.0.0.1:3000" />
                    <input class="field w-16" type="number" min="1" bind:value={upstream.weight} title="权重" />
                    <label class="check-row muted text-xs">
                      <input class="check" type="checkbox" bind:checked={upstream.backup} />
                      备份
                    </label>
                    <button class="btn btn-danger btn-sm" type="button" onclick={() => dropUpstream(index)} aria-label="删除上游">
                      <Trash2 size={14} />
                    </button>
                  </div>
                {/each}
                <button class="btn btn-ghost btn-sm" type="button" onclick={addUpstream}>
                  <Plus size={14} />
                  添加上游
                </button>
              </div>
            {/if}
          </div>

          {#if form.https_mode === "manual"}
            <label class="block">
              <span class="label">证书</span>
              {#if certs.length === 0}
                <p class="muted text-[13px]">还没有可用证书，请先到「证书」页申请或上传。</p>
              {:else}
                <select class="field" bind:value={form.cert_name} required>
                  <option value="">选择证书</option>
                  {#each certs as cert (cert.name)}
                    <option value={cert.name}>{certLabel(cert)}</option>
                  {/each}
                </select>
              {/if}
            </label>
            <label class="check-row text-sm">
              <input class="check" type="checkbox" bind:checked={form.redirect_http} />
              HTTP 自动跳转 HTTPS
            </label>
          {:else if form.https_mode === "off"}
            <p class="muted text-[13px]">HTTP 明文转发。需要 HTTPS 请选择上面「HTTPS」并选择证书。</p>
          {/if}

          <button
            class="btn btn-ghost btn-sm w-full justify-between"
            type="button"
            onclick={() => (advanced = !advanced)}
          >
            <span>高级</span>
            <ChevronDown size={14} class={advanced ? "rotate-180 transition-transform" : "transition-transform"} />
          </button>

          {#if advanced}
            <div class="space-y-4 rounded-[var(--radius-card)] border border-[var(--line)] p-3">
              <div class="grid gap-3 sm:grid-cols-2">
                <label class="block">
                  <span class="label">gzip</span>
                  <select class="field" bind:value={form.gzip}>
                    <option value="auto">auto</option>
                    <option value="on">on</option>
                    <option value="off">off</option>
                  </select>
                </label>
                <label class="check-row pb-2 text-sm">
                  <input class="check" type="checkbox" bind:checked={form.websocket} />
                  WebSocket
                </label>
              </div>
              <div class="flex flex-wrap gap-4 text-sm">
                <label class="check-row text-sm">
                  <input class="check" type="checkbox" bind:checked={form.enabled} />
                  启用
                </label>
                {#if form.upstreams.length === 0}
                  <button class="btn btn-ghost btn-sm" type="button" onclick={addUpstream}>
                    <Plus size={14} />
                    改为多上游
                  </button>
                {/if}
              </div>
            </div>
          {/if}

          {#if formError}
            <div class="text-[13px] text-[var(--bad)]">{formError}</div>
          {/if}
        </div>

        <div class="sticky bottom-0 flex items-center justify-end gap-2 border-t border-[var(--line)] bg-[var(--surface)] px-4 py-3">
          <button class="btn btn-ghost" type="button" onclick={() => (open = false)}>取消</button>
          <button class="btn" type="submit" disabled={busy}>{busy ? "保存中" : "保存并生效"}</button>
        </div>
      </form>
    </div>
  {/if}
{/if}
