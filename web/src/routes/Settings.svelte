<script lang="ts">
  import { onMount } from "svelte";
  import { api, setCsrf, type PanelStatus, type RuntimeSettings, type SessionEntry } from "../lib/api";
  import { session } from "../lib/session.svelte";

  let error = $state<string | null>(null);

  // --- 证书自动化 ---
  let enabled = $state(false);
  let email = $state("");
  let mode = $state("production");
  let renewDays = $state(30);
  let loaded = $state(false);
  let busy = $state(false);
  let saved = $state(false);

  // --- 我的帐号 ---
  let currentPassword = $state("");
  let newPassword = $state("");
  let passwordBusy = $state(false);
  let passwordNotice = $state<string | null>(null);
  let passwordError = $state<string | null>(null);
  let sessions = $state<SessionEntry[]>([]);

  // --- 服务设置 ---
  let settings = $state<RuntimeSettings | null>(null);
  let settingsBusy = $state(false);
  let settingsNotice = $state<string | null>(null);
  let settingsError = $state<string | null>(null);
  let restartRequired = $state(false);

  const isAdmin = $derived(session.user?.role === "admin");

  onMount(async () => {
    try {
      const status = await api.get<PanelStatus>("/status");
      enabled = status.acme.enabled;
      email = status.acme.email;
      mode = status.acme.mode;
      renewDays = status.acme.renew_before_days;
    } catch (e) {
      error = e instanceof Error ? e.message : "读取设置失败";
    } finally {
      loaded = true;
    }
    await loadAccount();
  });

  /** 读取当前设备的会话与运行设置。 */
  async function loadAccount(): Promise<void> {
    try {
      const data = await api.get<{ sessions: SessionEntry[] }>("/auth/sessions");
      sessions = data.sessions;
    } catch {
      /* 会话列表失败不影响其它设置 */
    }
    if (!isAdmin) return;
    try {
      const data = await api.get<{ settings: RuntimeSettings }>("/settings");
      settings = data.settings;
    } catch (e) {
      settingsError = e instanceof Error ? e.message : "读取运行设置失败";
    }
  }

  /** 保存 ACME 设置。 */
  async function save(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    busy = true;
    saved = false;
    error = null;
    try {
      await api.post("/settings/acme", {
        enabled,
        email: email.trim(),
        mode,
        renew_before_days: renewDays,
      });
      saved = true;
    } catch (e) {
      error = e instanceof Error ? e.message : "保存失败";
    } finally {
      busy = false;
    }
  }

  /** 修改自己的密码：后端会轮换 token 并下发新 CSRF。 */
  async function changePassword(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    passwordBusy = true;
    passwordNotice = null;
    passwordError = null;
    try {
      const data = await api.post<{ user: { csrf: string } }>("/auth/password", {
        current: currentPassword,
        new: newPassword,
      });
      setCsrf(data.user.csrf);
      currentPassword = "";
      newPassword = "";
      passwordNotice = "密码已更新，其它设备已退出";
      await loadAccount();
    } catch (e) {
      passwordError = e instanceof Error ? e.message : "修改失败";
    } finally {
      passwordBusy = false;
    }
  }

  /** 退出所有设备（含当前）。 */
  async function logoutAll(): Promise<void> {
    passwordBusy = true;
    passwordError = null;
    try {
      await api.post("/auth/logout-all");
      await session.refresh();
    } catch (e) {
      passwordError = e instanceof Error ? e.message : "操作失败";
    } finally {
      passwordBusy = false;
    }
  }

  /** 保存运行设置（端口改动需重启）。 */
  async function saveSettings(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (!settings) return;
    settingsBusy = true;
    settingsNotice = null;
    settingsError = null;
    try {
      const data = await api.post<{ settings: RuntimeSettings; restart_required: boolean }>("/settings", {
        http_port: settings.http_port,
        https_port: settings.https_port,
        connect_timeout_secs: settings.connect_timeout_secs,
        upstream_timeout_secs: settings.upstream_timeout_secs,
        max_body_mb: settings.max_body_mb,
        gzip: settings.gzip,
        websocket: settings.websocket,
        forward_headers: settings.forward_headers,
        memory_events: settings.memory_events,
        suspicious_404_window_secs: settings.suspicious_404_window_secs,
        suspicious_404_threshold: settings.suspicious_404_threshold,
        retention_days: settings.retention_days,
        max_file_mb: settings.max_file_mb,
      });
      settings = data.settings;
      restartRequired = data.restart_required;
      settingsNotice = data.restart_required ? "已保存，端口需重启服务后生效" : "已保存并生效";
    } catch (e) {
      settingsError = e instanceof Error ? e.message : "保存失败";
    } finally {
      settingsBusy = false;
    }
  }
</script>

<div class="max-w-2xl space-y-4">
  {#if error}
    <div class="card p-4 text-[13px] text-[var(--bad)]">{error}</div>
  {/if}

  <form class="card" onsubmit={changePassword}>
    <div class="card-head">
      <span>我的帐号</span>
      <span class="muted text-xs">{session.user?.username} · {session.user?.role}</span>
    </div>
    <div class="space-y-4 p-4">
      <label class="block">
        <span class="label">当前密码</span>
        <input class="field" type="password" bind:value={currentPassword} required autocomplete="current-password" />
      </label>
      <label class="block">
        <span class="label">新密码</span>
        <input class="field" type="password" bind:value={newPassword} required minlength="8" autocomplete="new-password" />
      </label>
      {#if passwordError}
        <div class="text-[13px] text-[var(--bad)]">{passwordError}</div>
      {/if}
      {#if passwordNotice}
        <div class="text-[13px] text-[var(--ok)]">{passwordNotice}</div>
      {/if}
    </div>
    <div class="flex items-center justify-between border-t border-[var(--line)] px-4 py-3">
      <span class="muted text-xs">{sessions.length} 个活跃会话</span>
      <div class="flex gap-2">
        <button class="btn btn-ghost btn-sm" type="button" onclick={() => void logoutAll()} disabled={passwordBusy}>
          退出所有设备
        </button>
        <button class="btn" type="submit" disabled={passwordBusy}>
          {passwordBusy ? "保存中" : "修改密码"}
        </button>
      </div>
    </div>
  </form>

  {#if isAdmin && settings}
    <form class="card" onsubmit={saveSettings}>
      <div class="card-head">
        <span>服务设置</span>
        <span class="muted text-xs">
          HTTP {settings.listen.http} · HTTPS {settings.listen.https}
        </span>
      </div>
      <div class="space-y-4 p-4">
        <div class="grid gap-4 sm:grid-cols-2">
          <label class="block">
            <span class="label">HTTP 端口</span>
            <input class="field" type="number" min="1" max="65535" bind:value={settings.http_port} />
          </label>
          <label class="block">
            <span class="label">HTTPS 端口</span>
            <input class="field" type="number" min="1" max="65535" bind:value={settings.https_port} />
          </label>
        </div>
        <div class="grid gap-4 sm:grid-cols-3">
          <label class="block">
            <span class="label">连接上游超时（秒）</span>
            <input class="field" type="number" min="1" bind:value={settings.connect_timeout_secs} />
          </label>
          <label class="block">
            <span class="label">上游响应超时（秒）</span>
            <input class="field" type="number" min="1" bind:value={settings.upstream_timeout_secs} />
          </label>
          <label class="block">
            <span class="label">请求体上限（MB）</span>
            <input class="field" type="number" min="0" max="1024" bind:value={settings.max_body_mb} />
          </label>
        </div>
        <div class="grid gap-4 sm:grid-cols-2">
          <label class="block">
            <span class="label">gzip</span>
            <select class="field" bind:value={settings.gzip}>
              <option value="auto">auto</option>
              <option value="on">on</option>
              <option value="off">off</option>
            </select>
          </label>
          <div class="flex flex-col gap-2 pt-6">
            <label class="flex items-center justify-between gap-4">
              <span>WebSocket 默认开启</span>
              <input class="check" type="checkbox" bind:checked={settings.websocket} />
            </label>
            <label class="flex items-center justify-between gap-4">
              <span>透传转发头</span>
              <input class="check" type="checkbox" bind:checked={settings.forward_headers} />
            </label>
          </div>
        </div>
        <div class="border-t border-[var(--line)] pt-4">
          <div class="mb-3 text-xs font-medium">访问洞察</div>
          <div class="grid gap-4 sm:grid-cols-3">
            <label class="block">
              <span class="label">内存事件条数</span>
              <input class="field" type="number" min="100" max="100000" bind:value={settings.memory_events} />
            </label>
            <label class="block">
              <span class="label">404 统计窗口（秒）</span>
              <input class="field" type="number" min="1" bind:value={settings.suspicious_404_window_secs} />
            </label>
            <label class="block">
              <span class="label">404 爆发阈值</span>
              <input class="field" type="number" min="1" bind:value={settings.suspicious_404_threshold} />
            </label>
          </div>
          <div class="mt-4 grid gap-4 sm:grid-cols-2">
            <label class="block">
              <span class="label">归档保留天数</span>
              <input class="field" type="number" min="1" max="3650" bind:value={settings.retention_days} />
            </label>
            <label class="block">
              <span class="label">单个归档文件上限（MB）</span>
              <input class="field" type="number" min="1" max="10240" bind:value={settings.max_file_mb} />
            </label>
          </div>
        </div>
        {#if settingsError}
          <div class="text-[13px] text-[var(--bad)]">{settingsError}</div>
        {/if}
        {#if settingsNotice}
          <div class="text-[13px]" class:text-[var(--bad)]={restartRequired} class:text-[var(--ok)]={!restartRequired}>
            {settingsNotice}
          </div>
        {/if}
      </div>
      <div class="flex justify-end border-t border-[var(--line)] px-4 py-3">
        <button class="btn" type="submit" disabled={settingsBusy}>
          {settingsBusy ? "保存中" : "保存"}
        </button>
      </div>
    </form>
  {/if}

  <form class="card" onsubmit={save}>
    <div class="card-head">
      <span>证书自动化</span>
      <span class="muted text-xs">Let's Encrypt · HTTP-01</span>
    </div>

    <div class="space-y-4 p-4">
      <label class="flex items-center justify-between gap-4">
        <span>启用自动签发</span>
        <input class="check" type="checkbox" bind:checked={enabled} />
      </label>

      <label class="block">
        <span class="label">账号邮箱</span>
        <input class="field" type="email" bind:value={email} placeholder="admin@example.com" disabled={!loaded} required />
      </label>

      <div class="grid gap-4 sm:grid-cols-2">
        <label class="block">
          <span class="label">环境</span>
          <select class="field" bind:value={mode}>
            <option value="production">production</option>
            <option value="staging">staging</option>
          </select>
        </label>
        <label class="block">
          <span class="label">到期前续期（天）</span>
          <input class="field" type="number" min="1" max="60" bind:value={renewDays} />
        </label>
      </div>

      <div class="flex items-center gap-3 border-t border-[var(--line)] pt-4">
        <button class="btn" type="submit" disabled={busy}>{busy ? "保存中" : "保存设置"}</button>
        {#if saved}<span class="badge badge-ok">已生效</span>{/if}
      </div>
    </div>
  </form>
</div>
