<script lang="ts">
  import { onMount } from "svelte";
  import { api, type PanelStatus } from "../lib/api";

  let enabled = $state(false);
  let email = $state("");
  let mode = $state("production");
  let renewDays = $state(30);
  let loaded = $state(false);
  let busy = $state(false);
  let saved = $state(false);
  let error = $state<string | null>(null);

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
  });

  /** 保存到 inlet.toml 并热生效。 */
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
</script>

<form class="card max-w-2xl" onsubmit={save}>
  <div class="card-head">
    <span>证书自动化</span>
    <span class="muted text-xs">Let's Encrypt · HTTP-01</span>
  </div>

  <div class="space-y-4 p-4">
    <label class="flex items-center justify-between gap-4">
      <span>启用自动签发</span>
      <input class="h-4 w-4 cursor-pointer accent-[var(--primary)]" type="checkbox" bind:checked={enabled} />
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
      <button class="btn" type="submit" disabled={busy || !loaded}>保存</button>
      {#if saved}
        <span class="badge badge-ok">已保存并生效</span>
      {/if}
      {#if error}
        <span class="text-[13px] text-[var(--bad)]">{error}</span>
      {/if}
    </div>
  </div>
</form>
