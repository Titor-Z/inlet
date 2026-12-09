<script lang="ts">
  import { Radio } from "lucide-svelte";
  import { session } from "../lib/session.svelte";

  /** setup：首次创建管理员；login：常规登录。 */
  let { mode }: { mode: "setup" | "login" } = $props();
  let username = $state("");
  let password = $state("");

  /** 提交（初始化后自动登录）。 */
  async function submit(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (mode === "setup") await session.setup(username.trim(), password);
    else await session.login(username.trim(), password);
    password = "";
  }
</script>

<div class="grid min-h-screen place-items-center bg-[var(--bg)] px-4">
  <form class="card w-full max-w-[360px] space-y-4 p-6" onsubmit={submit}>
    <div class="flex items-center gap-2">
      <Radio size={18} class="text-[var(--primary)]" />
      <span class="text-base font-semibold tracking-[0.08em]">INLET</span>
      <span class="muted ml-auto text-xs">{mode === "setup" ? "初始化" : "登录"}</span>
    </div>

    <label class="block">
      <span class="label">用户名</span>
      <input class="field" bind:value={username} autocomplete="username" required />
    </label>
    <label class="block">
      <span class="label">密码</span>
      <input
        class="field"
        bind:value={password}
        type="password"
        autocomplete={mode === "setup" ? "new-password" : "current-password"}
        required
      />
    </label>

    {#if session.error}
      <div class="text-[13px] text-[var(--bad)]">{session.error}</div>
    {/if}

    <button class="btn w-full" type="submit" disabled={session.busy}>
      {mode === "setup" ? "创建管理员" : "登录"}
    </button>
  </form>
</div>
