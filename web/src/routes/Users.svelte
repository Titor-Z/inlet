<script lang="ts">
  import { onMount } from "svelte";
  import { Plus, X, KeyRound, Ban, CheckCircle2, Trash2 } from "lucide-svelte";
  import { api, type UserEntry } from "../lib/api";
  import { session } from "../lib/session.svelte";

  let users = $state<UserEntry[]>([]);
  let loaded = $state(false);
  let error = $state<string | null>(null);
  let notice = $state<string | null>(null);

  /** 新建抽屉。 */
  let creating = $state(false);
  let form = $state({ username: "", password: "", role: "viewer" });
  /** 改密抽屉。 */
  let resetting = $state<UserEntry | null>(null);
  let newPassword = $state("");
  let busy = $state(false);
  let formError = $state<string | null>(null);

  onMount(load);

  async function load(): Promise<void> {
    try {
      const data = await api.get<{ users: UserEntry[] }>("/users");
      users = data.users;
    } catch (e) {
      error = e instanceof Error ? e.message : "读取用户失败";
    } finally {
      loaded = true;
    }
  }

  /** 统一提交，失败原因直接展示后端文案。 */
  async function submit(action: () => Promise<void>): Promise<void> {
    busy = true;
    formError = null;
    try {
      await action();
      await load();
    } catch (e) {
      formError = e instanceof Error ? e.message : "操作失败";
    } finally {
      busy = false;
    }
  }

  async function create(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    await submit(async () => {
      await api.post("/users", {
        username: form.username.trim(),
        password: form.password,
        role: form.role,
      });
      creating = false;
      form = { username: "", password: "", role: "viewer" };
      notice = "用户已创建";
    });
  }

  async function resetPassword(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    const target = resetting;
    if (!target) return;
    await submit(async () => {
      await api.patch(`/users/${target.id}`, { password: newPassword });
      resetting = null;
      newPassword = "";
      notice = `已重置 ${target.username} 的密码，其会话已失效`;
    });
  }

  async function toggle(user: UserEntry): Promise<void> {
    await submit(async () => {
      await api.patch(`/users/${user.id}`, { enabled: !user.enabled });
      notice = user.enabled ? `已禁用 ${user.username}` : `已启用 ${user.username}`;
    });
  }

  async function remove(user: UserEntry): Promise<void> {
    if (!confirm(`删除用户 ${user.username}？`)) return;
    await submit(async () => {
      await api.del(`/users/${user.id}`);
      notice = `已删除 ${user.username}`;
    });
  }
</script>

{#if error}
  <div class="card p-4 text-[13px] text-[var(--bad)]">{error}</div>
{:else}
  <div class="space-y-4">
    <div class="flex items-center justify-between">
      <div class="muted text-xs">
        {loaded ? `${users.length} 个用户` : "加载中"}
        {#if notice}<span class="badge badge-ok ml-2">{notice}</span>{/if}
      </div>
      <button class="btn btn-sm" type="button" onclick={() => (creating = true)}>
        <Plus size={15} />
        新建用户
      </button>
    </div>

    <div class="card overflow-x-auto">
      <table class="table">
        <thead>
          <tr>
            <th>用户名</th>
            <th>角色</th>
            <th>状态</th>
            <th>创建时间</th>
            <th class="text-right">操作</th>
          </tr>
        </thead>
        <tbody>
          {#each users as user (user.id)}
            <tr>
              <td class="font-medium">
                {user.username}
                {#if user.username === session.user?.username}
                  <span class="muted ml-2 text-xs">当前</span>
                {/if}
              </td>
              <td><span class="badge" class:badge-ok={user.role === "admin"} class:badge-warn={user.role === "editor"} class:badge-neutral={user.role === "viewer"}>{user.role}</span></td>
              <td>
                {#if user.enabled}
                  <span class="badge badge-ok">启用</span>
                {:else}
                  <span class="badge badge-neutral">禁用</span>
                {/if}
              </td>
              <td class="muted font-mono text-[12px]">{user.created_at.slice(0, 10)}</td>
              <td class="text-right">
                <div class="inline-flex gap-1">
                  <button class="btn btn-ghost btn-sm" type="button" onclick={() => (resetting = user)} title="重置密码">
                    <KeyRound size={14} />
                  </button>
                  <button
                    class="btn btn-ghost btn-sm"
                    type="button"
                    onclick={() => void toggle(user)}
                    title={user.enabled ? "禁用" : "启用"}
                  >
                    {#if user.enabled}<Ban size={14} />{:else}<CheckCircle2 size={14} />{/if}
                  </button>
                  <button class="btn btn-danger btn-sm" type="button" onclick={() => void remove(user)} title="删除">
                    <Trash2 size={14} />
                  </button>
                </div>
              </td>
            </tr>
          {:else}
            <tr>
              <td class="muted py-8 text-center" colspan="5">暂无用户</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  </div>

  {#if creating}
    <div class="fixed inset-0 z-20 flex justify-end bg-black/20" role="presentation" onclick={() => (creating = false)}>
      <form
        class="h-full w-full max-w-[420px] overflow-y-auto border-l border-[var(--line)] bg-[var(--surface)]"
        role="presentation"
        onclick={(e) => e.stopPropagation()}
        onsubmit={create}
      >
        <div class="flex h-14 items-center justify-between border-b border-[var(--line)] px-4">
          <span class="font-semibold">新建用户</span>
          <button class="btn btn-ghost btn-sm" type="button" onclick={() => (creating = false)} aria-label="关闭">
            <X size={15} />
          </button>
        </div>
        <div class="space-y-4 p-4">
          <label class="block">
            <span class="label">用户名</span>
            <input class="field" bind:value={form.username} required maxlength="64" autocomplete="off" />
          </label>
          <label class="block">
            <span class="label">初始密码</span>
            <input class="field" type="password" bind:value={form.password} required minlength="8" autocomplete="new-password" />
          </label>
          <label class="block">
            <span class="label">角色</span>
            <select class="field" bind:value={form.role}>
              <option value="viewer">viewer（只读）</option>
              <option value="editor">editor（站点与证书）</option>
              <option value="admin">admin（全部权限）</option>
            </select>
          </label>
        </div>
        {#if formError}
          <div class="px-4 text-[13px] text-[var(--bad)]">{formError}</div>
        {/if}
        <div class="flex justify-end gap-2 border-t border-[var(--line)] p-4">
          <button class="btn btn-ghost" type="button" onclick={() => (creating = false)}>取消</button>
          <button class="btn" type="submit" disabled={busy}>{busy ? "创建中" : "创建"}</button>
        </div>
      </form>
    </div>
  {/if}

  {#if resetting}
    <div class="fixed inset-0 z-20 flex justify-end bg-black/20" role="presentation" onclick={() => (resetting = null)}>
      <form
        class="h-full w-full max-w-[420px] overflow-y-auto border-l border-[var(--line)] bg-[var(--surface)]"
        role="presentation"
        onclick={(e) => e.stopPropagation()}
        onsubmit={resetPassword}
      >
        <div class="flex h-14 items-center justify-between border-b border-[var(--line)] px-4">
          <span class="font-semibold">重置 {resetting.username} 的密码</span>
          <button class="btn btn-ghost btn-sm" type="button" onclick={() => (resetting = null)} aria-label="关闭">
            <X size={15} />
          </button>
        </div>
        <div class="space-y-4 p-4">
          <label class="block">
            <span class="label">新密码</span>
            <input class="field" type="password" bind:value={newPassword} required minlength="8" autocomplete="new-password" />
          </label>
        </div>
        {#if formError}
          <div class="px-4 text-[13px] text-[var(--bad)]">{formError}</div>
        {/if}
        <div class="flex justify-end gap-2 border-t border-[var(--line)] p-4">
          <button class="btn btn-ghost" type="button" onclick={() => (resetting = null)}>取消</button>
          <button class="btn" type="submit" disabled={busy}>{busy ? "保存中" : "重置密码"}</button>
        </div>
      </form>
    </div>
  {/if}
{/if}
