<script lang="ts">
  import { onMount } from "svelte";
  import { LayoutDashboard, Globe, ShieldCheck, ScrollText, Settings, Users, Sun, Moon, LogOut, Radio } from "lucide-svelte";
  import { session } from "./lib/session.svelte";
  import { router } from "./lib/router.svelte";
  import { theme } from "./lib/theme.svelte";
  import Auth from "./routes/Auth.svelte";
  import Dashboard from "./routes/Dashboard.svelte";
  import Sites from "./routes/Sites.svelte";
  import Certs from "./routes/Certs.svelte";
  import Audits from "./routes/Audits.svelte";
  import SettingsView from "./routes/Settings.svelte";
  import UsersView from "./routes/Users.svelte";

  onMount(() => {
    void session.refresh();
  });

  /** 导航项（顺序即侧边栏顺序；adminOnly 项仅管理员可见）。 */
  const nav = [
    { href: "/", label: "总览", icon: LayoutDashboard, adminOnly: false },
    { href: "/sites", label: "站点", icon: Globe, adminOnly: false },
    { href: "/certs", label: "证书", icon: ShieldCheck, adminOnly: false },
    { href: "/audits", label: "审计", icon: ScrollText, adminOnly: false },
    { href: "/users", label: "用户", icon: Users, adminOnly: true },
    { href: "/settings", label: "设置", icon: Settings, adminOnly: false },
  ];

  /** 当前角色可见的导航项。 */
  const items = $derived(nav.filter((item) => !item.adminOnly || session.user?.role === "admin"));

  /** 依据会话状态约束可见路由：未初始化→初始化页；未登录→登录页。 */
  const view = $derived.by(() => {
    if (!session.ready) return "loading";
    if (!session.initialized) return "setup";
    if (!session.user) return "login";
    const hit = items.find((n) => n.href === router.path);
    return hit ? hit.href : "/";
  });

  /** 页头标题。 */
  const title = $derived(nav.find((n) => n.href === view)?.label ?? "总览");

  // 认证完成后把 /login、/setup 与未知路径归位到总览。
  $effect(() => {
    if (session.user && !items.some((n) => n.href === router.path)) router.replace("/");
  });
</script>

{#if view === "loading"}
  <div class="grid min-h-screen place-items-center">
    <div class="muted text-sm">加载中</div>
  </div>
{:else if view === "setup" || view === "login"}
  <Auth mode={view} />
{:else}
  <div class="flex min-h-screen">
    <aside class="sticky top-0 hidden h-screen w-60 shrink-0 flex-col border-r border-[var(--line)] bg-[var(--surface)] md:flex">
      <div class="flex h-14 items-center gap-2 px-5">
        <Radio size={18} class="text-[var(--primary)]" />
        <span class="text-base font-semibold tracking-tight">Inlet</span>
        <span class="badge badge-neutral ml-auto">v{session.version}</span>
      </div>
      <nav class="flex-1 py-2">
        {#each items as item (item.href)}
          <a href={item.href} class="sidebar-item" class:active={view === item.href}>
            <item.icon size={16} />
            {item.label}
          </a>
        {/each}
      </nav>
      <div class="muted border-t border-[var(--line)] px-5 py-3 text-xs">{session.user?.username}</div>
    </aside>

    <div class="flex min-w-0 flex-1 flex-col">
      <header class="sticky top-0 z-10 flex h-14 items-center justify-between gap-3 border-b border-[var(--line)] bg-[var(--surface)] px-4 md:px-6">
        <div class="flex items-center gap-3">
          <span class="text-base font-semibold">{title}</span>
        </div>
        <div class="flex items-center gap-1.5">
          <button class="btn btn-ghost btn-sm" type="button" onclick={() => theme.toggle()} title="切换主题">
            {#if theme.dark}<Sun size={15} />{:else}<Moon size={15} />{/if}
          </button>
          <button class="btn btn-ghost btn-sm" type="button" onclick={() => void session.logout()}>
            <LogOut size={15} />
            退出
          </button>
        </div>
      </header>

      <nav class="flex gap-1 overflow-x-auto border-b border-[var(--line)] bg-[var(--surface)] px-2 py-2 md:hidden">
        {#each items as item (item.href)}
          <a
            href={item.href}
            class="flex items-center gap-1.5 rounded px-3 py-1.5 text-[13px] font-medium whitespace-nowrap"
            class:bg-[var(--soft)]={view === item.href}
            class:text-[var(--primary)]={view === item.href}
            class:muted={view !== item.href}
          >
            <item.icon size={15} />
            {item.label}
          </a>
        {/each}
      </nav>

      <main class="flex-1 p-4 md:p-6">
        {#if view === "/sites"}
          <Sites />
        {:else if view === "/certs"}
          <Certs />
        {:else if view === "/audits"}
          <Audits />
        {:else if view === "/users"}
          <UsersView />
        {:else if view === "/settings"}
          <SettingsView />
        {:else}
          <Dashboard />
        {/if}
      </main>
    </div>
  </div>
{/if}
