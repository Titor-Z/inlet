/** 极简 history 路由：仅需支持 4 个页面，避免引入路由库。 */
class RouterStore {
  /** 当前路径。 */
  path = $state("/");

  constructor() {
    this.path = location.pathname;
    addEventListener("popstate", () => {
      this.path = location.pathname;
    });
    // 拦截站内链接点击，避免整页刷新。
    document.addEventListener("click", (event) => {
      const target = event.target as HTMLElement | null;
      const anchor = target?.closest("a");
      if (!anchor) return;
      const href = anchor.getAttribute("href");
      if (!href || anchor.target === "_blank" || href.startsWith("http")) return;
      event.preventDefault();
      this.navigate(href);
    });
  }

  /** 跳转（写入 history）。 */
  navigate(path: string): void {
    if (path === this.path) return;
    history.pushState({}, "", path);
    this.path = path;
  }

  /** 替换当前历史（用于登录后跳转）。 */
  replace(path: string): void {
    history.replaceState({}, "", path);
    this.path = path;
  }
}

export const router = new RouterStore();
