import { api, setCsrf, setUnauthorizedHandler, type MeResponse } from "./api";

/** 当前登录用户。 */
interface User {
  username: string;
  role: string;
}

/** 会话状态机：初始化检测、登录、登出。 */
class SessionStore {
  /** 是否已向后端确认过状态。 */
  ready = $state(false);
  /** 是否已完成管理员初始化。 */
  initialized = $state(false);
  /** 后端版本号（服务端单一来源，未登录也可读）。 */
  version = $state("");
  /** 当前用户（null 表示未登录）。 */
  user = $state<User | null>(null);
  /** 最近一次失败原因。 */
  error = $state<string | null>(null);
  /** 提交中标志（禁用按钮）。 */
  busy = $state(false);

  constructor() {
    // 任意接口返回 401 时清空本地会话，交给路由跳回登录页。
    setUnauthorizedHandler(() => {
      this.user = null;
      setCsrf("");
    });
  }

  /** 拉取会话状态（首屏与每次操作后可用）。 */
  async refresh(): Promise<void> {
    try {
      const me = await api.get<MeResponse>("/auth/me");
      this.initialized = me.initialized;
      this.version = me.version;
      this.user = me.user ? { username: me.user.username, role: me.user.role } : null;
      setCsrf(me.user?.csrf ?? "");
    } finally {
      this.ready = true;
    }
  }

  /** 首次创建管理员并自动登录。 */
  async setup(username: string, password: string): Promise<boolean> {
    return this.run(async () => {
      await api.post("/auth/setup", { username, password });
      const login = await api.post<{ user: { username: string; role: string; csrf: string } }>(
        "/auth/login",
        { username, password },
      );
      this.applyLogin(login.user);
    });
  }

  /** 登录。 */
  async login(username: string, password: string): Promise<boolean> {
    return this.run(async () => {
      const login = await api.post<{ user: { username: string; role: string; csrf: string } }>(
        "/auth/login",
        { username, password },
      );
      this.applyLogin(login.user);
    });
  }

  /** 登出（服务端同时失效会话）。 */
  async logout(): Promise<void> {
    try {
      await api.post("/auth/logout");
    } finally {
      this.user = null;
      setCsrf("");
    }
  }

  /** 统一处理提交状态与错误提示。 */
  private async run(action: () => Promise<void>): Promise<boolean> {
    this.busy = true;
    this.error = null;
    try {
      await action();
      return true;
    } catch (e) {
      this.error = e instanceof Error ? e.message : "操作失败";
      return false;
    } finally {
      this.busy = false;
    }
  }

  /** 写入登录结果。 */
  private applyLogin(user: { username: string; role: string; csrf: string }): void {
    this.initialized = true;
    this.user = { username: user.username, role: user.role };
    setCsrf(user.csrf);
  }
}

export const session = new SessionStore();
