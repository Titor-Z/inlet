/** 主题模式：跟随系统 / 强制亮 / 强制暗。 */
export type ThemeMode = "system" | "light" | "dark";

const KEY = "inlet.theme";

/** 亮暗主题管理（持久化到 localStorage，首帧由 index.html 预置）。 */
class ThemeStore {
  /** 当前模式。 */
  mode = $state<ThemeMode>("system");
  /** 解析后的实际是否暗色。 */
  dark = $state(false);

  constructor() {
    const saved = localStorage.getItem(KEY) as ThemeMode | null;
    this.mode = saved === "light" || saved === "dark" ? saved : "system";
    this.apply();
    // 跟随系统时监听系统切换。
    matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => {
      if (this.mode === "system") this.apply();
    });
  }

  /** 在 亮/暗 之间切换（脱离 system）。 */
  toggle(): void {
    this.mode = this.dark ? "light" : "dark";
    this.apply();
  }

  /** 应用模式到 <html> 与 localStorage。 */
  private apply(): void {
    this.dark =
      this.mode === "dark" ||
      (this.mode === "system" && matchMedia("(prefers-color-scheme: dark)").matches);
    document.documentElement.classList.toggle("dark", this.dark);
    if (this.mode === "system") localStorage.removeItem(KEY);
    else localStorage.setItem(KEY, this.mode);
  }
}

export const theme = new ThemeStore();
