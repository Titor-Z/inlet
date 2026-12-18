/** 后端统一包体。 */
type Envelope<T> = { ok: true; data: T } | { ok: false; message: string };

/** 接口错误（携带 HTTP 状态码，便于区分 401/403/400）。 */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

/** 当前会话的 CSRF token（写请求随头下发）。 */
let csrfToken = "";

export function setCsrf(token: string): void {
  csrfToken = token;
}

/** 会话失效时的回调（由 session store 注册）。 */
let onUnauthorized: (() => void) | null = null;

export function setUnauthorizedHandler(fn: () => void): void {
  onUnauthorized = fn;
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (csrfToken) headers["X-CSRF-Token"] = csrfToken;

  const res = await fetch(`/api${path}`, {
    method,
    credentials: "same-origin",
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });

  let payload: Envelope<T>;
  try {
    payload = (await res.json()) as Envelope<T>;
  } catch {
    throw new ApiError(res.status, "响应解析失败");
  }

  if (!payload.ok) {
    if (res.status === 401) onUnauthorized?.();
    throw new ApiError(res.status, payload.message);
  }
  return payload.data;
}

export const api = {
  get: <T>(path: string) => request<T>("GET", path),
  post: <T>(path: string, body?: unknown) => request<T>("POST", path, body),
  put: <T>(path: string, body?: unknown) => request<T>("PUT", path, body),
  patch: <T>(path: string, body?: unknown) => request<T>("PATCH", path, body),
  del: <T>(path: string) => request<T>("DELETE", path),
};

/** 面板用户（后端已剔除密码哈希）。 */
export interface UserEntry {
  id: string;
  username: string;
  role: string;
  enabled: boolean;
  created_at: string;
}

/** 运行设置（端口 + 默认代理行为）。 */
export interface RuntimeSettings {
  http_port: number;
  https_port: number;
  connect_timeout_secs: number;
  upstream_timeout_secs: number;
  max_body_mb: number;
  gzip: string;
  websocket: boolean;
  forward_headers: boolean;
  memory_events: number;
  suspicious_404_window_secs: number;
  suspicious_404_threshold: number;
  retention_days: number;
  max_file_mb: number;
  listen: { http: string; https: string; admin: string };
}

/** 当前用户的登录会话。 */
export interface SessionEntry {
  id: string;
  created_at: string;
  expires_at: string;
  current: boolean;
}

/** 上游条目。 */
export interface UpstreamEntry {
  url: string;
  weight: number;
  backup: boolean;
}

/** 站点可编辑字段（与后端 SiteInput 对应）。 */
export interface SiteInput {
  name: string;
  enabled: boolean;
  host: string;
  host_wildcard: string;
  host_regex: string;
  path_prefix: string;
  url: string;
  upstreams: UpstreamEntry[];
  https_mode: string;
  cert_name: string;
  redirect_http: boolean;
  websocket: boolean;
  gzip: string;
}

/** 站点摘要（后端裁剪后的展示字段）。 */
export interface SiteSummary {
  name: string;
  enabled: boolean;
  host: string | null;
  host_wildcard: string | null;
  host_regex: string | null;
  path_prefix: string | null;
  path_wildcard: string | null;
  path_regex: string | null;
  upstream: string;
  upstreams: UpstreamEntry[];
  websocket: boolean;
  gzip: string;
  https_mode: string;
  cert_name: string | null;
  redirect_http: boolean;
}

/** ACME 运行状态。 */
export interface AcmeStatus {
  state: "idle" | "running" | "error" | string;
  detail: string;
  last_error: string;
  updated_at: string;
  last_attempt_at: string;
  next_check_at: string;
}

/** 证书摘要（来自 .nodb 真源）。 */
export interface CertSummary {
  site: string;
  domain: string;
  source: string;
  status: string;
  not_after: string;
  days_left: number | null;
  last_error: string;
}

/** 证书页条目（含引用关系）。 */
export interface CertEntry {
  name: string;
  domain: string;
  source: string;
  status: string;
  not_before: string;
  not_after: string;
  days_left: number | null;
  last_error: string;
  referenced_by: string[];
}

/** 面板状态（总览数据源）。 */
export interface PanelStatus {
  version: string;
  listen: { http: string; https: string; admin: string };
  config: { http: number; https: number; admin: string };
  acme: {
    enabled: boolean;
    email: string;
    mode: string;
    renew_before_days: number;
    status: AcmeStatus;
  };
  certs: CertSummary[];
  sites: SiteSummary[];
  db: string;
}

/** 当前会话信息。 */
export interface MeResponse {
  initialized: boolean;
  version: string;
  user: { username: string; role: string; csrf: string } | null;
}

/** 审核记录。 */
export interface AuditRecord {
  id: string;
  at: string;
  actor: string;
  action: string;
  detail: string;
}

/** 单条访问事件（代理转发的事实记录）。 */
export interface AccessEvent {
  seq: number;
  at: string;
  ip: string;
  via: string;
  host: string;
  method: string;
  path: string;
  status: number;
  duration_ms: number;
  site: string;
  upstream: string;
  ua: string;
  tls: boolean;
  rules: string[];
}

/** 单条可疑事件（规则命中的客观事实）。 */
export interface SuspiciousEvent {
  seq: number;
  at: string;
  ip: string;
  host: string;
  path: string;
  rule: string;
  detail: string;
}

/** 计数条目（Top 列表/状态分布）。 */
export interface CountEntry {
  name: string;
  count: number;
}

/** 访问时间桶（按分钟）。 */
export interface TimeBucket {
  minute: string;
  count: number;
  errors: number;
  avg_ms: number;
}

/** 访问洞察概览统计。 */
export interface TrafficStats {
  total: number;
  memory: number;
  suspicious: number;
  unique_ips: number;
  not_found: number;
  errors_4xx: number;
  errors_5xx: number;
  avg_duration_ms: number;
  top_ips: CountEntry[];
  top_paths: CountEntry[];
  statuses: CountEntry[];
  sites: CountEntry[];
  upstreams: CountEntry[];
  latency: CountEntry[];
  buckets: TimeBucket[];
  capture_body: boolean;
}

/** 归档存储概览。 */
export interface TrafficStorage {
  dates: string[];
  files: number;
  bytes: number;
  retention_days: number;
  max_file_mb: number;
  memory_capacity: number;
}

/** 历史查询结果。 */
export interface TrafficQueryResult {
  items: AccessEvent[];
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
}
