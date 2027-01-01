import type {
  ApiKeyCreateResponse,
  ApiKeyItem,
  AuditLogItem,
  AuthMeResponse,
  ExtensionMetaResponse,
  ListType,
  MatchType,
  ModelCompareResponse,
  ModelItem,
  OverviewResponse,
  PaginatedResponse,
  PublicScanResponse,
  ReportItem,
  RuleImportResponse,
  RuleItem,
  SandboxStatus,
  VerdictDetail,
  VerdictSummary,
} from "./types";

const API_BASE = (import.meta.env.VITE_API_BASE_URL || "").replace(/\/+$/, "");

let csrfToken: string | null = null;

export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

export class ApiClientError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method || "GET").toUpperCase();
  const headers = new Headers(init.headers);
  if (!(init.body instanceof FormData) && init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (["POST", "PATCH", "PUT", "DELETE"].includes(method) && csrfToken) {
    headers.set("X-CSRF-Token", csrfToken);
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    method,
    headers,
    credentials: "same-origin",
  });

  if (res.status === 204) {
    return undefined as T;
  }

  const contentType = res.headers.get("Content-Type") || "";
  if (!res.ok) {
    if (contentType.includes("application/json")) {
      const data = await res.json().catch(() => null);
      const err = data?.error;
      throw new ApiClientError(
        res.status,
        err?.code || "http_error",
        err?.message || `Request failed (${res.status}).`
      );
    }
    throw new ApiClientError(res.status, "http_error", `Request failed (${res.status}).`);
  }

  return (await res.json()) as T;
}

export const api = {
  me: () => request<AuthMeResponse>("/api/v1/admin/auth/me"),
  login: (username: string, password: string) =>
    request<AuthMeResponse>("/api/v1/admin/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),
  logout: () => request<void>("/api/v1/admin/auth/logout", { method: "POST" }),

  overview: () => request<OverviewResponse>("/api/v1/admin/overview"),

  verdicts: (params: { q?: string; verdict?: string; source?: string; page?: number; page_size?: number }) => {
    const sp = new URLSearchParams();
    if (params.q) sp.set("q", params.q);
    if (params.verdict) sp.set("verdict", params.verdict);
    if (params.source) sp.set("source", params.source);
    sp.set("page", String(params.page || 1));
    sp.set("page_size", String(params.page_size || 25));
    return request<PaginatedResponse<VerdictSummary>>(`/api/v1/admin/verdicts?${sp.toString()}`);
  },
  verdictDetail: (id: string) => request<VerdictDetail>(`/api/v1/admin/verdicts/${encodeURIComponent(id)}`),

  rules: (params: { list_type?: string; q?: string } = {}) => {
    const sp = new URLSearchParams();
    if (params.list_type) sp.set("list_type", params.list_type);
    if (params.q) sp.set("q", params.q);
    const qs = sp.toString();
    return request<RuleItem[]>(`/api/v1/admin/rules${qs ? `?${qs}` : ""}`);
  },
  createRule: (body: { list_type: ListType; match_type: MatchType; pattern: string; note: string }) =>
    request<RuleItem>("/api/v1/admin/rules", { method: "POST", body: JSON.stringify(body) }),
  updateRule: (
    id: string,
    body: Partial<{ list_type: ListType; match_type: MatchType; pattern: string; note: string; is_active: boolean }>
  ) =>
    request<RuleItem>(`/api/v1/admin/rules/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  deleteRule: (id: string) =>
    request<void>(`/api/v1/admin/rules/${encodeURIComponent(id)}`, { method: "DELETE" }),
  importRulesCsv: (file: File) => {
    const form = new FormData();
    form.append("file", file);
    return request<RuleImportResponse>("/api/v1/admin/rules/import", {
      method: "POST",
      body: form,
    });
  },
  exportRulesCsvUrl: `${API_BASE}/api/v1/admin/rules/export`,

  reports: (statusFilter = "") => {
    const qs = statusFilter ? `?status=${encodeURIComponent(statusFilter)}` : "";
    return request<ReportItem[]>(`/api/v1/admin/reports${qs}`);
  },
  resolveReport: (
    id: string,
    body: { action: "approve_allowlist" | "confirm_phishing" | "dismiss"; match_type?: MatchType; note?: string }
  ) =>
    request<ReportItem>(`/api/v1/admin/reports/${encodeURIComponent(id)}/resolve`, {
      method: "POST",
      body: JSON.stringify(body),
    }),

  models: () => request<ModelItem[]>("/api/v1/admin/models"),
  compareModels: (candidate: string, active?: string) => {
    const sp = new URLSearchParams({ candidate });
    if (active) sp.set("active", active);
    return request<ModelCompareResponse>(`/api/v1/admin/models/compare?${sp.toString()}`);
  },
  activateModel: (version: string) =>
    request<ModelItem>(`/api/v1/admin/models/${encodeURIComponent(version)}/activate`, { method: "POST" }),
  rollbackModel: (version: string) =>
    request<ModelItem>(`/api/v1/admin/models/${encodeURIComponent(version)}/rollback`, { method: "POST" }),

  apiKeys: () => request<ApiKeyItem[]>("/api/v1/admin/api-keys"),
  createApiKey: (name: string, rate_limit_per_min: number) =>
    request<ApiKeyCreateResponse>("/api/v1/admin/api-keys", {
      method: "POST",
      body: JSON.stringify({ name, rate_limit_per_min }),
    }),
  revokeApiKey: (id: string) =>
    request<ApiKeyItem>(`/api/v1/admin/api-keys/${encodeURIComponent(id)}/revoke`, { method: "POST" }),

  auditLogs: (page = 1, page_size = 25) =>
    request<PaginatedResponse<AuditLogItem>>(`/api/v1/admin/audit-logs?page=${page}&page_size=${page_size}`),
  sandboxStatus: () => request<SandboxStatus>("/api/v1/admin/settings/sandbox"),

  publicScan: (url: string) =>
    request<PublicScanResponse>("/api/v1/public-scan", {
      method: "POST",
      body: JSON.stringify({ url, context: { source: "landing" } }),
    }),
  extensionMeta: () => request<ExtensionMetaResponse>("/api/v1/extension/meta"),
  extensionDownloadUrl: `${API_BASE}/api/v1/extension/download`,
};
