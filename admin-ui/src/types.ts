export type VerdictKind = "allow" | "warn" | "block";
export type ListType = "allow" | "block";
export type MatchType = "exact_url" | "domain" | "wildcard_subdomain";
export type ReportStatus = "open" | "approved_allowlist" | "confirmed_phishing" | "dismissed";

export interface AdminUser {
  id: string;
  username: string;
  email: string | null;
  role: string;
  last_login_at: string | null;
}

export interface AuthMeResponse {
  user: AdminUser;
  csrf_token: string;
  auto_login?: boolean;
}

export interface HighlightSpan {
  start: number;
  end: number;
  part: string;
  label: string;
}

export interface SandboxStatus {
  enabled: boolean;
  status: string;
  sandbox_url?: string | null;
  timeout_seconds?: number;
  fallback_mode?: string;
}

export interface OverviewResponse {
  counts: {
    total: number;
    allow: number;
    warn: number;
    block: number;
    open_fp_reports: number;
  };
  top_flagged_domains: Array<{
    domain: string;
    count: number;
    last_seen: string;
  }>;
  recent_blocks: Array<{
    id: string;
    normalized_url: string;
    registrable_domain: string;
    risk_score: number;
    source: string;
    created_at: string;
  }>;
  active_model: {
    version: string;
    is_starter: boolean;
    activated_at: string | null;
  } | null;
  cache: {
    backend: string;
    entries?: number;
    ttl_seconds: number;
  };
  sandbox: SandboxStatus;
}

export interface VerdictSummary {
  id: string;
  normalized_url: string;
  host: string;
  registrable_domain: string;
  verdict: VerdictKind;
  risk_score: number;
  source: string;
  model_version: string | null;
  is_starter_model: boolean;
  cache_hit: boolean;
  admin_label: string | null;
  plain_reasons: string[];
  latency_ms: number;
  created_at: string;
}

export interface VerdictDetail extends VerdictSummary {
  highlights: HighlightSpan[];
  technical_details: {
    url_hash: string;
    client_ip: string;
    features: Record<string, number>;
    contributions: Record<string, number>;
    sandbox: Record<string, unknown> | null;
    matched_rule: RuleItem | null;
  };
}

export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface RuleItem {
  id: string;
  list_type: ListType;
  match_type: MatchType;
  pattern: string;
  host_scope: string;
  note: string;
  source: string;
  is_active: boolean;
  created_at: string;
  updated_at: string;
}

export interface RuleImportResponse {
  created: number;
  skipped: number;
  errors: string[];
}

export interface ReportItem {
  id: string;
  verdict_id: string | null;
  normalized_url: string;
  registrable_domain: string;
  user_note: string;
  status: ReportStatus;
  resolution_note: string | null;
  created_rule_id: string | null;
  created_at: string;
  resolved_at: string | null;
}

export interface ModelMetrics {
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  roc_auc: number;
  fpr: number;
  confusion_matrix: [[number, number], [number, number]];
  split_strategy?: string;
  train_size?: number;
  test_size?: number;
  domain_overlap_count?: number;
  feature_count?: number;
}

export interface ModelItem {
  version: string;
  status: "candidate" | "active" | "archived";
  is_starter: boolean;
  algorithm: string;
  artifact_path: string;
  artifact_sha256: string;
  feature_schema_version: string;
  warn_threshold: number;
  block_threshold: number;
  training_sources: Record<string, unknown>;
  metrics: ModelMetrics;
  created_at: string;
  activated_at: string | null;
  notes: string;
}

export interface ModelCompareResponse {
  active: ModelItem | null;
  candidate: ModelItem;
  deltas: Record<string, number | null>;
}

export interface ApiKeyItem {
  id: string;
  name: string;
  key_prefix: string;
  rate_limit_per_min: number;
  is_active: boolean;
  last_used_at: string | null;
  created_at: string;
  revoked_at: string | null;
}

export interface ApiKeyCreateResponse extends ApiKeyItem {
  plaintext_key: string;
}

export interface AuditLogItem {
  id: number;
  admin_username: string;
  action: string;
  target_type: string;
  target_id: string | null;
  details: Record<string, unknown>;
  ip_address: string;
  created_at: string;
}

export interface SecurityIndicator {
  id: string;
  category: string;
  severity: "high" | "medium" | "low" | "info";
  weight: number;
  title: string;
  description: string;
}

export interface PublicScanResponse {
  original_url: string;
  normalized_url: string;
  host: string;
  verdict: VerdictKind;
  prediction: "SAFE" | "SUSPICIOUS" | "PHISHING";
  risk_score: number;
  risk_score_100: number;
  risk_level: "LOW" | "MEDIUM" | "HIGH";
  ml_confidence: number;
  ml_score_100: number;
  rule_score_100: number;
  domain_status: "official_brand" | "reserved_invalid" | "ip_literal" | "standard";
  is_simulated_domain: boolean;
  source: string;
  reasons: string[];
  security_indicators: SecurityIndicator[];
  feature_analysis: Record<string, unknown>;
  score_breakdown: {
    formula: string;
    ml_score_100: number;
    ml_confidence_raw?: number;
    rule_score_100: number;
    strong_signal_families?: number;
    floor_applied: string;
    final_score_100: number;
  };
  highlights: HighlightSpan[];
  model_version: string;
  is_starter_model: boolean;
}

export interface ExtensionMetaResponse {
  available: boolean;
  version?: string;
  filename?: string;
  size_bytes?: number;
  size_kb?: number;
  file_count?: number;
  sha256?: string;
}
