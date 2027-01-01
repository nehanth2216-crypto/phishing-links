export type FailPolicy = "open" | "closed";
export type VerdictKind = "allow" | "warn" | "block";
export type PredictionKind = "SAFE" | "SUSPICIOUS" | "PHISHING";
export type RiskLevelKind = "LOW" | "MEDIUM" | "HIGH";
export type TabScanStatus =
  | "scanning"
  | "safe"
  | "suspicious"
  | "phishing"
  | "skipped"
  | "paused"
  | "error";

export interface ExtensionConfig {
  enabled: boolean;
  apiBaseUrl: string;
  apiKey: string;
  failPolicy: FailPolicy;
  requestTimeoutMs: number;
  cacheTtlSeconds: number;
  allowProceedOnBlock: boolean;
}

export interface ManagedKeys {
  [key: string]: boolean;
}

export interface ResolvedConfig {
  config: ExtensionConfig;
  managedKeys: ManagedKeys;
}

export interface HighlightSpan {
  start: number;
  end: number;
  part: string;
  label: string;
}

export interface SecurityIndicator {
  id: string;
  category: string;
  severity: "high" | "medium" | "low" | "info";
  weight: number;
  title: string;
  description: string;
}

export interface CheckApiResponse {
  verdict_id: string;
  original_url?: string;
  normalized_url: string;
  host?: string;
  verdict: VerdictKind;
  prediction?: "SAFE" | "SUSPICIOUS" | "PHISHING";
  risk_score: number;
  risk_score_100?: number;
  risk_level?: "LOW" | "MEDIUM" | "HIGH";
  ml_confidence?: number | null;
  ml_score_100?: number | null;
  rule_score_100?: number;
  domain_status?: string;
  is_simulated_domain?: boolean;
  source: string;
  cached: boolean;
  reasons: string[];
  security_indicators?: SecurityIndicator[];
  feature_analysis?: Record<string, unknown>;
  score_breakdown?: Record<string, unknown>;
  highlights: HighlightSpan[];
  model_version: string | null;
  is_starter_model: boolean;
  sandbox: {
    status: string;
    signals_applied: boolean;
  };
  checked_at: string;
}

export interface PendingVerdict {
  token: string;
  targetUrl: string;
  verdict: "warn" | "block";
  prediction?: PredictionKind;
  score100?: number;
  riskLevel?: RiskLevelKind;
  reasons: string[];
  highlights: HighlightSpan[];
  verdictId: string | null;
  isStarterModel: boolean;
  isSimulatedDomain?: boolean;
  allowProceed: boolean;
  isFailClosedFallback: boolean;
  createdAt: number;
}

export interface CheckOutcome {
  action: "allow" | "interstitial";
  verdict?: VerdictKind;
  prediction?: PredictionKind;
  score100?: number;
  riskLevel?: RiskLevelKind;
  reasons?: string[];
  highlights?: HighlightSpan[];
  source?: string;
  modelVersion?: string | null;
  isStarterModel?: boolean;
  isSimulatedDomain?: boolean;
  verdictId?: string | null;
  bypassed?: boolean;
  isTimeout?: boolean;
  pending?: PendingVerdict;
  errorMessage?: string;
}

export interface TabRiskState {
  tabId: number;
  url: string;
  host: string;
  status: TabScanStatus;
  verdict?: VerdictKind;
  prediction?: PredictionKind;
  score100?: number;
  riskLevel?: RiskLevelKind;
  reasons: string[];
  highlights?: HighlightSpan[];
  source?: string;
  modelVersion?: string | null;
  isStarterModel?: boolean;
  isSimulatedDomain?: boolean;
  bypassed?: boolean;
  errorMessage?: string;
  skipReason?: string;
  checkedAt: number;
}

export interface HealthResult {
  ok: boolean;
  statusText: string;
  modelVersion?: string;
  isStarterModel?: boolean;
  sandboxStatus?: string;
}
