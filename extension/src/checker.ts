import type {
  CheckApiResponse,
  CheckOutcome,
  ExtensionConfig,
  HealthResult,
  PredictionKind,
  RiskLevelKind,
} from "./types";
import type { ClientVerdictCache } from "./cache";
import { normalizeComparableUrl } from "./config";

export interface CheckOptions {
  timeoutMs?: number;
  bypassCache?: boolean;
  ignoreBypass?: boolean;
}

const inFlightChecks = new Map<string, Promise<CheckOutcome>>();
const lastWarmPingAt = new Map<string, number>();
const WARM_PING_COOLDOWN_MS = 30_000;

function randomToken(): string {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function failOutcome(
  config: ExtensionConfig,
  targetUrl: string,
  reason: string,
  isTimeout = false
): CheckOutcome {
  if (config.failPolicy === "closed") {
    return {
      action: "interstitial",
      errorMessage: reason,
      isTimeout,
      pending: {
        token: randomToken(),
        targetUrl,
        verdict: "warn",
        reasons: [
          reason,
          "Your organization's link-safety policy warns when the checker cannot be reached.",
        ],
        highlights: [],
        verdictId: null,
        isStarterModel: false,
        allowProceed: true,
        isFailClosedFallback: true,
        createdAt: Date.now(),
      },
    };
  }
  return { action: "allow", errorMessage: reason, isTimeout };
}

function derivePrediction(verdict: CheckApiResponse["verdict"], score100?: number): PredictionKind {
  if (verdict === "block" || (typeof score100 === "number" && score100 >= 70)) return "PHISHING";
  if (verdict === "warn" || (typeof score100 === "number" && score100 >= 30)) return "SUSPICIOUS";
  return "SAFE";
}

function deriveRiskLevel(prediction: PredictionKind): RiskLevelKind {
  if (prediction === "PHISHING") return "HIGH";
  if (prediction === "SUSPICIOUS") return "MEDIUM";
  return "LOW";
}

function toOutcome(
  data: CheckApiResponse,
  rawUrl: string,
  config: ExtensionConfig,
  bypassed = false
): CheckOutcome {
  const score100 =
    typeof data.risk_score_100 === "number"
      ? Math.max(0, Math.min(100, Math.round(data.risk_score_100)))
      : typeof data.risk_score === "number"
      ? Math.max(0, Math.min(100, Math.round(data.risk_score * 100)))
      : undefined;
  const prediction = data.prediction || derivePrediction(data.verdict, score100);
  const riskLevel = data.risk_level || deriveRiskLevel(prediction);
  const reasons =
    Array.isArray(data.reasons) && data.reasons.length
      ? data.reasons
      : prediction === "SAFE"
      ? ["This URL appears safe based on the available analysis."]
      : ["This link showed signs commonly seen in phishing websites."];
  const highlights = Array.isArray(data.highlights) ? data.highlights : [];
  const verdictId = data.verdict_id || null;
  const isStarterModel = Boolean(data.is_starter_model);
  const isSimulatedDomain = Boolean(data.is_simulated_domain);

  if (data.verdict === "allow" || bypassed) {
    return {
      action: "allow",
      verdict: data.verdict,
      prediction,
      score100,
      riskLevel,
      reasons,
      highlights,
      source: data.source,
      modelVersion: data.model_version ?? null,
      isStarterModel,
      isSimulatedDomain,
      verdictId,
      bypassed,
    };
  }

  return {
    action: "interstitial",
    verdict: data.verdict,
    prediction,
    score100,
    riskLevel,
    reasons,
    highlights,
    source: data.source,
    modelVersion: data.model_version ?? null,
    isStarterModel,
    isSimulatedDomain,
    verdictId,
    bypassed: false,
    pending: {
      token: randomToken(),
      targetUrl: data.normalized_url || rawUrl,
      verdict: data.verdict,
      prediction,
      score100,
      riskLevel,
      reasons,
      highlights,
      verdictId,
      isStarterModel,
      isSimulatedDomain,
      allowProceed: data.verdict === "warn" ? true : config.allowProceedOnBlock,
      isFailClosedFallback: false,
      createdAt: Date.now(),
    },
  };
}

export async function checkUrlWithPolicy(
  rawUrl: string,
  config: ExtensionConfig,
  cache: ClientVerdictCache,
  options: CheckOptions = {}
): Promise<CheckOutcome> {
  const normalizedKey = normalizeComparableUrl(rawUrl) || rawUrl;

  if (!config.enabled) {
    return { action: "allow" };
  }

  const isBypassed = !options.ignoreBypass && cache.isBypassed(normalizedKey);
  if (isBypassed) {
    const bypassedCached = cache.get(normalizedKey);
    if (bypassedCached) {
      return toOutcome(bypassedCached, rawUrl, config, true);
    }
    return { action: "allow", bypassed: true };
  }

  if (!config.apiBaseUrl) {
    return failOutcome(
      config,
      rawUrl,
      "LinkSentinel AI is missing a server URL. Open Options to configure it."
    );
  }

  if (!options.bypassCache) {
    const cached = cache.get(normalizedKey);
    if (cached) {
      return toOutcome(cached, rawUrl, config, false);
    }
  }

  // Use authenticated /api/v1/check when an organization API key is configured;
  // otherwise use rate-limited URL-only /api/v1/public-scan so downloaded installs work immediately.
  const useAuthenticatedCheck = Boolean(config.apiKey);
  const flightKey = `${config.apiBaseUrl}|${useAuthenticatedCheck ? "auth" : "pub"}|${normalizedKey}`;
  if (!options.bypassCache) {
    const existing = inFlightChecks.get(flightKey);
    if (existing) {
      return existing;
    }
  }

  const endpoint = useAuthenticatedCheck
    ? `${config.apiBaseUrl}/api/v1/check`
    : `${config.apiBaseUrl}/api/v1/public-scan`;
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (useAuthenticatedCheck) {
    headers["X-API-Key"] = config.apiKey;
  }
  const body = useAuthenticatedCheck
    ? { url: rawUrl, context: { source: "extension" } }
    : { url: rawUrl };
  const timeoutMs = Math.max(500, Math.min(60000, options.timeoutMs ?? config.requestTimeoutMs));

  let run: Promise<CheckOutcome> | undefined;
  run = (async (): Promise<CheckOutcome> => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const resp = await fetch(endpoint, {
        method: "POST",
        headers,
        body: JSON.stringify(body),
        signal: controller.signal,
      });

      if (resp.status === 429) {
        return failOutcome(config, rawUrl, "LinkSentinel AI check limit was reached temporarily.");
      }
      if (resp.status === 401) {
        return failOutcome(config, rawUrl, "Your LinkSentinel AI API key was rejected or revoked.");
      }
      if (resp.status === 400) {
        return failOutcome(config, rawUrl, "This website address could not be parsed for scanning.");
      }
      if (!resp.ok) {
        return failOutcome(
          config,
          rawUrl,
          `Unable to verify this link right now (server error ${resp.status}).`
        );
      }

      const data = (await resp.json()) as CheckApiResponse;
      // Cache short-lived verdicts locally to avoid duplicate calls from click + webNavigation + tab events.
      cache.set(normalizedKey, data, config.cacheTtlSeconds);
      return toOutcome(data, rawUrl, config, false);
    } catch (err) {
      const isTimeout = err instanceof DOMException && err.name === "AbortError";
      return failOutcome(
        config,
        rawUrl,
        isTimeout
          ? "LinkSentinel AI timed out (free server may be waking up — try Rescan in a few seconds)."
          : "Unable to reach the LinkSentinel AI server.",
        isTimeout
      );
    } finally {
      clearTimeout(timer);
      if (run && inFlightChecks.get(flightKey) === run) {
        inFlightChecks.delete(flightKey);
      }
    }
  })();

  if (!options.bypassCache) {
    inFlightChecks.set(flightKey, run);
  }
  return run;
}

/**
 * Lightweight background health ping to wake sleeping free-tier servers on browser open.
 */
export async function warmServerHealth(apiBaseUrl: string): Promise<void> {
  if (!apiBaseUrl) return;
  const now = Date.now();
  const prev = lastWarmPingAt.get(apiBaseUrl) ?? 0;
  if (now - prev < WARM_PING_COOLDOWN_MS) return;
  lastWarmPingAt.set(apiBaseUrl, now);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 50000);
  try {
    await fetch(`${apiBaseUrl}/api/v1/health`, { signal: controller.signal });
  } catch {
    // Best-effort warm-up only.
  } finally {
    clearTimeout(timer);
  }
}

export async function testApiConnection(apiBaseUrl: string, timeoutMs = 45000): Promise<HealthResult> {
  if (!apiBaseUrl) {
    return { ok: false, statusText: "Server URL is empty or invalid." };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(`${apiBaseUrl}/api/v1/health`, { signal: controller.signal });
    if (!resp.ok) {
      return { ok: false, statusText: `Server responded with HTTP ${resp.status}.` };
    }
    const body = (await resp.json()) as {
      status?: string;
      active_model?: { version?: string; is_starter?: boolean } | null;
      sandbox?: { status?: string };
    };
    return {
      ok: body.status === "ok",
      statusText: body.status === "ok" ? "Connected successfully." : `Server status: ${body.status || "degraded"}`,
      modelVersion: body.active_model?.version,
      isStarterModel: Boolean(body.active_model?.is_starter),
      sandboxStatus: body.sandbox?.status,
    };
  } catch (err) {
    const isTimeout = err instanceof DOMException && err.name === "AbortError";
    return {
      ok: false,
      statusText: isTimeout ? "Connection timed out (server may still be waking up)." : "Could not reach server.",
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function submitFalsePositive(
  config: ExtensionConfig,
  verdictId: string | null,
  url: string,
  note: string
): Promise<{ ok: boolean; message: string }> {
  if (!config.apiBaseUrl || !config.apiKey) {
    return { ok: false, message: "Add an organization API key in Options to send false-positive reports to IT." };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), config.requestTimeoutMs);
  try {
    const resp = await fetch(`${config.apiBaseUrl}/api/v1/reports`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-API-Key": config.apiKey,
      },
      body: JSON.stringify({
        verdict_id: verdictId,
        url,
        note: note.trim().slice(0, 500),
      }),
      signal: controller.signal,
    });
    if (!resp.ok) {
      return { ok: false, message: `Report could not be sent (HTTP ${resp.status}).` };
    }
    return { ok: true, message: "Sent to your IT administrator for review." };
  } catch {
    return { ok: false, message: "Could not reach the server to submit your report." };
  } finally {
    clearTimeout(timer);
  }
}
