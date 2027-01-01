import type { CheckApiResponse, ExtensionConfig, HealthResult, PendingVerdict } from "./types";
import type { ClientVerdictCache } from "./cache";
import { normalizeComparableUrl } from "./config";

function randomToken(): string {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function failOutcome(
  config: ExtensionConfig,
  targetUrl: string,
  reason: string
): { action: "allow" | "interstitial"; pending?: PendingVerdict; errorMessage: string } {
  if (config.failPolicy === "closed") {
    return {
      action: "interstitial",
      errorMessage: reason,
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
  return { action: "allow", errorMessage: reason };
}

export async function checkUrlWithPolicy(
  rawUrl: string,
  config: ExtensionConfig,
  cache: ClientVerdictCache
): Promise<{ action: "allow" | "interstitial"; pending?: PendingVerdict; errorMessage?: string }> {
  const normalizedKey = normalizeComparableUrl(rawUrl) || rawUrl;

  if (!config.enabled || cache.isBypassed(normalizedKey)) {
    return { action: "allow" };
  }

  if (!config.apiBaseUrl || !config.apiKey) {
    return failOutcome(
      config,
      rawUrl,
      "LinkSentinel AI is not yet configured with a server URL and API key."
    );
  }

  const cached = cache.get(normalizedKey);
  if (cached) {
    return toOutcome(cached, rawUrl, config);
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), config.requestTimeoutMs);
  try {
    const resp = await fetch(`${config.apiBaseUrl}/api/v1/check`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-API-Key": config.apiKey,
      },
      body: JSON.stringify({ url: rawUrl, context: { source: "extension" } }),
      signal: controller.signal,
    });

    if (resp.status === 429) {
      return failOutcome(config, rawUrl, "LinkSentinel AI check limit was reached temporarily.");
    }
    if (resp.status === 401) {
      return failOutcome(config, rawUrl, "Your LinkSentinel AI API key was rejected or revoked.");
    }
    if (!resp.ok) {
      return failOutcome(
        config,
        rawUrl,
        `Unable to verify this link right now (server error ${resp.status}).`
      );
    }

    const data = (await resp.json()) as CheckApiResponse;
    // Cache short-lived verdicts locally to avoid duplicate calls from click + webNavigation.
    cache.set(normalizedKey, data, config.cacheTtlSeconds);
    return toOutcome(data, rawUrl, config);
  } catch (err) {
    const isTimeout = err instanceof DOMException && err.name === "AbortError";
    return failOutcome(
      config,
      rawUrl,
      isTimeout
        ? "LinkSentinel AI took too long to respond while checking this link."
        : "Unable to reach your organization's LinkSentinel AI server."
    );
  } finally {
    clearTimeout(timer);
  }
}

function toOutcome(
  data: CheckApiResponse,
  rawUrl: string,
  config: ExtensionConfig
): { action: "allow" | "interstitial"; pending?: PendingVerdict } {
  if (data.verdict === "allow") {
    return { action: "allow" };
  }
  return {
    action: "interstitial",
    pending: {
      token: randomToken(),
      targetUrl: data.normalized_url || rawUrl,
      verdict: data.verdict,
      reasons: Array.isArray(data.reasons) && data.reasons.length
        ? data.reasons
        : ["This link showed signs commonly seen in phishing websites."],
      highlights: Array.isArray(data.highlights) ? data.highlights : [],
      verdictId: data.verdict_id || null,
      isStarterModel: Boolean(data.is_starter_model),
      allowProceed: data.verdict === "warn" ? true : config.allowProceedOnBlock,
      isFailClosedFallback: false,
      createdAt: Date.now(),
    },
  };
}

export async function testApiConnection(apiBaseUrl: string, timeoutMs = 4000): Promise<HealthResult> {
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
      statusText: isTimeout ? "Connection timed out." : "Could not reach server.",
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
    return { ok: false, message: "Extension is missing server URL or API key." };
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
