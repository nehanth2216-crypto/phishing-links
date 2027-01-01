import type { ExtensionConfig, FailPolicy, ManagedKeys, ResolvedConfig } from "./types";

export const CLOUD_API_URL = "https://linksentinel-ai.onrender.com";

export const DEFAULT_CONFIG: ExtensionConfig = {
  enabled: true,
  apiBaseUrl: CLOUD_API_URL,
  apiKey: "",
  failPolicy: "open",
  requestTimeoutMs: 12000,
  cacheTtlSeconds: 120,
  allowProceedOnBlock: true,
};

const SKIPPED_PROTOCOLS = new Set([
  "chrome:",
  "chrome-extension:",
  "chrome-search:",
  "chrome-untrusted:",
  "edge:",
  "brave:",
  "opera:",
  "vivaldi:",
  "arc:",
  "moz-extension:",
  "about:",
  "file:",
  "view-source:",
  "devtools:",
  "data:",
  "blob:",
  "javascript:",
]);

export function normalizeBaseUrl(raw: string): string {
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (!trimmed) return "";
  try {
    const u = new URL(trimmed);
    if (u.protocol !== "http:" && u.protocol !== "https:") return "";
    return `${u.origin}${u.pathname === "/" ? "" : u.pathname}`;
  } catch {
    return "";
  }
}

export function normalizeComparableUrl(raw: string): string | null {
  try {
    const u = new URL(raw);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    u.hash = "";
    return u.toString();
  } catch {
    return null;
  }
}

export function extractDisplayHost(rawUrl: string): string {
  if (!rawUrl) return "No URL";
  try {
    const u = new URL(rawUrl);
    if (u.hostname) return u.hostname;
    return `${u.protocol}${u.pathname}`.slice(0, 64) || rawUrl.slice(0, 64);
  } catch {
    return rawUrl.slice(0, 64);
  }
}

export function isLocalhostUrl(rawUrl: string): boolean {
  if (!rawUrl) return false;
  try {
    const h = new URL(rawUrl).hostname.toLowerCase();
    return h === "127.0.0.1" || h === "localhost" || h === "::1" || h === "[::1]";
  } catch {
    return false;
  }
}

/**
 * Returns a plain-English reason if a URL must NOT be sent to the backend,
 * or null if it should be live-scanned.
 * Strictly skips internal browser schemes and the configured LinkSentinel AI server itself.
 */
export function getSkipReason(rawUrl: string, apiBaseUrl: string): string | null {
  if (!rawUrl) {
    return "No website address in this tab.";
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return "This tab does not contain a standard web address.";
  }
  if (SKIPPED_PROTOCOLS.has(parsed.protocol)) {
    return "Internal browser page — not scanned for privacy.";
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return "Only http:// and https:// websites are scanned.";
  }
  if (apiBaseUrl) {
    try {
      const apiOrigin = new URL(apiBaseUrl).origin;
      if (parsed.origin === apiOrigin) {
        return "Your LinkSentinel AI server page — skipped automatically.";
      }
    } catch {
      // Ignore invalid base URL here; checker handles missing/bad server config.
    }
  }
  return null;
}

export function shouldSkipUrl(rawUrl: string, apiBaseUrl: string): boolean {
  return getSkipReason(rawUrl, apiBaseUrl) !== null;
}

function clampInt(val: unknown, fallback: number, min: number, max: number): number {
  const num = typeof val === "number" ? Math.round(val) : fallback;
  if (!Number.isFinite(num)) return fallback;
  return Math.min(max, Math.max(min, num));
}

function asFailPolicy(val: unknown, fallback: FailPolicy): FailPolicy {
  return val === "closed" || val === "open" ? val : fallback;
}

async function readManaged(): Promise<Partial<ExtensionConfig>> {
  try {
    if (!chrome.storage?.managed) return {};
    return (await chrome.storage.managed.get(null)) as Partial<ExtensionConfig>;
  } catch {
    return {};
  }
}

export async function loadConfig(): Promise<ResolvedConfig> {
  const [localRaw, managedRaw] = await Promise.all([
    chrome.storage.local.get(Object.keys(DEFAULT_CONFIG)),
    readManaged(),
  ]);

  const managedKeys: ManagedKeys = {};
  const merged: ExtensionConfig = {
    enabled:
      typeof localRaw.enabled === "boolean" ? localRaw.enabled : DEFAULT_CONFIG.enabled,
    apiBaseUrl:
      typeof localRaw.apiBaseUrl === "string"
        ? normalizeBaseUrl(localRaw.apiBaseUrl)
        : DEFAULT_CONFIG.apiBaseUrl,
    apiKey: typeof localRaw.apiKey === "string" ? localRaw.apiKey.trim() : DEFAULT_CONFIG.apiKey,
    failPolicy: asFailPolicy(localRaw.failPolicy, DEFAULT_CONFIG.failPolicy),
    requestTimeoutMs: clampInt(
      localRaw.requestTimeoutMs,
      DEFAULT_CONFIG.requestTimeoutMs,
      500,
      60000
    ),
    cacheTtlSeconds: clampInt(
      localRaw.cacheTtlSeconds,
      DEFAULT_CONFIG.cacheTtlSeconds,
      10,
      300
    ),
    allowProceedOnBlock:
      typeof localRaw.allowProceedOnBlock === "boolean"
        ? localRaw.allowProceedOnBlock
        : DEFAULT_CONFIG.allowProceedOnBlock,
  };

  // Enterprise managed policy strictly takes precedence over user-editable settings.
  for (const key of Object.keys(DEFAULT_CONFIG) as Array<keyof ExtensionConfig>) {
    if (managedRaw[key] !== undefined) {
      managedKeys[key] = true;
      if (key === "apiBaseUrl" && typeof managedRaw[key] === "string") {
        merged.apiBaseUrl = normalizeBaseUrl(managedRaw[key]);
      } else if (key === "apiKey" && typeof managedRaw[key] === "string") {
        merged.apiKey = managedRaw[key].trim();
      } else if (key === "failPolicy") {
        merged.failPolicy = asFailPolicy(managedRaw[key], merged.failPolicy);
      } else if (key === "requestTimeoutMs") {
        merged.requestTimeoutMs = clampInt(managedRaw[key], merged.requestTimeoutMs, 500, 60000);
      } else if (key === "cacheTtlSeconds") {
        merged.cacheTtlSeconds = clampInt(managedRaw[key], merged.cacheTtlSeconds, 10, 300);
      } else if (key === "enabled" && typeof managedRaw[key] === "boolean") {
        merged.enabled = managedRaw[key];
      } else if (key === "allowProceedOnBlock" && typeof managedRaw[key] === "boolean") {
        merged.allowProceedOnBlock = managedRaw[key];
      }
    }
  }

  return { config: merged, managedKeys };
}

export async function saveUserConfig(partial: Partial<ExtensionConfig>): Promise<void> {
  const { managedKeys } = await loadConfig();
  const safeUpdate: Partial<ExtensionConfig> = {};
  for (const [k, v] of Object.entries(partial)) {
    if (!managedKeys[k]) {
      if (k === "apiBaseUrl" && typeof v === "string") {
        safeUpdate.apiBaseUrl = normalizeBaseUrl(v);
      } else if (k === "apiKey" && typeof v === "string") {
        safeUpdate.apiKey = v.trim();
      } else {
        (safeUpdate as Record<string, unknown>)[k] = v;
      }
    }
  }
  await chrome.storage.local.set(safeUpdate);
}
