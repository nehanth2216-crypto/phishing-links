import { ClientVerdictCache } from "./cache";
import {
  checkUrlWithPolicy,
  submitFalsePositive,
  testApiConnection,
  warmServerHealth,
} from "./checker";
import {
  CLOUD_API_URL,
  extractDisplayHost,
  getSkipReason,
  loadConfig,
  normalizeBaseUrl,
  normalizeComparableUrl,
  saveUserConfig,
} from "./config";
import type { CheckOutcome, PendingVerdict, TabRiskState } from "./types";

const cache = new ClientVerdictCache();
const tabStates = new Map<number, TabRiskState>();
const lastInterstitialUrl = new Map<number, string>();
const PENDING_PREFIX = "pending:";
const TAB_RISK_PREFIX = "tabRisk:";
const PASSIVE_SCAN_TIMEOUT_MS = 45000;

async function safeSetBadge(
  tabId: number,
  text: string,
  color: string,
  title: string
): Promise<void> {
  try {
    await chrome.action.setBadgeText({ tabId, text });
    if (text) {
      await chrome.action.setBadgeBackgroundColor({ tabId, color });
      if (typeof chrome.action.setBadgeTextColor === "function") {
        await chrome.action.setBadgeTextColor({ tabId, color: "#ffffff" });
      }
    }
    await chrome.action.setTitle({ tabId, title });
  } catch {
    // Tab may have been closed while scanning.
  }
}

async function applyTabBadge(tabId: number, state: TabRiskState): Promise<void> {
  const host = state.host || extractDisplayHost(state.url);
  switch (state.status) {
    case "paused":
      await safeSetBadge(tabId, "OFF", "#475569", "LinkSentinel AI — Protection paused");
      return;
    case "scanning":
      await safeSetBadge(tabId, "…", "#6366f1", `LinkSentinel AI — Scanning ${host}…`);
      return;
    case "safe": {
      const score = typeof state.score100 === "number" ? String(state.score100) : "0";
      await safeSetBadge(
        tabId,
        score,
        "#16a34a",
        `LinkSentinel AI — Safe (${score}/100): ${host}`
      );
      return;
    }
    case "suspicious": {
      const score = typeof state.score100 === "number" ? String(state.score100) : "!";
      await safeSetBadge(
        tabId,
        score,
        "#d97706",
        `LinkSentinel AI — Suspicious (${score}/100): ${host}`
      );
      return;
    }
    case "phishing": {
      const score = typeof state.score100 === "number" ? String(state.score100) : "!";
      await safeSetBadge(
        tabId,
        score,
        "#dc2626",
        `LinkSentinel AI — Phishing (${score}/100): ${host}`
      );
      return;
    }
    case "skipped":
      await safeSetBadge(
        tabId,
        "",
        "#475569",
        `LinkSentinel AI — ${state.skipReason || "Not scanned"}`
      );
      return;
    case "error":
      await safeSetBadge(
        tabId,
        "!",
        "#d97706",
        `LinkSentinel AI — ${state.errorMessage || "Scan unavailable"}`
      );
      return;
  }
}

async function saveTabState(state: TabRiskState): Promise<void> {
  tabStates.set(state.tabId, state);
  try {
    await chrome.storage.session.set({ [`${TAB_RISK_PREFIX}${state.tabId}`]: state });
  } catch {
    // Ignore transient session-storage errors.
  }
}

async function readTabState(tabId: number): Promise<TabRiskState | null> {
  const mem = tabStates.get(tabId);
  if (mem) return mem;
  try {
    const key = `${TAB_RISK_PREFIX}${tabId}`;
    const stored = await chrome.storage.session.get(key);
    const val = stored[key] as TabRiskState | undefined;
    if (val) {
      tabStates.set(tabId, val);
      return val;
    }
  } catch {
    // Ignore session-storage read failures.
  }
  return null;
}

async function removeTabState(tabId: number): Promise<void> {
  tabStates.delete(tabId);
  lastInterstitialUrl.delete(tabId);
  try {
    await chrome.storage.session.remove(`${TAB_RISK_PREFIX}${tabId}`);
  } catch {
    // Ignore cleanup errors.
  }
}

async function clearAllTabStates(): Promise<void> {
  tabStates.clear();
  lastInterstitialUrl.clear();
  try {
    const all = await chrome.storage.session.get(null);
    const keys = Object.keys(all).filter((k) => k.startsWith(TAB_RISK_PREFIX));
    if (keys.length) {
      await chrome.storage.session.remove(keys);
    }
  } catch {
    // Ignore cleanup errors.
  }
}

function stateFromOutcome(tabId: number, rawUrl: string, outcome: CheckOutcome): TabRiskState {
  const host = extractDisplayHost(rawUrl);
  if (outcome.errorMessage) {
    return {
      tabId,
      url: rawUrl,
      host,
      status: "error",
      reasons: [],
      errorMessage: outcome.errorMessage,
      checkedAt: Date.now(),
    };
  }
  const prediction = outcome.prediction;
  const status =
    prediction === "PHISHING" || outcome.verdict === "block"
      ? "phishing"
      : prediction === "SUSPICIOUS" || outcome.verdict === "warn"
      ? "suspicious"
      : "safe";
  return {
    tabId,
    url: rawUrl,
    host,
    status,
    verdict: outcome.verdict,
    prediction: prediction || (status === "phishing" ? "PHISHING" : status === "suspicious" ? "SUSPICIOUS" : "SAFE"),
    score100: outcome.score100,
    riskLevel: outcome.riskLevel,
    reasons: outcome.reasons || [],
    highlights: outcome.highlights,
    source: outcome.source,
    modelVersion: outcome.modelVersion,
    isStarterModel: outcome.isStarterModel,
    isSimulatedDomain: outcome.isSimulatedDomain,
    bypassed: outcome.bypassed,
    checkedAt: Date.now(),
  };
}

async function storeAndOpenInterstitial(tabId: number, pending: PendingVerdict): Promise<void> {
  const norm = normalizeComparableUrl(pending.targetUrl) || pending.targetUrl;
  lastInterstitialUrl.set(tabId, norm);
  await chrome.storage.session.set({ [`${PENDING_PREFIX}${pending.token}`]: pending });
  const target = chrome.runtime.getURL(`interstitial.html?id=${encodeURIComponent(pending.token)}`);
  await chrome.tabs.update(tabId, { url: target });
}

function isStateFresh(state: TabRiskState | null, rawUrl: string, ttlSeconds: number): boolean {
  if (!state) return false;
  if (state.status === "error" || state.status === "scanning") return false;
  const stateNorm = normalizeComparableUrl(state.url) || state.url;
  const targetNorm = normalizeComparableUrl(rawUrl) || rawUrl;
  if (stateNorm !== targetNorm) return false;
  return Date.now() - state.checkedAt < Math.max(10, ttlSeconds) * 1000;
}

async function scanTab(
  tabId: number,
  rawUrl: string,
  options: {
    force?: boolean;
    allowInterstitial?: boolean;
    blockOnlyInterstitial?: boolean;
    passiveTimeout?: boolean;
  } = {}
): Promise<TabRiskState> {
  const { config } = await loadConfig();
  const host = extractDisplayHost(rawUrl);

  if (!config.enabled) {
    const paused: TabRiskState = {
      tabId,
      url: rawUrl,
      host,
      status: "paused",
      reasons: [],
      checkedAt: Date.now(),
    };
    await saveTabState(paused);
    await applyTabBadge(tabId, paused);
    return paused;
  }

  const skipReason = getSkipReason(rawUrl, config.apiBaseUrl);
  if (skipReason) {
    // Keep the warning/block badge visible while viewing our own interstitial page.
    if (rawUrl.startsWith(chrome.runtime.getURL("interstitial.html"))) {
      const existing = await readTabState(tabId);
      if (existing && (existing.status === "phishing" || existing.status === "suspicious")) {
        await applyTabBadge(tabId, existing);
        return existing;
      }
    }
    const skipped: TabRiskState = {
      tabId,
      url: rawUrl,
      host,
      status: "skipped",
      reasons: [],
      skipReason,
      checkedAt: Date.now(),
    };
    await saveTabState(skipped);
    await applyTabBadge(tabId, skipped);
    return skipped;
  }

  if (!options.force && !options.allowInterstitial && !options.blockOnlyInterstitial) {
    const existing = await readTabState(tabId);
    if (isStateFresh(existing, rawUrl, config.cacheTtlSeconds)) {
      await applyTabBadge(tabId, existing!);
      return existing!;
    }
  }

  const scanning: TabRiskState = {
    tabId,
    url: rawUrl,
    host,
    status: "scanning",
    reasons: [],
    checkedAt: Date.now(),
  };
  await saveTabState(scanning);
  await applyTabBadge(tabId, scanning);

  const timeoutMs = options.passiveTimeout
    ? Math.max(config.requestTimeoutMs, PASSIVE_SCAN_TIMEOUT_MS)
    : config.requestTimeoutMs;

  const outcome = await checkUrlWithPolicy(rawUrl, config, cache, {
    timeoutMs,
    bypassCache: Boolean(options.force),
    ignoreBypass: Boolean(options.force),
  });

  const finalState = stateFromOutcome(tabId, rawUrl, outcome);

  // Guard against stale async completion if the tab navigated elsewhere mid-request.
  let stillCurrent = true;
  try {
    const liveTab = await chrome.tabs.get(tabId);
    if (liveTab.url) {
      const liveNorm = normalizeComparableUrl(liveTab.url) || liveTab.url;
      const targetNorm = normalizeComparableUrl(rawUrl) || rawUrl;
      if (liveNorm !== targetNorm && !liveTab.url.startsWith(chrome.runtime.getURL("interstitial.html"))) {
        stillCurrent = false;
      }
    }
  } catch {
    stillCurrent = false;
  }

  if (stillCurrent) {
    await saveTabState(finalState);
    await applyTabBadge(tabId, finalState);
  }

  const targetNorm = normalizeComparableUrl(rawUrl) || rawUrl;
  const shouldOpenInterstitial =
    outcome.action === "interstitial" &&
    Boolean(outcome.pending) &&
    lastInterstitialUrl.get(tabId) !== targetNorm &&
    (options.allowInterstitial ||
      (options.blockOnlyInterstitial && outcome.pending?.verdict === "block"));

  if (shouldOpenInterstitial && outcome.pending) {
    await storeAndOpenInterstitial(tabId, outcome.pending);
  }

  return finalState;
}

async function scanActiveTab(windowId?: number, force = false): Promise<TabRiskState | null> {
  const queryInfo: chrome.tabs.QueryInfo =
    typeof windowId === "number" && windowId >= 0
      ? { active: true, windowId }
      : { active: true, currentWindow: true };
  const tabs = await chrome.tabs.query(queryInfo);
  const tab = tabs[0];
  if (!tab || tab.id === undefined) return null;
  return scanTab(tab.id, tab.url || "", {
    force,
    allowInterstitial: false,
    passiveTimeout: true,
  });
}

async function scanOpenTabsOnBoot(): Promise<void> {
  const { config } = await loadConfig();
  if (config.apiBaseUrl) {
    void warmServerHealth(config.apiBaseUrl);
  }
  const tabs = await chrome.tabs.query({});
  // Scan active tabs first, then remaining open tabs (capped gently to avoid bursts).
  const ordered = [...tabs].sort((a, b) => Number(Boolean(b.active)) - Number(Boolean(a.active)));
  const targets = ordered.filter((t) => t.id !== undefined).slice(0, 15);
  for (const tab of targets) {
    if (tab.id !== undefined) {
      void scanTab(tab.id, tab.url || "", {
        allowInterstitial: false,
        passiveTimeout: true,
      });
    }
  }
}

// Warm server and score open tabs whenever the browser starts or extension installs/reloads.
chrome.runtime.onStartup.addListener(() => {
  void scanOpenTabsOnBoot();
});

chrome.runtime.onInstalled.addListener(() => {
  void scanOpenTabsOnBoot();
});

// Clear cached verdicts whenever server URL, API key, or enabled state changes.
chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName !== "local") return;
  if (changes.apiBaseUrl || changes.apiKey || changes.enabled || changes.failPolicy) {
    cache.clear();
    void clearAllTabStates().then(() => scanActiveTab(undefined, false));
  }
});

// Enforce checks on top-level navigations (typed URLs, bookmarks, redirects, _blank tabs).
chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (details.frameId !== 0 || details.tabId < 0) return;
  lastInterstitialUrl.delete(details.tabId);
  void scanTab(details.tabId, details.url, {
    allowInterstitial: true,
    passiveTimeout: false,
  });
});

// Track client-side SPA URL changes (React/Next/Gmail/etc.) and keep risk badge current.
chrome.webNavigation.onHistoryStateUpdated.addListener((details) => {
  if (details.frameId !== 0 || details.tabId < 0) return;
  void scanTab(details.tabId, details.url, {
    allowInterstitial: false,
    passiveTimeout: true,
  });
});

// Catch tab URL changes (including JS redirects) and ensure every loaded site has a risk badge.
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.url) {
    void scanTab(tabId, changeInfo.url, {
      allowInterstitial: false,
      blockOnlyInterstitial: true,
      passiveTimeout: true,
    });
    return;
  }
  if (changeInfo.status === "complete" && tab.url) {
    void scanTab(tabId, tab.url, {
      allowInterstitial: false,
      passiveTimeout: true,
    });
  }
});

// Update toolbar badge immediately when switching tabs.
chrome.tabs.onActivated.addListener(({ tabId }) => {
  void chrome.tabs
    .get(tabId)
    .then((tab) =>
      scanTab(tabId, tab.url || "", {
        allowInterstitial: false,
        passiveTimeout: true,
      })
    )
    .catch(() => {
      // Tab closed before lookup completed.
    });
});

// Update active tab risk factor when switching browser windows.
chrome.windows.onFocusChanged.addListener((windowId) => {
  if (windowId === chrome.windows.WINDOW_ID_NONE) return;
  void scanActiveTab(windowId, false);
});

chrome.tabs.onRemoved.addListener((tabId) => {
  void removeTabState(tabId);
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message.type !== "string") {
    return false;
  }

  if (message.type === "CHECK_CLICK" && typeof message.url === "string") {
    void (async () => {
      const { config } = await loadConfig();
      if (!config.enabled || getSkipReason(message.url, config.apiBaseUrl)) {
        sendResponse({ action: "allow" });
        return;
      }
      const outcome = await checkUrlWithPolicy(message.url, config, cache, {
        timeoutMs: config.requestTimeoutMs,
      });
      if (sender.tab?.id !== undefined) {
        const state = stateFromOutcome(sender.tab.id, message.url, outcome);
        if (outcome.action === "interstitial" && outcome.pending) {
          await saveTabState(state);
          await applyTabBadge(sender.tab.id, state);
          await storeAndOpenInterstitial(sender.tab.id, outcome.pending);
          sendResponse({ action: "blocked" });
          return;
        }
        if (outcome.errorMessage) {
          await applyTabBadge(sender.tab.id, state);
        }
      }
      sendResponse({ action: "allow" });
    })();
    return true;
  }

  if (message.type === "GET_PENDING_VERDICT" && typeof message.token === "string") {
    void (async () => {
      const key = `${PENDING_PREFIX}${message.token}`;
      const stored = await chrome.storage.session.get(key);
      sendResponse({ pending: (stored[key] as PendingVerdict | undefined) || null });
    })();
    return true;
  }

  if (message.type === "PROCEED_ANYWAY" && typeof message.url === "string") {
    void (async () => {
      const norm = normalizeComparableUrl(message.url);
      if (!norm) {
        sendResponse({ ok: false });
        return;
      }
      cache.addBypass(norm);
      cache.addBypass(message.url);
      if (typeof message.token === "string") {
        await chrome.storage.session.remove(`${PENDING_PREFIX}${message.token}`);
      }
      sendResponse({ ok: true, targetUrl: norm });
    })();
    return true;
  }

  if (message.type === "REPORT_FP" && typeof message.url === "string") {
    void (async () => {
      const { config } = await loadConfig();
      const result = await submitFalsePositive(
        config,
        typeof message.verdictId === "string" ? message.verdictId : null,
        message.url,
        typeof message.note === "string" ? message.note : ""
      );
      sendResponse(result);
    })();
    return true;
  }

  if (message.type === "GET_STATUS") {
    void (async () => {
      const resolved = await loadConfig();
      const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
      const activeTab = tabs[0];
      let tabState: TabRiskState | null = null;
      if (activeTab?.id !== undefined) {
        tabState = await readTabState(activeTab.id);
        const tabUrl = activeTab.url || "";
        if (tabState && tabState.url !== tabUrl) {
          tabState = null;
        }
      }
      sendResponse({
        ...resolved,
        cacheSize: cache.size(),
        activeTab: activeTab?.id !== undefined
          ? { id: activeTab.id, url: activeTab.url || "" }
          : null,
        tabState,
      });
    })();
    return true;
  }

  if (message.type === "SCAN_TAB") {
    void (async () => {
      let tabId = typeof message.tabId === "number" ? message.tabId : undefined;
      let url = typeof message.url === "string" ? message.url : undefined;
      if (tabId === undefined || url === undefined) {
        const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
        const tab = tabs[0];
        if (!tab || tab.id === undefined) {
          sendResponse({ tabState: null, cacheSize: cache.size() });
          return;
        }
        tabId = tab.id;
        url = tab.url || "";
      }
      const tabState = await scanTab(tabId, url, {
        force: Boolean(message.force),
        allowInterstitial: false,
        passiveTimeout: true,
      });
      sendResponse({ tabState, cacheSize: cache.size() });
    })();
    return true;
  }

  if (message.type === "CLEAR_CACHE") {
    cache.clear();
    void clearAllTabStates()
      .then(() => scanActiveTab(undefined, true))
      .then((tabState) => sendResponse({ ok: true, tabState, cacheSize: cache.size() }));
    return true;
  }

  if (message.type === "SWITCH_TO_CLOUD") {
    void (async () => {
      const { managedKeys } = await loadConfig();
      if (managedKeys.apiBaseUrl) {
        sendResponse({ ok: false, message: "Server URL is locked by enterprise policy." });
        return;
      }
      await saveUserConfig({ apiBaseUrl: CLOUD_API_URL, apiKey: "" });
      cache.clear();
      await clearAllTabStates();
      const tabState = await scanActiveTab(undefined, true);
      sendResponse({ ok: true, tabState, apiBaseUrl: CLOUD_API_URL });
    })();
    return true;
  }

  if (message.type === "MANUAL_SCAN" && typeof message.url === "string") {
    void (async () => {
      const { config } = await loadConfig();
      const skipReason = getSkipReason(message.url, config.apiBaseUrl);
      if (skipReason) {
        sendResponse({ action: "allow", errorMessage: skipReason });
        return;
      }
      const outcome = await checkUrlWithPolicy(message.url, { ...config, enabled: true }, cache, {
        bypassCache: true,
        ignoreBypass: true,
        timeoutMs: Math.max(config.requestTimeoutMs, PASSIVE_SCAN_TIMEOUT_MS),
      });
      sendResponse(outcome);
    })();
    return true;
  }

  if (message.type === "TEST_CONNECTION") {
    void (async () => {
      const url =
        typeof message.apiBaseUrl === "string"
          ? normalizeBaseUrl(message.apiBaseUrl)
          : (await loadConfig()).config.apiBaseUrl;
      const result = await testApiConnection(url);
      sendResponse(result);
    })();
    return true;
  }

  return false;
});
