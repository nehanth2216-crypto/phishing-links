import { ClientVerdictCache } from "./cache";
import { checkUrlWithPolicy, submitFalsePositive, testApiConnection } from "./checker";
import { loadConfig, normalizeBaseUrl, normalizeComparableUrl, shouldSkipUrl } from "./config";
import type { PendingVerdict } from "./types";

const cache = new ClientVerdictCache();
const PENDING_PREFIX = "pending:";

async function updateBadge(enabled: boolean, hasError = false): Promise<void> {
  if (hasError) {
    await chrome.action.setBadgeText({ text: "!" });
    await chrome.action.setBadgeBackgroundColor({ color: "#d97706" });
    return;
  }
  await chrome.action.setBadgeText({ text: enabled ? "" : "OFF" });
  await chrome.action.setBadgeBackgroundColor({ color: "#475569" });
}

async function storeAndOpenInterstitial(tabId: number, pending: PendingVerdict): Promise<void> {
  await chrome.storage.session.set({ [`${PENDING_PREFIX}${pending.token}`]: pending });
  const target = chrome.runtime.getURL(`interstitial.html?id=${encodeURIComponent(pending.token)}`);
  await chrome.tabs.update(tabId, { url: target });
}

// Enforce checks on top-level navigations (typed URLs, bookmarks, redirects, _blank tabs).
chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (details.frameId !== 0 || details.tabId < 0) return;

  void (async () => {
    const { config } = await loadConfig();
    if (!config.enabled) {
      await updateBadge(false);
      return;
    }
    if (shouldSkipUrl(details.url, config.apiBaseUrl)) return;

    const outcome = await checkUrlWithPolicy(details.url, config, cache);
    await updateBadge(true, Boolean(outcome.errorMessage));
    if (outcome.action === "interstitial" && outcome.pending) {
      await storeAndOpenInterstitial(details.tabId, outcome.pending);
    }
  })();
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message.type !== "string") {
    return false;
  }

  if (message.type === "CHECK_CLICK" && typeof message.url === "string") {
    void (async () => {
      const { config } = await loadConfig();
      if (!config.enabled || shouldSkipUrl(message.url, config.apiBaseUrl)) {
        sendResponse({ action: "allow" });
        return;
      }
      const outcome = await checkUrlWithPolicy(message.url, config, cache);
      await updateBadge(config.enabled, Boolean(outcome.errorMessage));
      if (outcome.action === "interstitial" && outcome.pending && sender.tab?.id !== undefined) {
        await storeAndOpenInterstitial(sender.tab.id, outcome.pending);
        sendResponse({ action: "blocked" });
        return;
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
      sendResponse({
        ...resolved,
        cacheSize: cache.size(),
      });
    })();
    return true;
  }

  if (message.type === "CLEAR_CACHE") {
    cache.clear();
    sendResponse({ ok: true });
    return false;
  }

  if (message.type === "MANUAL_SCAN" && typeof message.url === "string") {
    void (async () => {
      const { config } = await loadConfig();
      const outcome = await checkUrlWithPolicy(message.url, { ...config, enabled: true }, cache);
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
