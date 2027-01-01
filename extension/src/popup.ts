import { isLocalhostUrl, saveUserConfig } from "./config";
import type {
  CheckOutcome,
  ExtensionConfig,
  HealthResult,
  ManagedKeys,
  TabRiskState,
} from "./types";

let currentConfig: ExtensionConfig | null = null;
let currentManaged: ManagedKeys = {};
let activeTabInfo: { id: number; url: string } | null = null;

function plainSummary(kind: "safe" | "suspicious" | "phishing"): string {
  if (kind === "phishing") {
    return "Phishing indicators detected! Avoid opening this link.";
  }
  if (kind === "suspicious") {
    return "This URL contains suspicious characteristics. Proceed with caution.";
  }
  return "This URL appears safe based on the available analysis.";
}

function renderModePill(config: ExtensionConfig, managed: ManagedKeys): void {
  const pill = document.getElementById("status-pill")!;
  const toggle = document.getElementById("toggle-enabled") as HTMLInputElement;

  if (!config.enabled) {
    pill.textContent = "Paused";
    pill.className = "pill pill-off";
  } else if (config.apiKey) {
    pill.textContent = "Protected";
    pill.className = "pill";
  } else {
    pill.textContent = "Live Scan";
    pill.className = "pill pill-preview";
  }
  toggle.checked = config.enabled;
  toggle.disabled = Boolean(managed.enabled);
}

function renderTabCard(state: TabRiskState | null, fallbackUrl: string): void {
  const card = document.getElementById("tab-card")!;
  const hostEl = document.getElementById("tab-host")!;
  const scoreEl = document.getElementById("tab-score")!;
  const tierEl = document.getElementById("tab-tier-pill")!;
  const barEl = document.getElementById("tab-risk-bar") as HTMLElement;
  const msgEl = document.getElementById("tab-message")!;
  const reasonsEl = document.getElementById("tab-reasons")!;
  const metaEl = document.getElementById("tab-meta")!;
  const fixRow = document.getElementById("localhost-fix")!;

  reasonsEl.textContent = "";
  reasonsEl.classList.add("hidden");
  metaEl.textContent = "";
  metaEl.classList.add("hidden");
  fixRow.classList.add("hidden");

  if (!state) {
    card.className = "risk-card scanning";
    hostEl.textContent = fallbackUrl || "Active tab";
    hostEl.title = fallbackUrl || "";
    scoreEl.textContent = "—";
    tierEl.className = "tier-pill scanning";
    tierEl.textContent = "Scanning…";
    barEl.style.width = "0%";
    barEl.className = "risk-bar-fill";
    msgEl.textContent = "Checking this website address for risk factors…";
    return;
  }

  hostEl.textContent = state.host || state.url || "Active tab";
  hostEl.title = state.url || "";

  if (state.status === "paused") {
    card.className = "risk-card muted";
    scoreEl.textContent = "—";
    tierEl.className = "tier-pill muted";
    tierEl.textContent = "Paused";
    barEl.style.width = "0%";
    barEl.className = "risk-bar-fill";
    msgEl.textContent = "Automatic live risk scanning is turned off.";
    return;
  }

  if (state.status === "skipped") {
    card.className = "risk-card muted";
    scoreEl.textContent = "—";
    tierEl.className = "tier-pill muted";
    tierEl.textContent = "Not Scanned";
    barEl.style.width = "0%";
    barEl.className = "risk-bar-fill";
    msgEl.textContent = state.skipReason || "Internal browser page — not scanned for privacy.";
    return;
  }

  if (state.status === "scanning") {
    card.className = "risk-card scanning";
    scoreEl.textContent = "…";
    tierEl.className = "tier-pill scanning";
    tierEl.textContent = "Scanning…";
    barEl.style.width = "20%";
    barEl.className = "risk-bar-fill scanning";
    msgEl.textContent = "Analyzing this site (first wake on free server can take ~50s).";
    return;
  }

  if (state.status === "error") {
    card.className = "risk-card error";
    scoreEl.textContent = "!";
    tierEl.className = "tier-pill warn";
    tierEl.textContent = "Unavailable";
    barEl.style.width = "0%";
    barEl.className = "risk-bar-fill";
    msgEl.textContent = state.errorMessage || "Unable to scan this website right now.";
    if (
      currentConfig &&
      isLocalhostUrl(currentConfig.apiBaseUrl) &&
      !currentManaged.apiBaseUrl
    ) {
      fixRow.classList.remove("hidden");
    }
    return;
  }

  const score = typeof state.score100 === "number" ? state.score100 : 0;
  card.className = `risk-card ${state.status}`;
  scoreEl.textContent = String(score);
  barEl.style.width = `${Math.max(score > 0 ? 4 : 0, Math.min(100, score))}%`;
  barEl.className = `risk-bar-fill ${state.status}`;

  if (state.status === "phishing") {
    tierEl.className = "tier-pill phishing";
    tierEl.textContent = "PHISHING · High Risk";
  } else if (state.status === "suspicious") {
    tierEl.className = "tier-pill suspicious";
    tierEl.textContent = "SUSPICIOUS · Medium Risk";
  } else {
    tierEl.className = "tier-pill safe";
    tierEl.textContent = "SAFE · Low Risk";
  }

  msgEl.textContent = plainSummary(state.status);

  const visibleReasons = (state.reasons || []).slice(0, 3);
  if (visibleReasons.length) {
    for (const reason of visibleReasons) {
      const li = document.createElement("li");
      li.textContent = reason;
      reasonsEl.appendChild(li);
    }
    reasonsEl.classList.remove("hidden");
  }

  const notes: string[] = [];
  if (state.isSimulatedDomain) notes.push("Simulated .invalid domain");
  if (state.bypassed) notes.push("Bypassed temporarily");
  if (state.isStarterModel) notes.push("Starter model");
  else if (state.modelVersion) notes.push(state.modelVersion);
  if (notes.length) {
    metaEl.textContent = notes.join(" · ");
    metaEl.classList.remove("hidden");
  }
}

function renderManualResult(container: HTMLElement, res: CheckOutcome | null): void {
  container.textContent = "";
  container.style.display = "block";

  if (!res) {
    container.className = "scan-result warn";
    container.textContent = "Unable to scan right now.";
    return;
  }

  if (res.errorMessage) {
    container.className = "scan-result warn";
    container.textContent = res.errorMessage;
    return;
  }

  const status: "safe" | "suspicious" | "phishing" =
    res.prediction === "PHISHING" || res.verdict === "block"
      ? "phishing"
      : res.prediction === "SUSPICIOUS" || res.verdict === "warn"
      ? "suspicious"
      : "safe";
  const score = typeof res.score100 === "number" ? res.score100 : null;
  const label =
    status === "phishing" ? "PHISHING" : status === "suspicious" ? "SUSPICIOUS" : "SAFE";

  container.className = `scan-result ${status}`;

  const top = document.createElement("div");
  top.className = "manual-result-top";
  const title = document.createElement("strong");
  title.textContent = score !== null ? `${label} · ${score}/100` : label;
  top.appendChild(title);
  if (res.isSimulatedDomain) {
    const sim = document.createElement("span");
    sim.className = "sim-tag";
    sim.textContent = "Simulated";
    top.appendChild(sim);
  }
  container.appendChild(top);

  if (score !== null) {
    const track = document.createElement("div");
    track.className = "risk-bar-track compact";
    const fill = document.createElement("div");
    fill.className = `risk-bar-fill ${status}`;
    fill.style.width = `${Math.max(score > 0 ? 4 : 0, Math.min(100, score))}%`;
    track.appendChild(fill);
    container.appendChild(track);
  }

  const msg = document.createElement("div");
  msg.className = "manual-msg";
  msg.textContent = plainSummary(status);
  container.appendChild(msg);

  if (res.reasons && res.reasons.length) {
    const first = document.createElement("div");
    first.className = "manual-reason";
    first.textContent = res.reasons[0];
    container.appendChild(first);
  }
}

function requestTabScan(force: boolean): void {
  const btnRescan = document.getElementById("btn-rescan") as HTMLButtonElement;
  btnRescan.disabled = true;
  if (force) {
    renderTabCard(
      {
        tabId: activeTabInfo?.id ?? -1,
        url: activeTabInfo?.url ?? "",
        host: activeTabInfo?.url || "Active tab",
        status: "scanning",
        reasons: [],
        checkedAt: Date.now(),
      },
      activeTabInfo?.url || ""
    );
  }
  chrome.runtime.sendMessage(
    {
      type: "SCAN_TAB",
      tabId: activeTabInfo?.id,
      url: activeTabInfo?.url,
      force,
    },
    (res) => {
      btnRescan.disabled = false;
      if (typeof res?.cacheSize === "number") {
        document.getElementById("cache-line")!.textContent = `${res.cacheSize} cached`;
      }
      if (res?.tabState) {
        renderTabCard(res.tabState as TabRiskState, activeTabInfo?.url || "");
      }
    }
  );
}

function init(): void {
  const toggle = document.getElementById("toggle-enabled") as HTMLInputElement;
  const btnRescan = document.getElementById("btn-rescan") as HTMLButtonElement;
  const btnUseCloud = document.getElementById("btn-use-cloud") as HTMLButtonElement;
  const btnTest = document.getElementById("btn-test") as HTMLButtonElement;
  const btnClear = document.getElementById("btn-clear") as HTMLButtonElement;
  const btnOptions = document.getElementById("btn-options") as HTMLButtonElement;
  const scanForm = document.getElementById("manual-scan-form") as HTMLFormElement;
  const scanInput = document.getElementById("manual-url") as HTMLInputElement;
  const scanResult = document.getElementById("scan-result")!;
  const feedback = document.getElementById("feedback")!;

  const refresh = (autoScanIfMissing = true) => {
    chrome.runtime.sendMessage({ type: "GET_STATUS" }, (res) => {
      if (!res?.config) return;
      currentConfig = res.config as ExtensionConfig;
      currentManaged = (res.managedKeys || {}) as ManagedKeys;
      activeTabInfo = (res.activeTab as { id: number; url: string } | null) || null;

      renderModePill(currentConfig, currentManaged);
      document.getElementById("cache-line")!.textContent = `${res.cacheSize || 0} cached`;

      const tabState = (res.tabState as TabRiskState | null) || null;
      renderTabCard(tabState, activeTabInfo?.url || "");

      const needsScan =
        !tabState ||
        tabState.status === "scanning" ||
        tabState.status === "error" ||
        Date.now() - tabState.checkedAt > currentConfig.cacheTtlSeconds * 1000;
      if (autoScanIfMissing && activeTabInfo && needsScan) {
        requestTabScan(false);
      }
    });
  };

  refresh(true);

  toggle.addEventListener("change", () => {
    void saveUserConfig({ enabled: toggle.checked }).then(() => {
      refresh(true);
    });
  });

  btnRescan.addEventListener("click", () => {
    requestTabScan(true);
  });

  btnUseCloud.addEventListener("click", () => {
    feedback.textContent = "Switching to cloud server…";
    feedback.className = "feedback";
    chrome.runtime.sendMessage({ type: "SWITCH_TO_CLOUD" }, (res) => {
      if (res?.ok) {
        feedback.textContent = "Switched to https://linksentinel-ai.onrender.com";
        feedback.className = "feedback";
        if (currentConfig && typeof res.apiBaseUrl === "string") {
          currentConfig = { ...currentConfig, apiBaseUrl: res.apiBaseUrl, apiKey: "" };
          renderModePill(currentConfig, currentManaged);
        }
        if (res.tabState) {
          renderTabCard(res.tabState as TabRiskState, activeTabInfo?.url || "");
        } else {
          refresh(true);
        }
      } else {
        feedback.textContent = res?.message || "Could not switch server URL.";
        feedback.className = "feedback err";
      }
    });
  });

  scanForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const url = scanInput.value.trim();
    if (!url) return;
    scanResult.style.display = "block";
    scanResult.className = "scan-result";
    scanResult.textContent = "Scanning…";
    chrome.runtime.sendMessage({ type: "MANUAL_SCAN", url }, (res: CheckOutcome | null) => {
      renderManualResult(scanResult, res);
    });
  });

  btnTest.addEventListener("click", () => {
    feedback.textContent = "Testing connection…";
    feedback.className = "feedback";
    chrome.runtime.sendMessage({ type: "TEST_CONNECTION" }, (res: HealthResult) => {
      if (res?.ok) {
        const starter = res.isStarterModel ? " (starter)" : "";
        feedback.textContent = `Connected · ${res.modelVersion || "ok"}${starter}`;
        feedback.className = "feedback";
      } else {
        feedback.textContent = res?.statusText || "Connection failed.";
        feedback.className = "feedback err";
      }
    });
  });

  btnClear.addEventListener("click", () => {
    feedback.textContent = "Clearing cache & rescanning…";
    feedback.className = "feedback";
    chrome.runtime.sendMessage({ type: "CLEAR_CACHE" }, (res) => {
      feedback.textContent = "Cache cleared.";
      feedback.className = "feedback";
      if (typeof res?.cacheSize === "number") {
        document.getElementById("cache-line")!.textContent = `${res.cacheSize} cached`;
      }
      if (res?.tabState) {
        renderTabCard(res.tabState as TabRiskState, activeTabInfo?.url || "");
      }
    });
  });

  btnOptions.addEventListener("click", () => {
    void chrome.runtime.openOptionsPage();
  });
}

document.addEventListener("DOMContentLoaded", init);
