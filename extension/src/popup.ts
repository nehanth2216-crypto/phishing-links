import { saveUserConfig } from "./config";
import type { ExtensionConfig, HealthResult, ManagedKeys } from "./types";

function renderStatus(config: ExtensionConfig, managed: ManagedKeys, cacheSize: number): void {
  const pill = document.getElementById("status-pill")!;
  const banner = document.getElementById("status-banner")!;
  const main = document.getElementById("status-main")!;
  const toggle = document.getElementById("toggle-enabled") as HTMLInputElement;

  if (!config.enabled) {
    pill.textContent = "Paused";
    pill.className = "pill pill-off";
    banner.className = "status-banner off";
    main.textContent = "Protection paused";
  } else if (config.apiKey) {
    pill.textContent = "Protected";
    pill.className = "pill";
    banner.className = "status-banner";
    main.textContent = "Protection active (API key)";
  } else {
    pill.textContent = "Live Scan";
    pill.className = "pill pill-preview";
    banner.className = "status-banner preview";
    main.textContent = "Live protection active (public mode)";
  }
  toggle.checked = config.enabled;
  toggle.disabled = Boolean(managed.enabled);

  document.getElementById("server-line")!.textContent = config.apiBaseUrl || "Not configured";
  document.getElementById("cache-line")!.textContent = `${cacheSize} cached`;
}

function init(): void {
  const toggle = document.getElementById("toggle-enabled") as HTMLInputElement;
  const btnTest = document.getElementById("btn-test") as HTMLButtonElement;
  const btnClear = document.getElementById("btn-clear") as HTMLButtonElement;
  const btnOptions = document.getElementById("btn-options") as HTMLButtonElement;
  const scanForm = document.getElementById("manual-scan-form") as HTMLFormElement;
  const scanInput = document.getElementById("manual-url") as HTMLInputElement;
  const scanResult = document.getElementById("scan-result")!;
  const feedback = document.getElementById("feedback")!;

  const refresh = () => {
    chrome.runtime.sendMessage({ type: "GET_STATUS" }, (res) => {
      if (res?.config) {
        renderStatus(res.config, res.managedKeys || {}, res.cacheSize || 0);
      }
    });
  };

  refresh();

  toggle.addEventListener("change", () => {
    void saveUserConfig({ enabled: toggle.checked }).then(refresh);
  });

  scanForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const url = scanInput.value.trim();
    if (!url) return;
    scanResult.style.display = "block";
    scanResult.className = "scan-result";
    scanResult.textContent = "Scanning…";
    chrome.runtime.sendMessage({ type: "MANUAL_SCAN", url }, (res) => {
      if (!res) {
        scanResult.className = "scan-result warn";
        scanResult.textContent = "Unable to scan right now.";
        return;
      }
      if (res.action === "allow" && !res.errorMessage) {
        scanResult.className = "scan-result safe";
        const scoreText = typeof res.score100 === "number" ? ` (${res.score100}/100)` : "";
        scanResult.textContent = `Safe${scoreText} — this link appears safe based on the available analysis.`;
      } else if (res.pending) {
        scanResult.className = res.pending.verdict === "block" ? "scan-result block" : "scan-result warn";
        const heading = res.pending.verdict === "block" ? "Phishing" : "Suspicious";
        const scoreText = typeof res.pending.score100 === "number" ? ` (${res.pending.score100}/100)` : "";
        scanResult.textContent = `${heading}${scoreText}: ${res.pending.reasons[0] || "Check this link carefully."}`;
      } else {
        scanResult.className = "scan-result warn";
        scanResult.textContent = res.errorMessage || "Scan unavailable.";
      }
    });
  });

  btnTest.addEventListener("click", () => {
    feedback.textContent = "Testing…";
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
    chrome.runtime.sendMessage({ type: "CLEAR_CACHE" }, () => {
      feedback.textContent = "Cache cleared.";
      feedback.className = "feedback";
      refresh();
    });
  });

  btnOptions.addEventListener("click", () => {
    void chrome.runtime.openOptionsPage();
  });
}

document.addEventListener("DOMContentLoaded", init);
