import { loadConfig, saveUserConfig } from "./config";
import type { FailPolicy, HealthResult } from "./types";

function init(): void {
  const form = document.getElementById("options-form") as HTMLFormElement;
  const apiBaseUrl = document.getElementById("apiBaseUrl") as HTMLInputElement;
  const apiKey = document.getElementById("apiKey") as HTMLInputElement;
  const failPolicy = document.getElementById("failPolicy") as HTMLSelectElement;
  const requestTimeoutMs = document.getElementById("requestTimeoutMs") as HTMLInputElement;
  const cacheTtlSeconds = document.getElementById("cacheTtlSeconds") as HTMLInputElement;
  const allowProceedOnBlock = document.getElementById("allowProceedOnBlock") as HTMLInputElement;
  const enabled = document.getElementById("enabled") as HTMLInputElement;
  const managedBanner = document.getElementById("managed-banner")!;
  const btnTest = document.getElementById("btn-test") as HTMLButtonElement;
  const feedback = document.getElementById("feedback")!;

  void loadConfig().then(({ config, managedKeys }) => {
    apiBaseUrl.value = config.apiBaseUrl;
    apiKey.value = config.apiKey;
    failPolicy.value = config.failPolicy;
    requestTimeoutMs.value = String(config.requestTimeoutMs);
    cacheTtlSeconds.value = String(config.cacheTtlSeconds);
    allowProceedOnBlock.checked = config.allowProceedOnBlock;
    enabled.checked = config.enabled;

    const lockedFields: Array<[HTMLElement & { disabled: boolean }, string]> = [
      [apiBaseUrl, "apiBaseUrl"],
      [apiKey, "apiKey"],
      [failPolicy, "failPolicy"],
      [requestTimeoutMs, "requestTimeoutMs"],
      [cacheTtlSeconds, "cacheTtlSeconds"],
      [allowProceedOnBlock, "allowProceedOnBlock"],
      [enabled, "enabled"],
    ];
    let anyManaged = false;
    for (const [el, key] of lockedFields) {
      if (managedKeys[key]) {
        el.disabled = true;
        anyManaged = true;
      }
    }
    if (anyManaged) {
      managedBanner.style.display = "block";
    }
  });

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    void saveUserConfig({
      apiBaseUrl: apiBaseUrl.value,
      apiKey: apiKey.value,
      failPolicy: failPolicy.value as FailPolicy,
      requestTimeoutMs: Number(requestTimeoutMs.value),
      cacheTtlSeconds: Number(cacheTtlSeconds.value),
      allowProceedOnBlock: allowProceedOnBlock.checked,
      enabled: enabled.checked,
    }).then(() => {
      feedback.textContent = "Settings saved.";
      feedback.className = "feedback";
    });
  });

  btnTest.addEventListener("click", () => {
    feedback.textContent = "Testing connection…";
    feedback.className = "feedback";
    chrome.runtime.sendMessage(
      { type: "TEST_CONNECTION", apiBaseUrl: apiBaseUrl.value },
      (res: HealthResult) => {
        if (res?.ok) {
          const starter = res.isStarterModel ? " (starter model)" : "";
          const sbx = res.sandboxStatus ? ` · Sandbox: ${res.sandboxStatus}` : "";
          feedback.textContent = `Connected. Model: ${res.modelVersion || "unknown"}${starter}${sbx}.`;
          feedback.className = "feedback";
        } else {
          feedback.textContent = res?.statusText || "Connection failed.";
          feedback.className = "feedback err";
        }
      }
    );
  });
}

document.addEventListener("DOMContentLoaded", init);
