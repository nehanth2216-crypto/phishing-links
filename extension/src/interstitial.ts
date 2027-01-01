import type { HighlightSpan, PendingVerdict } from "./types";

function renderHighlightedUrl(container: HTMLElement, url: string, highlights: HighlightSpan[]): void {
  container.textContent = "";
  const sorted = [...highlights]
    .filter((h) => h.start >= 0 && h.end > h.start && h.end <= url.length)
    .sort((a, b) => a.start - b.start);

  let cursor = 0;
  for (const h of sorted) {
    if (h.start < cursor) continue;
    if (h.start > cursor) {
      container.appendChild(document.createTextNode(url.slice(cursor, h.start)));
    }
    const mark = document.createElement("mark");
    mark.className = "suspect";
    mark.title = h.label;
    mark.textContent = url.slice(h.start, h.end);
    container.appendChild(mark);
    cursor = h.end;
  }
  if (cursor < url.length) {
    container.appendChild(document.createTextNode(url.slice(cursor)));
  }
}

function renderLegend(container: HTMLElement, highlights: HighlightSpan[]): void {
  container.textContent = "";
  const labels = Array.from(new Set(highlights.map((h) => h.label).filter(Boolean)));
  for (const label of labels) {
    const chip = document.createElement("span");
    chip.className = "legend-chip";
    chip.textContent = label;
    container.appendChild(chip);
  }
}

function init(): void {
  const params = new URLSearchParams(location.search);
  const token = params.get("id") || "";

  const card = document.getElementById("card")!;
  const badge = document.getElementById("badge")!;
  const heading = document.getElementById("heading")!;
  const summary = document.getElementById("summary")!;
  const urlDisplay = document.getElementById("url-display")!;
  const legend = document.getElementById("legend")!;
  const reasonsList = document.getElementById("reasons-list")!;
  const starterNote = document.getElementById("starter-note")!;
  const btnBack = document.getElementById("btn-back") as HTMLButtonElement;
  const btnFpToggle = document.getElementById("btn-fp-toggle") as HTMLButtonElement;
  const btnProceed = document.getElementById("btn-proceed") as HTMLButtonElement;
  const fpForm = document.getElementById("fp-form") as HTMLFormElement;
  const fpNote = document.getElementById("fp-note") as HTMLInputElement;
  const fpStatus = document.getElementById("fp-status")!;

  btnBack.addEventListener("click", () => {
    if (history.length > 1) {
      history.back();
    } else {
      window.close();
    }
  });

  btnFpToggle.addEventListener("click", () => {
    fpForm.classList.toggle("hidden");
  });

  chrome.runtime.sendMessage({ type: "GET_PENDING_VERDICT", token }, (res) => {
    const pending = res?.pending as PendingVerdict | null;
    if (!pending) {
      heading.textContent = "This warning has expired";
      summary.textContent = "You can safely go back and try opening the link again if needed.";
      urlDisplay.textContent = "—";
      btnProceed.classList.add("hidden");
      btnFpToggle.classList.add("hidden");
      return;
    }

    const scoreSuffix =
      typeof pending.score100 === "number"
        ? ` · ${pending.score100}/100${
            pending.riskLevel === "HIGH"
              ? " High Risk"
              : pending.riskLevel === "MEDIUM"
              ? " Medium Risk"
              : ""
          }`
        : "";
    if (pending.verdict === "block") {
      card.className = "card card-block";
      badge.textContent = `Blocked${scoreSuffix}`;
      heading.textContent = "We blocked a suspected phishing site";
      summary.textContent =
        "This website shows strong signs of trying to trick people or steal sign-in information.";
    } else {
      card.className = "card card-warn";
      badge.textContent = pending.isFailClosedFallback
        ? "Check Unavailable"
        : `Warning${scoreSuffix}`;
      heading.textContent = pending.isFailClosedFallback
        ? "Could not verify this link right now"
        : "Please double-check this link";
    }

    renderHighlightedUrl(urlDisplay, pending.targetUrl, pending.highlights);
    renderLegend(legend, pending.highlights);

    reasonsList.textContent = "";
    for (const reason of pending.reasons) {
      const li = document.createElement("li");
      li.textContent = reason;
      reasonsList.appendChild(li);
    }

    if (pending.isStarterModel) {
      starterNote.classList.remove("hidden");
    }

    if (!pending.allowProceed) {
      btnProceed.classList.add("hidden");
    } else {
      let confirmedOnce = false;
      btnProceed.addEventListener("click", () => {
        if (pending.verdict === "block" && !confirmedOnce) {
          confirmedOnce = true;
          btnProceed.textContent = "Click again to continue anyway";
          return;
        }
        chrome.runtime.sendMessage(
          { type: "PROCEED_ANYWAY", url: pending.targetUrl, token: pending.token },
          (resp) => {
            if (resp?.ok && typeof resp.targetUrl === "string") {
              location.assign(resp.targetUrl);
            }
          }
        );
      });
    }

    fpForm.addEventListener("submit", (event) => {
      event.preventDefault();
      fpStatus.textContent = "Sending…";
      fpStatus.className = "fp-status";
      chrome.runtime.sendMessage(
        {
          type: "REPORT_FP",
          verdictId: pending.verdictId,
          url: pending.targetUrl,
          note: fpNote.value,
        },
        (resp) => {
          if (resp?.ok) {
            fpStatus.textContent = resp.message || "Reported to IT.";
            fpStatus.className = "fp-status";
          } else {
            fpStatus.textContent = resp?.message || "Failed to send report.";
            fpStatus.className = "fp-status err";
          }
        }
      );
    });
  });
}

document.addEventListener("DOMContentLoaded", init);
