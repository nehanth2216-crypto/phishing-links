// Minimal click interceptor for plain left-clicks on http/https links.
// Never reads page content, never touches DOM styles, and never handles API keys.
document.addEventListener(
  "click",
  (event) => {
    if (event.defaultPrevented || event.button !== 0) return;
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;

    const target = event.target as Element | null;
    const anchor = target?.closest?.("a[href]") as HTMLAnchorElement | null;
    if (!anchor) return;
    if (anchor.hasAttribute("download")) return;
    if (anchor.target && anchor.target !== "_self") return;

    const href = anchor.href;
    if (!href || (!href.startsWith("http://") && !href.startsWith("https://"))) return;

    // Same-page hash anchors do not navigate away.
    try {
      const dest = new URL(href);
      if (dest.origin === location.origin && dest.pathname === location.pathname && dest.search === location.search) {
        return;
      }
    } catch {
      return;
    }

    event.preventDefault();
    chrome.runtime.sendMessage({ type: "CHECK_CLICK", url: href }, (response) => {
      if (chrome.runtime.lastError) {
        // If service worker restarted momentarily, fall back to normal navigation
        // (webNavigation listener will still inspect the request).
        location.assign(href);
        return;
      }
      if (!response || response.action === "allow") {
        location.assign(href);
      }
      // If action === "blocked", background.ts updates the tab to interstitial.html.
    });
  },
  true
);
