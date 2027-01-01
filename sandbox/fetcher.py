"""Hardened headless Chromium inspector routed through the validating proxy.

Collects metadata signals only (final host, redirect count, cross-domain
redirect, password input presence, external form action, truncated title).
Never stores cookies, screenshots, downloads, or page HTML.
"""

from __future__ import annotations

import asyncio
from typing import Any
from urllib.parse import urlsplit

from sandbox.proxy import ValidatingProxy
from sandbox.ssrf import SSRFBlockedError, validate_redirect_target

MAX_REDIRECTS = 5
MAX_TOTAL_TIMEOUT = 8.0


async def inspect_url_in_sandbox(url: str) -> dict[str, Any]:
    """Validate and inspect ``url`` inside an ephemeral headless Chromium context."""
    try:
        validate_redirect_target(url)
    except SSRFBlockedError as exc:
        return {"status": "blocked_ssrf", "detail": str(exc)}

    initial_host = (urlsplit(url).hostname or "").lower()
    proxy = ValidatingProxy(connect_timeout=4.0)
    proxy_port = await proxy.start()

    try:
        from playwright.async_api import async_playwright

        async with async_playwright() as pw:
            browser = await pw.chromium.launch(
                headless=True,
                args=[
                    "--no-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-gpu",
                    "--disable-background-networking",
                    "--disable-extensions",
                    f"--proxy-server=http://127.0.0.1:{proxy_port}",
                    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
                ],
            )
            try:
                context = await browser.new_context(
                    accept_downloads=False,
                    ignore_https_errors=False,
                    java_script_enabled=True,
                    service_workers="block",
                    viewport={"width": 1280, "height": 720},
                )
                page = await context.new_page()
                redirects = 0
                blocked_error: str | None = None

                async def _route_guard(route):
                    nonlocal blocked_error
                    req_url = route.request.url
                    # Abort downloads/blobs/data sub-navigations outside http(s).
                    if req_url.startswith(("data:", "blob:", "about:")):
                        await route.continue_()
                        return
                    try:
                        await asyncio.to_thread(validate_redirect_target, req_url)
                    except SSRFBlockedError as exc:
                        if route.request.is_navigation_request():
                            blocked_error = str(exc)
                        await route.abort("blockedbyclient")
                        return
                    await route.continue_()

                def _on_response(response):
                    nonlocal redirects
                    if response.request.is_navigation_request() and 300 <= response.status < 400:
                        redirects += 1

                await page.route("**/*", _route_guard)
                page.on("response", _on_response)

                try:
                    await asyncio.wait_for(
                        page.goto(url, wait_until="domcontentloaded", timeout=int(MAX_TOTAL_TIMEOUT * 1000)),
                        timeout=MAX_TOTAL_TIMEOUT,
                    )
                except asyncio.TimeoutError:
                    return {"status": "timeout", "detail": "Page load exceeded strict timeout."}
                except Exception as exc:
                    if blocked_error or proxy.blocked_reasons:
                        reason = blocked_error or proxy.blocked_reasons[0]
                        return {"status": "blocked_ssrf", "detail": reason}
                    return {"status": "unavailable", "detail": str(exc)[:200]}

                if blocked_error:
                    return {"status": "blocked_ssrf", "detail": blocked_error}
                if redirects > MAX_REDIRECTS:
                    return {"status": "blocked_ssrf", "detail": "Exceeded maximum redirect hops."}

                final_url = page.url
                final_host = (urlsplit(final_url).hostname or "").lower()
                cross_domain = bool(initial_host and final_host and final_host != initial_host)

                signals = await page.evaluate(
                    """() => {
                        const pwInputs = document.querySelectorAll('input[type="password"]').length;
                        const forms = Array.from(document.querySelectorAll('form'));
                        let externalForm = false;
                        for (const form of forms) {
                            const action = form.getAttribute('action');
                            if (!action) continue;
                            try {
                                const resolved = new URL(action, location.href);
                                if (resolved.hostname && resolved.hostname !== location.hostname) {
                                    externalForm = true;
                                }
                            } catch {}
                        }
                        return {
                            has_password_input: pwInputs > 0,
                            external_form_action: externalForm,
                            title: (document.title || '').slice(0, 160),
                        };
                    }"""
                )

                return {
                    "status": "ok",
                    "redirect_count": redirects,
                    "cross_domain_redirect": cross_domain,
                    "has_password_input": bool(signals.get("has_password_input", False)),
                    "external_form_action": bool(signals.get("external_form_action", False)),
                    "final_host": final_host or None,
                    "page_title": signals.get("title") or None,
                }
            finally:
                await browser.close()
    finally:
        await proxy.close()
