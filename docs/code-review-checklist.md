# LinkSentinel AI Human Code Review Checklist

Use this checklist before approving each stage diff and before deploying to a firm server.

## 1. Highest-Risk Files (Audit Line by Line)
- `backend/app/url_normalizer.py` — Canonicalization, IDNA/punycode handling, length cap, control-char rejection, userinfo (`@`) host separation.
- `backend/app/features.py` — Zero network calls, offline PSL usage, brand official-domain exemptions, homoglyph/mixed-script and obfuscated IP parsing.
- `backend/app/explainer.py` — Exact tree-path additivity, zero raw feature names or internal scores leaked into user-facing `reasons`.
- `backend/app/registry.py` — `SHA-256` verification before `joblib.load`, path traversal prevention on version names, single `active` model invariant, no auto-activation on retrain.
- `backend/app/retrain.py` — Domain-leakage-aware group split (`domain_overlap_count == 0`), safe feed fetcher (HTTPS only, SSRF IP checks, timeout, size cap, redirect validation).
- *(Stage 2)* `backend/app/security.py`, `rules.py`, `cache.py`, `rate_limit.py`, `sandbox/ssrf.py`, `sandbox/proxy.py`, `sandbox/fetcher.py`.
- *(Stage 3/4)* `admin-ui/src/api.ts`, `extension/src/background.ts`, `extension/src/interstitial.ts`.

## 2. Security & Invariant Verification
- [ ] No hardcoded secrets, API keys, default passwords, or unverified dependencies.
- [ ] No unsandboxed HTTP fetch against user-submitted URLs anywhere in `backend/`.
- [ ] No `TODO`, placeholder stubs, or mock verdicts in production paths.
- [ ] Model artifacts loaded strictly from `model_store/` after `SHA-256` integrity check.
- [ ] Path normalization rejects `..`, slashes, and arbitrary version identifiers in `registry.py`.
- [ ] User-facing warning reasons contain plain English only (no `feature=value` strings).
- [ ] Starter model clearly flagged with `is_starter: true` in metadata and UI.
- [ ] Retraining saves strictly as `candidate`, never modifies `active.json`.
- [ ] Verification commands (`pytest`, CLI dry runs, builds) executed and raw outputs reviewed.
