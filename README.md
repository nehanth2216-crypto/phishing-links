# Phishing Link Checker (Cehpoint Link Guard)

Single-server, installable phishing link checker built for small-firm IT administrators:

- **Explainable URL classifier & REST API** (`backend/`): FastAPI, Pydantic v2, scikit-learn `GradientBoostingClassifier`, SQLAlchemy 2.x, Alembic, SQLite (WAL mode), `InMemoryTTLCache` (optional Redis).
- **Admin Console** (`admin-ui/`): React + Vite + TypeScript + Tailwind CSS served by FastAPI at `/admin` with all 6 views (Overview, Verdict History, Allow/Block Lists, False-Positive Queue, Models & Metrics, Settings / API Keys).
- **Chromium Manifest V3 Extension** (`extension/`): TypeScript compiled via `esbuild` to readable, unminified JavaScript in `extension/dist/`. Intercepts clicks and top-level navigations and displays plain-English warnings with highlighted suspicious URL segments.
- **Optional Isolated Sandbox Worker** (`sandbox/`): Disabled by default (`ENABLE_SANDBOX_FETCH=false`). Runs headless Chromium behind a loopback validating HTTP/CONNECT proxy to prevent SSRF and DNS rebinding.
- **Retraining CLI** (`python -m app.cli retrain`): Combines console-labeled verdicts, optional public HTTPS threat feeds, or `--offline` CSV files with domain-leakage-aware splitting and strict candidate gating (never auto-activates).

> **Starter Model Caveat:** The bundled model (`v1.0.0-starter`, `is_starter: true`) was trained on a **synthetic starter dataset** ([starter_urls.csv](scripts/seed_data/starter_urls.csv)) so the app boots with a working classifier out of the box. Its synthetic evaluation score (`0.9967` accuracy / `1.0000` ROC-AUC on held-out synthetic domains) does **not** represent real-world phishing traffic. It is flagged with a **Starter model** badge in the Admin Console, API responses, CLI, and extension interstitial until you retrain on live feeds and real console labels.

---

## Strictly Out of Scope
- Email gateway integration
- Unsandboxed fetching of user-submitted URLs inside `backend/`
- Automated site takedowns or external abuse reporting

---

## 1. Quick Install (Docker Compose, Single Server)

1. **Configure environment secrets**
   ```bash
   cp .env.example .env
   ```
   Generate a strong `API_KEY_PEPPER` (minimum 24 chars when `ENV=prod`):
   ```bash
   python -c "import secrets; print(secrets.token_urlsafe(32))"
   ```
   Set `ENV=prod`, `SESSION_COOKIE_SECURE=true` (when served behind HTTPS/TLS), and your exact `CORS_ORIGINS` (never `*`).

2. **Build and start the server**
   ```bash
   docker compose up --build -d
   ```
   The container entrypoint automatically runs `alembic -c backend/alembic.ini upgrade head`, seeds `v1.0.0-starter` if `/app/model_store/active.json` is absent, and starts Uvicorn on `127.0.0.1:8000` (`--workers 1` for SQLite WAL).

3. **Bootstrap the first admin user and extension API key**
   ```bash
   docker compose exec backend python -m app.cli bootstrap --username admin --create-api-key --key-name "Office Chrome"
   ```
   Save the printed `plk_...` plaintext API key immediately—only its `HMAC-SHA256` hash is stored.

4. **Check health & open Admin Console**
   - Health: `http://127.0.0.1:8000/api/v1/health`
   - Admin Console: `http://127.0.0.1:8000/admin`

### Optional Profiles
- **Redis cache** (for multi-worker scaling): set `REDIS_URL=redis://redis:6379/0` in `.env` and run:
  ```bash
  docker compose --profile redis up --build -d
  ```
- **Isolated Chromium sandbox** (optional deep inspection): set `ENABLE_SANDBOX_FETCH=true` and a strong random `SANDBOX_INTERNAL_TOKEN` in `.env`, then run:
  ```bash
  docker compose --profile sandbox up --build -d
  ```

---

## 2. Local Development (Without Docker)

```powershell
# Backend (Python 3.12+; verified locally on Python 3.14.2)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend/requirements.txt -r backend/requirements-dev.txt

$env:PYTHONPATH = "backend"
alembic -c backend/alembic.ini upgrade head
python -m app.cli bootstrap --username admin --create-api-key --key-name "Local Dev"
uvicorn app.main:app --app-dir backend --reload --host 127.0.0.1 --port 8000

# Admin UI (separate terminal, optional — prebuilt assets already serve at /admin)
Push-Location admin-ui; npm install; npm run build; Pop-Location

# Extension build + manifest check
Push-Location extension; npm install; npm run typecheck; npm run build; npm run validate; Pop-Location
```

---

## 3. Installing the Chromium MV3 Extension

1. Build the extension:
   ```powershell
   Push-Location extension; npm install; npm run typecheck; npm run build; npm run validate; Pop-Location
   ```
2. Open `chrome://extensions` (or `edge://extensions`).
3. Enable **Developer mode**.
4. Click **Load unpacked** and select `extension/dist/`.
5. Open **Cehpoint Link Guard → Options**, enter your **Server URL** (e.g., `http://127.0.0.1:8000`), paste your **Extension API Key** (`plk_...`), click **Test Connection**, and click **Save Settings**.

### Enterprise Managed Deployment
Use [docs/managed-policy.example.json](docs/managed-policy.example.json) matching [extension/managed_schema.json](extension/managed_schema.json) via Chrome Enterprise / Group Policy / Google Admin Console. Managed policy values strictly override and lock user-editable options in the browser UI.

---

## 4. Retraining, Side-by-Side Comparison & Activation

Retraining **always** saves the new model as `status = "candidate"` and never modifies the active model pointer.

```powershell
$env:PYTHONPATH = "backend"

# Offline CSV mode (columns: url,label where label is 0/benign or 1/phishing)
python -m app.cli retrain --offline path\to\labeled.csv --notes "Quarterly refresh"

# Console DB labels + configured HTTPS threat feeds (OPENPHISH_FEED_URL, URLHAUS_FEED_URL, TRANCO_TOP_URL)
python -m app.cli retrain --db-path data\phishing_checker.db --use-feeds --notes "Live feed refresh"

# List models and inspect comparison
python -m app.cli models
python -m app.cli compare <candidate-version>
```

Check that `domain_overlap_count` is `0` (domain-grouped split prevents memorization leakage), precision/recall/F1/ROC-AUC are solid, and false-positive rate (`fpr`) is acceptable before promoting:

```powershell
python -m app.cli activate <candidate-version>
# Or roll back to an archived model if false positives spike:
python -m app.cli rollback <previous-version>
```

Activating or rolling back from the **Admin Console → Models & Metrics** (or restarting after CLI activation) reloads the active model, verifies its `SHA-256` checksum, flushes the entire verdict cache, and records an audit log entry.

---

## 5. Optional Sandbox Threat Model & SSRF Defenses

When `ENABLE_SANDBOX_FETCH=false` (default), `backend/` evaluates URL features purely offline and never opens outbound connections for submitted URLs.

When `ENABLE_SANDBOX_FETCH=true`:
- `backend/app/sandbox_client.py` calls **only** the internal `sandbox` container (`sandbox_internal` Docker network with `internal: true`) authenticated by `X-Sandbox-Token` (`hmac.compare_digest`). If unreachable or timed out, it gracefully falls back to the URL-only verdict without caching transient failures.
- `sandbox/` runs as non-root UID `10001`, `read_only: true`, `tmpfs /tmp` (`noexec,nosuid`), `cap_drop: [ALL]`, `no-new-privileges:true`, `mem_limit: 512m`, `cpus: 1.0`, `pids_limit: 128`, downloads disabled, and zero persistent storage.
- `sandbox/proxy.py` runs an ephemeral per-request loopback validating HTTP/CONNECT proxy while Chromium disables direct DNS (`--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1`). Every request, redirect hop, and subresource resolves DNS **once**, verifies **every** returned IP via `sandbox/ssrf.py` (blocking loopback, RFC1918, CGNAT, link-local / `169.254.169.254`, IPv6 ULA/site-local/link-local/multicast, IPv4-mapped IPv6, 6to4, Teredo, obfuscated IPs, internal hostnames, non-web ports, and non-HTTP/HTTPS schemes), and opens TCP directly to the validated IP literal to stop DNS-rebinding TOCTOU.
- **Linux Host Defense-in-Depth:** On production Linux servers running Docker, add `DOCKER-USER` iptables rules denying egress from the `sandbox_egress` bridge subnet to RFC1918, `100.64.0.0/10`, and `169.254.0.0/16` (Docker Desktop on Windows does not expose host iptables).

---

## 6. Safe Verification Test URLs (Non-Live / Simulated)

Do not test with live phishing campaigns. Use these harmless, non-routable / synthetic test inputs via `POST /api/v1/check`, `python -m app.cli check-url`, or the Admin Console:

| Scenario | Safe Test URL | Expected Outcome |
| --- | --- | --- |
| Safe official brand | `https://accounts.google.com/signin` | `allow` (official domain exemption) |
| Simulated lookalike + redirect | `https://paypa1-secure.login-check.top/verify?next=https%3A%2F%2Fevil.example` | `block` (highlights subdomain, TLD, query) |
| Punycode / mixed-script IDN | `https://xn--pypal-4ve.top/signin` | `block` / `warn` (encoded / look-alike host) |
| Raw IP (RFC 5737 doc range) | `http://198.51.100.45:8080/microsoft/login` | `block` (numeric IP + port + plain HTTP auth) |
| Userinfo `@` spoofing | `https://microsoft.com@auth-check.top/reset` | `block` (`@` hidden prefix highlighted) |
| Link shortener | `https://bit.ly/3xY9zQa` | `warn` / `block` (shortened destination) |

---

## 7. Human Code Review Guide (Cehpoint Audit Order)

Review these highest-risk modules first, top to bottom (full checklist in [docs/code-review-checklist.md](docs/code-review-checklist.md)):

1. **`backend/app/url_normalizer.py`** — Input boundary for every URL (control chars, backslashes, IDNA/punycode, `@` userinfo separation, obfuscated IPv4, offline PSL).
2. **`backend/app/rules.py` & `backend/app/cache.py`** — Override precedence (`exact_url` > `domain` > `*.subdomain`, block wins ties) and immediate cache invalidation indexes.
3. **`backend/app/security.py` & `backend/app/deps.py`** — Argon2id hashing, revocable server-side sessions, CSRF enforcement, `HMAC-SHA256` API keys, and strict cookie vs. API-key separation.
4. **`sandbox/ssrf.py`, `sandbox/proxy.py`, `sandbox/fetcher.py`** — Anti-SSRF IP classification, DNS-pinning proxy eliminating TOCTOU, and Playwright isolation flags.
5. **`backend/app/registry.py` & `backend/app/retrain.py`** — Path-traversal guards, `SHA-256` verification before `joblib.load`, domain-leakage-free splits, safe HTTPS feed fetching, and strict `candidate` gating.
6. **`backend/app/features.py` & `backend/app/explainer.py`** — Zero network calls, official-brand exemptions, exact additive tree-path math, and plain-English output with zero raw feature names.
7. **`extension/src/background.ts`, `checker.ts`, `content.ts`, `interstitial.ts`** — URL skip rules (internal schemes & own API origin), `AbortController` timeouts, `fail-open`/`fail-closed`, no `innerHTML`, and API key confined to the service worker.
   - *MV3 permission note:* `manifest.json` currently declares broad `host_permissions` (`http://*/*`, `https://*/*`) so "Load unpacked" and enterprise managed policies work against any self-hosted server URL. For stricter firm builds, narrow `host_permissions` to your exact API origin (e.g., `https://linkguard.yourfirm.internal/*`) before packaging.
8. **`admin-ui/src/api.ts` & `backend/app/routers/admin.py`** — In-memory CSRF token, formula-injection escaping on CSV export, CSV size/row caps, and one-time API key display (`Cache-Control: no-store`).

### Key Security Assumptions
- Deploy behind a TLS-terminating reverse proxy in production with `SESSION_COOKIE_SECURE=true` and `TRUST_PROXY_HEADERS=true` **only** when the proxy strips spoofed `X-Forwarded-For` headers.
- Run Uvicorn with `--workers 1` when using SQLite and `InMemoryTTLCache` (switch to `REDIS_URL` + PostgreSQL before running multiple workers).
- Verify all `python -m app.cli retrain` candidates manually against real holdout data before activating; the bundled `v1.0.0-starter` model is for bootstrapping and UI evaluation only.
