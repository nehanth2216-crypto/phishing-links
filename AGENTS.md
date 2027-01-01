# Phishing Link Checker (Cehpoint) — Workspace Rules

## Product Goal
Single-server, installable phishing link checker for small-firm IT admins:
- Trained, explainable URL classifier behind a REST API
- Chromium Manifest V3 extension that checks links on click and shows plain-English warnings
- Admin console with verdict history, top flagged domains, allow/block lists, false-positive queue, model metrics/registry, and API keys
- Retraining CLI using console-labeled data + public feeds (plus `--offline` CSV mode) with side-by-side metrics shown before activation

## Architecture & Conventions
- Single-server components inside Docker Compose (`docker compose up --build`):
  - `backend/`: Python 3.12 (Docker; compatible with 3.14 locally), FastAPI, Pydantic v2, scikit-learn, joblib, SQLAlchemy 2.x, Alembic migrations
  - `db`: SQLite (WAL mode, `busy_timeout=5000`, `foreign_keys=ON`)
  - `cache`: `VerdictCache` protocol with `InMemoryTTLCache` default and optional Redis backend (`REDIS_URL`, Compose profile `redis`)
  - `sandbox/`: Optional isolated headless Chromium (Playwright) worker, disabled by default (`ENABLE_SANDBOX_FETCH=false`)
  - `admin-ui/`: React + Vite + TypeScript + Tailwind CSS, built to static assets served by FastAPI at `/admin`
  - `extension/`: Chromium Manifest V3 (TypeScript compiled via `esbuild` to readable `extension/dist/`), loadable via "Load unpacked"
  - `scripts/`: `generate_seed_dataset.py` and `train_initial.py`
  - `tests/`: `pytest` unit and integration tests
- No placeholder stubs, fake mock responses, or `TODO` logic in core paths.
- Keep functions small, typed, and readable so a human reviewer can audit every line.

## Strictly Out of Scope (Never Build)
- Email gateway integration
- Unsandboxed page fetching (`requests`, `urllib`, `httpx`, `curl`, etc.) against user-submitted URLs
- Automated site takedowns or external abuse reporting

## Security & Model Invariants
- Allowlist and blocklist rules MUST override both the cache and ML model. Precedence: `exact_url` > `domain` > `*.subdomain`, with **block winning ties** at equal specificity. Any list create/update/delete MUST immediately invalidate affected cache entries.
- API keys for the extension MUST be hashed in the DB (never returned in plaintext after creation).
- Admin routes MUST use separate admin authentication (password hashed with Argon2id via `argon2-cffi`, revocable hashed server-side sessions, CSRF protection on mutations).
- Sandbox fetcher MUST enforce SSRF checks before and during redirects (block loopback, RFC1918, CGNAT, link-local / `169.254.169.254`, IPv6 local/mapped ranges, and non-HTTP/HTTPS schemes) via an in-container validating proxy and run with non-root user, resource caps, strict timeout, no downloads, and no persistent storage. If disabled or unreachable, gracefully fall back to URL-only verdict—never fetch directly.
- User-facing warning reasons MUST be plain sentences a non-expert understands (no raw feature names like `host_entropy=4.12`). Raw feature values belong only in admin technical details.
- Initial bundled model MUST be clearly labeled in UI and docs as a starter model until retrained on real feeds.
- Retraining MUST save candidates as `candidate` without auto-activating, display active vs. candidate metrics (accuracy, precision, recall, F1, ROC-AUC, FPR, confusion matrix), enforce domain-leakage-aware splitting, and flush the verdict cache on activation/rollback.

## Verification Rule
- Never claim a task is complete without running relevant checks (`pytest`, build command, or Docker health check) and reporting actual command output.
- Commit-ready diffs only: never leave unused files, hardcoded secrets, or unverified dependencies.
