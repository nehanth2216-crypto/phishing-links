# Changelog

All notable changes to **LinkSentinel AI** are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versioning follows [Semantic Versioning](https://semver.org/).

## [0.2.0] - 2027-01-02

### Added
- **Real-feed phishing classifier (`v1.1.0-realfeed`)** trained via `scripts/train_realfeed.py` on live public feeds (`OpenPhish` Community Feed, `Phishing Army` blocklist, and immutable `Tranco` top list `WNVN9`) with zero path augmentation and zero train/test domain overlap (`StratifiedGroupKFold` grouped by registrable domain). Previous `v1.0.0-starter` model remains archived in `model_store/versions/` for rollback and comparison.
- **`MODEL_CARD.md`** documenting dataset provenance, SHA-256 hashes, domain-grouped evaluation metrics, honest starter-vs-real-feed comparison, limitations, calibration, and intended use.
- **`CHANGELOG.md`** (this file).
- **Static release bundle** (`releases/linksentinel-ai-extension-v0.1.0.zip`) alongside dynamic serving at `GET /api/v1/extension/download`.
- **Automatic per-tab live risk scanning** in the Chromium MV3 extension (`0e1b050`): scans on startup, install, tab switches (`tabs.onActivated`), URL updates (`tabs.onUpdated`), SPA navigation (`onHistoryStateUpdated`), and window focus changes (`onFocusChanged`), with per-tab color-coded numeric risk badges (`0–100`), `chrome.storage.session` persistence, in-flight request deduplication, Current Tab Risk Factor popup card, and 1-click **Switch to Cloud Server** recovery for old saved `localhost` configs.

### Changed
- `ModelRegistry.register_candidate()` now saves artifacts with `lzma-3` compression via `joblib` while preserving pre-load SHA-256 verification.
- `detector.py` caps out-of-distribution ML scores at `20` strictly for RFC 2606 reserved simulation TLDs (`.invalid`, `.test`, `.example`) when zero security rule indicators fire, preventing neutral reserved domains from being misclassified by real-feed TLD length features while keeping all indicator-bearing phishing URLs blocked.
- Raised `/api/v1/public-scan` per-IP rate limit from `30` to `90` req/min/IP (with `Retry-After`) for active multi-tab browsing.
- Aligned `extension/managed_schema.json` `requestTimeoutMs` description to `500-60000 ms`.
- Updated `README.md` to document the interactive `bootstrap` password prompt, `--password-env` option, `--use-feeds` environment variables, zero-setup extension public-scan mode, `MODEL_CARD.md`, `CHANGELOG.md`, and static/dynamic release ZIP locations.

## [0.1.0] - 2027-01-01

### Added
- FastAPI REST backend with SQLite (WAL mode), Alembic migrations, `VerdictCache` (`InMemoryTTLCache` + optional Redis), strict URL normalization, SSRF-hardened optional Playwright sandbox worker (`ENABLE_SANDBOX_FETCH=false`), and separate API-key (`HMAC-SHA256`) vs. admin session (`Argon2id`, revocable cookie, CSRF) auth.
- Hybrid offline detector (`backend/app/detector.py`) combining calibrated Gradient Boosting probability with multi-signal security rules, unified `0–29 SAFE / 30–69 SUSPICIOUS / 70–100 PHISHING` scoring, RFC 2606 `.invalid` simulation marker, and exact Saabas tree-path plain-English explanations.
- React + Vite + TypeScript + Tailwind v4 landing page and 6-view Admin Console served at `/admin` (live deployed at `https://linksentinel-ai.vercel.app/` with backend at `https://linksentinel-ai.onrender.com/`).
- Chromium Manifest V3 extension with zero-setup public-scan mode (`POST /api/v1/public-scan`), optional organization API-key mode (`POST /api/v1/check` + false-positive reporting), warning/block interstitial, popup scanner, options page, and enterprise `managed_schema.json`.
- Versioned model registry (`model_store/`) with SHA-256 checksum verification, candidate-only retraining CLI (`python -m app.cli retrain`), explicit activation/rollback, and initial bundled starter model (`v1.0.0-starter`, synthetic seed dataset).
- Hardened `.env.example` and `.dockerignore` rejecting placeholder `API_KEY_PEPPER` values in production.
- 168 passing `pytest` unit and integration tests.

### Fixed
- Fixed synthetic `digit_ratio_url` shortcut and missing Indian banking brand/keyword catalogs that caused simulated phishing `.invalid` URLs to score `0/100`.
- Fixed `Cache-Control: no-cache, must-revalidate` on SPA `index.html` to prevent stale browser bundles.
- Anchored `/data/` in `.gitignore` so offline catalogs under `backend/app/data/` remain tracked.
- Renamed downloadable extension archive to `linksentinel-ai-extension-v0.1.0.zip`.
- Cleared pre-filled sample URL in the website scanner input and aligned branding consistently to **LinkSentinel AI**.
