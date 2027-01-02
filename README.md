# LinkSentinel AI — Phishing Link Detection

**Browse smart. Stay protected.**

LinkSentinel AI is an AI-assisted phishing URL detection project. It combines offline URL analysis, explainable security rules, a Gradient Boosting classifier trained on public threat-intelligence feeds, a web-based administration console, and a Chromium Manifest V3 browser extension.

- **Live website (Vercel):** https://linksentinel-ai.vercel.app/
- **Admin console:** https://linksentinel-ai.vercel.app/admin
- **Backend API (Render):** https://linksentinel-ai.onrender.com/
- **Model card:** [MODEL_CARD.md](MODEL_CARD.md)
- **Changelog:** [CHANGELOG.md](CHANGELOG.md)
- **Extension release bundle:** [releases/linksentinel-ai-extension-v0.1.0.zip](releases/linksentinel-ai-extension-v0.1.0.zip) (also served dynamically at https://linksentinel-ai.vercel.app/api/v1/extension/download)

> **Security & model note:** Treat detection results as decision-support indicators, not guarantees. The active model (`v1.1.0-realfeed`) achieves **`0.8491` F1 / `0.9357` ROC-AUC** on an unseen real-feed holdout (`n = 7,997`, `domain_overlap_count = 0`) and **`96.6%` recall@0.5** (`98.9%` at `0.30`) on active `OpenPhish` full URLs — see [MODEL_CARD.md](MODEL_CARD.md) for full provenance, honest gap vs. the `0.92` F1 target, and known limitations. The original synthetic starter model (`v1.0.0-starter`) remains archived in `model_store/versions/` for rollback and comparison.

## Features

- **URL analysis API:** FastAPI service returning hybrid ML + multi-signal rule verdicts (`0–29 SAFE`, `30–69 SUSPICIOUS`, `70–100 PHISHING`).
- **Machine-learning classification:** scikit-learn Gradient Boosting (`v1.1.0-realfeed`) with a versioned, `lzma-3`-compressed, SHA-256-verified model registry.
- **Explainable detection:** Exact tree-path additive contributions and security rules produce plain-English warning reasons.
- **Admin console:** React, Vite, TypeScript, and Tailwind interface served at `/admin`.
- **Browser extension (Chromium MV3):** Automatic per-tab live risk scanning across Chrome, Edge, Brave, Opera, Vivaldi, and Arc — shows numeric toolbar risk badges (`0–100`), a Current Tab Risk Factor popup card, warning/block interstitials, zero-setup public-scan mode, and optional API-key enterprise mode.
- **API-key & admin auth separation:** Extension API keys are HMAC-SHA256-hashed; admin sessions use Argon2id-hashed passwords, revocable server-side session cookies, and CSRF protection.
- **Model lifecycle management:** Candidate-only retraining, active vs. candidate comparison, explicit activation, and rollback with cache flush.
- **Defensive URL handling:** Strict URL normalization and SSRF protections. The optional isolated Playwright sandbox is disabled by default (`ENABLE_SANDBOX_FETCH=false`).

## Project structure

```text
.
├── backend/              # FastAPI application, API routes, database and ML services
├── admin-ui/             # React + Vite administration console (vercel.json proxy)
├── extension/            # Chromium Manifest V3 extension source
├── model_store/          # Model registry: active v1.1.0-realfeed + archived v1.0.0-starter
├── releases/             # Static extension release ZIP + SHA256SUMS.txt
├── scripts/              # Real-feed training script, starter seed generator, initial trainer
├── sandbox/              # Optional isolated URL inspection worker (disabled by default)
├── tests/                # Automated unit and integration tests (168 tests)
├── docs/                 # Security review checklist and managed policy example
├── MODEL_CARD.md         # Dataset provenance, metrics, calibration, and limitations
├── CHANGELOG.md          # Release history
├── docker-compose.yml
├── render.yaml           # Render deployment blueprint
├── requirements.txt      # Forwarding file (-r backend/requirements.txt)
└── .env.example          # Example environment configuration (no real secrets)
```

## Technology stack

- **Backend:** Python 3.12+, FastAPI, Pydantic v2, SQLAlchemy 2.x, Alembic
- **Machine learning:** scikit-learn (`GradientBoostingClassifier`), joblib (`lzma-3` compressed), NumPy
- **Admin UI:** React, TypeScript, Vite, Tailwind CSS, Lucide
- **Browser extension:** Chromium Manifest V3, TypeScript, esbuild
- **Database/cache:** SQLite (WAL mode), optional Redis (`REDIS_URL`)
- **Deployment:** Docker; Render backend + Vercel frontend

## Live website and backend

- **Website:** https://linksentinel-ai.vercel.app/
- **Backend API:** https://linksentinel-ai.onrender.com
- **API health endpoint:** https://linksentinel-ai.onrender.com/api/v1/health
- **Extension ZIP download:** https://linksentinel-ai.vercel.app/api/v1/extension/download
- **API documentation (non-production only):** `http://127.0.0.1:8000/api/docs`

The Vercel frontend proxies `/api/*` requests to Render via `admin-ui/vercel.json`.

## Run locally

### Requirements

- Python 3.12 or later (Docker pins Python 3.12)
- Node.js 22 or later
- npm
- Git

### 1. Configure environment

```bash
python -m venv .venv

# Windows PowerShell
.\.venv\Scripts\Activate.ps1

# macOS / Linux
# source .venv/bin/activate

pip install -r backend/requirements.txt -r backend/requirements-dev.txt
```

Copy `.env.example` to `.env` and configure local development values. Never commit `.env` or production secrets.

### 2. Initialize the database and start the API

```bash
# Windows PowerShell
$env:PYTHONPATH = "backend"

# macOS / Linux
# export PYTHONPATH=backend

alembic -c backend/alembic.ini upgrade head
python -m app.cli bootstrap --username admin --create-api-key --key-name "Local Dev"
uvicorn app.main:app --app-dir backend --reload --host 127.0.0.1 --port 8000
```

> **Important (`bootstrap` password prompt):**
> By default, `python -m app.cli bootstrap` **interactively prompts** for the admin password twice using `getpass` (`Password for admin '<username>':` and `Confirm password:`).
>
> For non-interactive or scripted setup, pass `--password-env <ENV_VAR>` instead:
>
> ```bash
> # Windows PowerShell
> $env:PLC_ADMIN_PW = "ChooseAStrongPassword!"
> python -m app.cli bootstrap --username admin --password-env PLC_ADMIN_PW --create-api-key --key-name "Local Dev"
>
> # macOS / Linux
> # PLC_ADMIN_PW="ChooseAStrongPassword!" python -m app.cli bootstrap --username admin --password-env PLC_ADMIN_PW --create-api-key --key-name "Local Dev"
> ```
>
> A `--password` flag also exists, though `--password-env` (or the interactive prompt) is preferred so passwords are not saved in shell history. Save the generated `plk_...` extension API key immediately — the plaintext key is only printed once.

- API health: http://127.0.0.1:8000/api/v1/health
- API docs (development): http://127.0.0.1:8000/api/docs
- Admin console: http://127.0.0.1:8000/admin

### 3. Build the admin UI

```bash
cd admin-ui
npm ci
npm run build
cd ..
```

The built files are written to `admin-ui/dist/` and served by FastAPI when present.

### 4. Install or build the browser extension

**Option A — Prebuilt release ZIP (quickest):**

Download `releases/linksentinel-ai-extension-v0.1.0.zip` (or grab the live build from https://linksentinel-ai.vercel.app/api/v1/extension/download), extract it, open `chrome://extensions` (or `edge://extensions`, `brave://extensions`), enable **Developer mode**, and click **Load unpacked** pointing at the extracted folder.

**Option B — Build from source:**

```bash
cd extension
npm ci
npm run typecheck
npm run build
npm run validate
```

Then load `extension/dist/` via **Load unpacked**.

**Zero-setup vs. API-key mode:**
- **Zero-setup public mode (default):** Defaults to `https://linksentinel-ai.onrender.com` with no API key required. Automatically calls rate-limited URL-only `POST /api/v1/public-scan`, displays numeric risk badges (`0–100`) on tabs, and shows the **Current Tab Risk Factor** card in the popup.
- **Organization API-key mode (optional):** Open **Options**, set your server URL (e.g., `http://127.0.0.1:8000` or your deployed URL), paste your `plk_...` key from `/admin` → **Settings / API Keys**, click **Test Connection**, and save. Enables org allow/blocklist overrides and false-positive reporting.

*(Note: On Render's Free plan, the first scan after inactivity may take ~50s to wake the server.)*

## Deploy the backend to Render

A `render.yaml` blueprint and `backend/Dockerfile` are included. Keep **Root Directory** blank (`.` / repository root) because `backend/Dockerfile` builds `admin-ui/` and `extension/` and copies `model_store/` and `scripts/` from the root.

1. Push the project to a GitHub repository.
2. In Render, choose **New → Blueprint** and connect the repository, or create a Docker Web Service using `backend/Dockerfile` and the repository root as Docker context.
3. Review environment variables in `render.yaml` (`API_KEY_PEPPER`, `CORS_ORIGINS=https://linksentinel-ai.vercel.app`, `DEV_AUTO_LOGIN=false`, `SESSION_COOKIE_SECURE=true`).
4. Verify https://linksentinel-ai.onrender.com/api/v1/health.

### Model storage

This repository does **not** use Git LFS. Models in `model_store/versions/` are compressed with `joblib` (`lzma-3`) and tracked directly in Git alongside SHA-256 checksums verified before every `joblib.load`:
- `v1.1.0-realfeed` (**active**, `180.4 KB`) — trained on real public feeds; see [MODEL_CARD.md](MODEL_CARD.md).
- `v1.0.0-starter` (**archived**, `44.4 KB`) — original synthetic starter model retained for rollback.

## Retraining and model lifecycle

Retraining **always** registers a new model as `candidate` and never auto-activates it.

### Offline CSV or Admin Console DB

```bash
# Windows PowerShell: $env:PYTHONPATH = "backend"
# macOS / Linux: export PYTHONPATH=backend
python -m app.cli retrain --offline path/to/labeled.csv --notes "Model refresh"
python -m app.cli retrain --db-path data/phishing_checker.db --notes "Console labels"
python -m app.cli models
python -m app.cli compare <candidate-version>
python -m app.cli activate <candidate-version>
python -m app.cli rollback <previous-version>
```

### Public HTTPS threat feeds (`--use-feeds`)

`python -m app.cli retrain --use-feeds` fetches explicitly configured public HTTPS feeds (with SSRF IP checks, timeouts, redirect validation, and 10 MB caps) via these environment variables:
- `OPENPHISH_FEED_URL` — phishing URL list (label `1`)
- `URLHAUS_FEED_URL` — malware/phishing URL list (label `1`)
- `TRANCO_TOP_URL` — ranked benign domain list in `rank,domain` or plain format (label `0`)

For the reproducible real-feed benchmark that produced `v1.1.0-realfeed` (supporting OpenPhish + Phishing Army + Tranco CSV downloaded locally), see `scripts/train_realfeed.py` and [MODEL_CARD.md](MODEL_CARD.md).

## Safe test examples

Use reserved `.invalid` domains for non-routable demonstration inputs:

```text
http://sbi-secure-login.invalid/verify
http://gmail-session-expired.invalid/login
http://paypal-account-verify.invalid/login
```

With the hybrid detector, these return **`PHISHING` (`100/100`, `is_simulated_domain: true`)** based on URL indicators, while neutral `.invalid` URLs (such as `https://harmless-demo.invalid/about`) return **`SAFE`** with zero phishing indicators. Official brand domains such as `https://www.google.com`, `https://accounts.google.com`, and `https://www.microsoft.com` return **`SAFE`**.

## Security and responsible use

- Do not open suspected phishing URLs in a normal browser to test them.
- Do not submit secrets, session tokens, or private URLs to public scanning services.
- Keep `.env`, API keys, database files, and private model data out of source control.
- Use HTTPS for deployed services and keep the optional sandbox disabled unless isolated egress controls are configured.
- Review `docs/code-review-checklist.md` before production use.

## Testing

```bash
pip install -r backend/requirements.txt -r backend/requirements-dev.txt
$env:PYTHONPATH = "backend"   # Windows PowerShell (or export PYTHONPATH=backend)
pytest
```

Build checks:

```bash
cd admin-ui && npm ci && npm run build
cd ../extension && npm ci && npm run typecheck && npm run build && npm run validate
```

## License

Add the license that applies to this repository before distributing or accepting external contributions. No license is implied by this README.
