# LinkSentinel AI — Phishing Link Detection

**Browse smart. Stay protected.**

LinkSentinel AI is an AI-assisted phishing URL detection project. It combines URL analysis, explainable security rules, a machine-learning classifier, a web-based administration console, and a Chromium Manifest V3 browser extension.

- **Live website (Vercel):** https://linksentinel-ai.vercel.app/
- **Admin console:** https://linksentinel-ai.vercel.app/admin
- **Backend API (Render):** https://linksentinel-ai.onrender.com/

> **Security note:** This project is a defensive security tool and should be treated as a decision-support system. A "safe" result is not a guarantee that a website is harmless. The bundled starter model (`v1.0.0-starter`) is trained on synthetic data; its reported synthetic evaluation metrics must not be interpreted as real-world phishing-detection performance.

## Features

- **URL analysis API:** FastAPI service for submitting URLs and returning hybrid ML + rule-based detection verdicts.
- **Machine-learning classification:** Uses a scikit-learn Gradient Boosting model with a versioned, SHA-256-verified model registry.
- **Explainable detection:** URL characteristics and security rules contribute to the analysis and produce plain-English warning reasons.
- **Admin console:** React, Vite, TypeScript and Tailwind-based interface served at `/admin`.
- **Browser extension:** Chromium Manifest V3 extension that checks clicked links and top-level navigations and presents warnings.
- **API-key authentication:** Extension access is authenticated using HMAC-SHA256-hashed API keys; administrative sessions use Argon2id-hashed passwords, revocable server-side sessions, and CSRF protection.
- **Model management:** Supports candidate model training, comparison, explicit activation, and rollback.
- **Defensive URL handling:** Strict URL normalization and SSRF protections are included. The optional isolated browser sandbox is disabled by default (`ENABLE_SANDBOX_FETCH=false`).

## Project structure

```text
.
├── backend/              # FastAPI application, API routes, database and ML services
├── admin-ui/             # React + Vite administration console (vercel.json proxy)
├── extension/            # Chromium Manifest V3 extension source
├── model_store/          # Active model registry and compressed starter model artifacts
├── scripts/              # Dataset generation and initial model training
├── sandbox/              # Optional isolated URL inspection worker
├── tests/                # Automated unit and integration tests
├── docs/                 # Security review checklist and managed policy example
├── docker-compose.yml
├── render.yaml           # Render deployment blueprint
├── requirements.txt      # Forwarding file (-r backend/requirements.txt)
└── .env.example          # Example environment configuration (no real secrets)
```

## Technology stack

- **Backend:** Python, FastAPI, Pydantic, SQLAlchemy, Alembic
- **Machine learning:** scikit-learn, Gradient Boosting, joblib (`lzma-3` compressed), NumPy
- **Admin UI:** React, TypeScript, Vite, Tailwind CSS, Lucide
- **Browser extension:** Chromium Manifest V3, TypeScript, esbuild
- **Database/cache:** SQLite (WAL mode), optional Redis
- **Deployment:** Docker; Render backend + Vercel frontend

## Live website and backend

- **Website:** https://linksentinel-ai.vercel.app/
- **Backend API:** https://linksentinel-ai.onrender.com
- **API health endpoint:** https://linksentinel-ai.onrender.com/api/v1/health
- **API documentation (non-production only):** `http://127.0.0.1:8000/api/docs`

The Vercel frontend proxies `/api/*` requests to Render via `admin-ui/vercel.json`. When configuring the Chrome extension, set the extension's **Server URL** to `https://linksentinel-ai.onrender.com` (or your own deployed backend URL).

## Run locally

### Requirements

- Python 3.12 or later (Docker pins Python 3.12)
- Node.js 22 or later
- npm
- Git

### 1. Configure environment

Create a virtual environment and install backend dependencies:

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

Save the generated `plk_...` extension API key securely. The plaintext key is only shown at creation time.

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

The built files are written to `admin-ui/dist/` and are served by FastAPI when present.

### 4. Build the browser extension

```bash
cd extension
npm ci
npm run typecheck
npm run build
npm run validate
```

In Chrome or Edge:

1. Open `chrome://extensions` or `edge://extensions`.
2. Enable **Developer mode**.
3. Select **Load unpacked**.
4. Choose the `extension/dist/` directory.
5. Open the extension's Options page.
6. Enter the backend URL (`https://linksentinel-ai.onrender.com` or `http://127.0.0.1:8000`) and extension API key.
7. Use **Test Connection**, then save the settings.

## Deploy the backend to Render

A `render.yaml` blueprint and `backend/Dockerfile` are included. Keep **Root Directory** blank (`.` / repository root) because `backend/Dockerfile` builds `admin-ui/` and `extension/` and copies `model_store/` and `scripts/` from the root.

1. Push the project to a GitHub repository.
2. In Render, choose **New → Blueprint** and connect the repository, or create a Docker Web Service using `backend/Dockerfile` and the repository root as Docker context.
3. Review the environment variables in `render.yaml`.
4. Deploy and inspect the service logs.
5. Verify https://linksentinel-ai.onrender.com/api/v1/health.
6. Configure the extension with the Render backend URL and a valid extension API key.

### Production configuration notes

- `render.yaml` is already configured with `CORS_ORIGINS=https://linksentinel-ai.vercel.app`. Add any other exact origins that genuinely need direct browser access. Never use `*` with credentialed CORS.
- `admin-ui/vercel.json` rewrites `/api/:path*` to `https://linksentinel-ai.onrender.com/api/:path*`.
- Production requires a strong `API_KEY_PEPPER` (at least 24 characters) and `DEV_AUTO_LOGIN=false`. Use Render's secret environment-variable settings; do not commit real secrets.
- The Render Free plan uses ephemeral SQLite storage (database contents and retrained model state do not persist across redeploys) and spins down after inactivity (`~50s` cold start). For persistent production data, upgrade to a plan with a persistent disk or managed database.

### Model storage

This repository does **not** use Git LFS. The bundled starter model (`model_store/versions/v1.0.0-starter/model.joblib`) is compressed with `joblib` (`lzma-3`, `44.4 KB`) and tracked directly in Git alongside its SHA-256 checksum in `metadata.json`.

## Retraining and model lifecycle

The project supports training a candidate model, reviewing its metrics, and explicitly activating or rolling back a model. Retraining never auto-activates the new model.

Example workflow (run from the repository root with `PYTHONPATH=backend`):

```bash
python -m app.cli retrain --offline path/to/labeled.csv --notes "Model refresh"
python -m app.cli models
python -m app.cli compare <candidate-version>
python -m app.cli activate <candidate-version>
```

Use carefully curated, legally obtained and representative labeled data. Evaluate precision, recall, F1, ROC-AUC, false-positive rate, and domain overlap before activation. Do not rely on synthetic-only metrics to claim real-world effectiveness.

## Safe test examples

Use reserved `.invalid` domains for non-routable demonstration inputs, for example:

```text
http://sbi-secure-login.invalid/verify
http://gmail-session-expired.invalid/login
http://paypal-account-verify.invalid/login
```

These are simulated test strings, not live phishing websites. With the hybrid detector, these three examples return **`PHISHING` (`100/100`, `is_simulated_domain: true`)** based on their URL indicators, while neutral `.invalid` URLs (such as `https://harmless-demo.invalid/about`) return **`SAFE` (`0/100`)**.

For legitimate comparison inputs, test well-known official domains (such as `https://www.google.com` and `https://www.microsoft.com`).

## Security and responsible use

- Do not open suspected phishing URLs in a normal browser to test them.
- Do not submit secrets, session tokens, or private URLs to public scanning services.
- Keep `.env`, API keys, database files, and private model data out of source control.
- Use HTTPS for deployed services.
- Keep the optional sandbox disabled unless its isolated network, token, and host-level egress protections are configured as documented.
- Treat detection results as indicators, not guarantees.
- Review `docs/code-review-checklist.md` before production use.

## Testing

Run the project tests from the repository root:

```bash
pip install -r backend/requirements.txt -r backend/requirements-dev.txt
$env:PYTHONPATH = "backend"   # Windows PowerShell
pytest
```

For macOS/Linux, set `PYTHONPATH=backend` in the shell before running `pytest`.

Build checks:

```bash
cd admin-ui && npm ci && npm run build
cd ../extension && npm ci && npm run typecheck && npm run build && npm run validate
```

## License

Add the license that applies to this repository before distributing or accepting external contributions. No license is implied by this README.

## Acknowledgements

Built as a defensive cybersecurity and machine-learning project to help users recognize potentially malicious links.
