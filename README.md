# PhishGuard — Explainable Phishing Link Checker

PhishGuard is a self-hosted phishing-link protection product for small firms. It combines:
1. **Explainable URL Classifier (`scikit-learn`)**: Scores links in milliseconds using 29 lexical, structural, entropy, TLD, free-hosting, punycode, and brand-lookalike features (`F1 = 0.9512` on a domain-grouped held-out test set), producing plain-English reasons from per-feature log-odds contributions.
2. **REST API (`FastAPI`)**: Key authentication (`X-API-Key`), sliding-window rate limiting, TTL verdict caching, allow/block list overrides, and optional **sandboxed headless Chromium page inspection** in an isolated container.
3. **Chromium Browser Extension (Manifest V3)**: Checks links on click before pages open, displays a clear warning page with plain-English reasons, and lets staff report false positives.
4. **Admin Console**: Web UI at `/admin` for verdict history (timestamp, user, reasons), top flagged domains, allow/block list management, staff report triage, and model metrics/confusion matrix.

---

## 1. Prerequisites

**Option A — Docker Install (Recommended, < 5 minutes):**
- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (with Docker Compose v2)
- Any Chromium browser (Google Chrome, Microsoft Edge, or Brave)

**Option B — Local Python Install:**
- Python 3.11+ (tested on Python 3.12 & 3.13)
- Any Chromium browser

---

## 2. Install & Start

### Option A: Docker Compose (PostgreSQL + API + Isolated Browser Sandbox)

1. Extract the release zip and open a terminal inside the project directory:
   ```bash
   cd phishguard
   ```
2. Create your environment file from `.env.example` (and change `API_KEY` / passwords for real use):
   - **Linux / macOS:**
     ```bash
     cp .env.example .env
     ```
   - **Windows PowerShell:**
     ```powershell
     Copy-Item .env.example .env
     ```
3. Build and start the stack:
   ```bash
   docker compose up -d --build
   ```
4. Verify the service is healthy (~10 seconds after startup):
   ```bash
   curl http://localhost:8000/health
   ```
   Expected JSON: `{"status":"ok","model_loaded":true,"model_version":"v1.0.0","database":"ok",...}`

5. Open the Admin Console in your browser:
   - **http://localhost:8000/admin**

---

### Option B: Local Python Setup (SQLite)

1. Create and activate a virtual environment:
   - **Windows PowerShell:**
     ```powershell
     python -m venv .venv
     .\.venv\Scripts\Activate.ps1
     ```
   - **Linux / macOS:**
     ```bash
     python3 -m venv .venv
     source .venv/bin/activate
     ```
2. Install dependencies and copy config:
   ```bash
   pip install -r requirements.txt
   cp .env.example .env   # On Windows: Copy-Item .env.example .env
   ```
3. Start the API and Admin Console:
   ```bash
   uvicorn app.api.main:app --host 0.0.0.0 --port 8000
   ```
4. Run automated tests:
   ```bash
   pytest -v
   ```

---

## 3. Install the Chromium Browser Extension

1. Open `chrome://extensions` (or `edge://extensions`) in your Chromium browser.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select the `extension/` folder inside this project (or unzip `dist/phishguard-extension-v0.3.0.zip` and select that folder).
4. Click the **PhishGuard** extension icon in the toolbar:
   - Verify the badge shows **Online (v1.0.0)**.
   - Set **Service URL** (default `http://localhost:8000`), **API Key** (must match `API_KEY` in `.env`, default `change-me-local-dev-key`), and **Staff Name / Email** (e.g. `alice@firm.com`), then click **Save Settings**.

---

## 4. Configure

All runtime settings are controlled via `.env` (see `.env.example`):

| Variable | Default | Description |
| :--- | :--- | :--- |
| `DATABASE_URL` | `sqlite:///./data/phishguard.db` | Database connection (`docker-compose.yml` sets PostgreSQL automatically). |
| `MODEL_PATH` | `models/phishguard_model.joblib` | Active model artifact path on startup. |
| `API_KEY` | `change-me-local-dev-key` | Required `X-API-Key` for `/api/v1/*` routes (supports comma-separated keys). |
| `REQUIRE_API_KEY` | `true` | Enforce API key checks (`true` recommended). |
| `RATE_LIMIT_REQUESTS` | `60` | Max requests per window per client/key. |
| `RATE_LIMIT_WINDOW_SECONDS` | `60` | Rate limit window in seconds. |
| `ADMIN_AUTH_ENABLED` | `false` | Set `true` in shared environments to require HTTP Basic Auth on `/admin`. |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | `admin` / `change-me-admin-pass` | Credentials when `ADMIN_AUTH_ENABLED=true`. |
| `ENABLE_SANDBOX_FETCH` | `true` | Allows optional `fetch_page=true` inspection via the isolated `sandbox` container. |
| `SANDBOX_TIMEOUT_SECONDS` | `6.0` | Hard wall-clock timeout for sandboxed headless page loads. |

---

## 5. Use

### Check Links in the Browser
- Open `examples/staff_test_page.html` in Chromium.
- Click a safe link (e.g. `https://docs.python.org/3/library/`) — it opens normally.
- Click a simulated phishing link (e.g. `http://paypa1-secure-login.xyz/verify/account`) — the extension stops navigation and shows `warning.html` with at least two plain-English reasons.
- Click **Report False Positive (This Site Is Safe)** on the warning page to send a report to the Admin Console.

### Check Links via REST API
```bash
curl -X POST http://localhost:8000/api/v1/check \
  -H "Content-Type: application/json" \
  -H "X-API-Key: change-me-local-dev-key" \
  -d '{"url": "http://paypa1-secure-login.xyz/verify/account", "requested_by": "cli-test"}'
```
Optional sandboxed headless browser inspection (`fetch_page: true`, SSRF-guarded with timeout):
```bash
curl -X POST http://localhost:8000/api/v1/check \
  -H "Content-Type: application/json" \
  -H "X-API-Key: change-me-local-dev-key" \
  -d '{"url": "https://example.com", "requested_by": "cli-test", "fetch_page": true}'
```

### Manage Verdicts, Lists, Reports & Models in the Admin Console
- **Overview & Verdicts (`/admin`)**: Filter verdict history by verdict/user/URL, view Top Flagged Domains, or test a URL directly.
- **Allow & Block Lists (`/admin/lists`)**: Add domain or exact-URL rules. Allow-listed domains are never blocked.
- **Staff Reports (`/admin/reports`)**: Review false-positive submissions from staff and approve (auto allow-list) or block with one click.
- **Model & Metrics (`/admin/models`)**: View F1, precision, recall, confusion matrix, feature importances, dataset sources, and switch model versions.

### Evaluate Included Sample Data or Custom CSV
Run against the included sample dataset (`data/processed/sample_urls.csv`) or your own CSV (`url,label` columns):
```bash
python -m app.scripts.evaluate_sample
# Or evaluate against a running API server:
python -m app.scripts.evaluate_sample --api-url http://localhost:8000 --limit 50
# Or evaluate your own CSV:
python -m app.scripts.evaluate_sample --csv path/to/your_urls.csv
```

### Retrain from Console Feedback + Public Feeds
The retraining command merges resolved staff reports (`approved_allow`, `confirmed_phishing`) with public feeds (`OpenPhish`, `PhishTank`, `Tranco`), trains a candidate model, and displays side-by-side metrics **before** asking to activate:
```bash
python -m app.ml.retrain
# Offline (reuse existing dataset + console feedback) and preview only:
python -m app.ml.retrain --skip-feed-fetch --dry-run
```

---

## 6. Project Structure
- `app/api/` — FastAPI endpoints (`main.py`), Admin Console routes (`admin.py`), auth/rate-limiting (`security.py`), Pydantic schemas (`schemas.py`)
- `app/db/` — SQLAlchemy 2.0 ORM models (`urls`, `verdicts`, `lists`, `reports`, `model_versions`) and session setup
- `app/ml/` — Feature extractor (`features.py`), plain-English contribution explainer (`explain.py`), trainer (`train.py`), retraining CLI (`retrain.py`)
- `app/services/` — Evaluation pipeline (`checker.py`), TTL cache (`cache.py`), model registry (`model_registry.py`), SSRF-guarded sandboxed browser fetch (`sandbox_fetch.py`)
- `app/sandbox/` — Isolated Chromium sandbox HTTP microservice (`server.py`)
- `app/scripts/` — Feed collector (`collect_data.py`), sample evaluator (`evaluate_sample.py`), packagers (`package_extension.py`, `build_release.py`)
- `extension/` — Chromium Manifest V3 extension (`manifest.json`, `background.js`, `content.js`, `warning.html`, `popup.html`)
- `docs/` — [MODEL_CARD.md](docs/MODEL_CARD.md), [data_model.md](docs/data_model.md), [DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md)
- `tests/` — Automated `pytest` suite (`test_day1_baseline.py` through `test_day4_security_and_packaging.py`)

---

## 7. Troubleshooting

- **Extension shows `Offline` in popup**: Confirm the API container or `uvicorn` is running on port `8000` (`curl http://localhost:8000/health`).
- **`401 Invalid API key`**: Verify `X-API-Key` (or the extension popup's **API Key** field) matches `API_KEY` in `.env`.
- **`429 Rate limit exceeded`**: Default limit is `60` requests per `60s`. Wait for the `Retry-After` interval or increase `RATE_LIMIT_REQUESTS` in `.env`.
- **Port `8000` already in use**: Stop the conflicting process or change `"8000:8000"` in `docker-compose.yml` to `"8088:8000"` and update the extension **Service URL**.
- **Reset PostgreSQL database state**: Run `docker compose down -v` and `docker compose up -d`.
- **Corporate proxy / offline feed fetch**: Use `python -m app.ml.retrain --skip-feed-fetch` to train on the included `data/processed/urls_dataset.csv` + console feedback.

---

## 8. Uninstall

1. **Remove the browser extension**: Open `chrome://extensions`, find **PhishGuard Link Checker**, and click **Remove**.
2. **Stop and delete Docker containers, volumes, and images**:
   ```bash
   docker compose down -v --rmi local
   ```
3. **Remove local Python artifacts (if used)**: Delete `.venv/`, `data/phishguard.db`, and the extracted project directory.
