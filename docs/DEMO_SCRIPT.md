# PhishGuard 5–8 Minute Demo Video Script

Use this checklist when recording your walkthrough video showing clean install and real usage.

## 0:00 – 1:30 | Clean Install from README (Docker Compose)
1. Start from the extracted release folder with `.env` copied from `.env.example`.
2. Run `docker compose up -d --build` (or `docker compose up -d` if already built) and wait ~10 seconds.
3. Run `curl http://localhost:8000/health` and show `"status": "ok"`, `"model_version": "v1.0.0"`, `"database": "ok"`.
4. Open `http://localhost:8000/admin` to show the live Admin Console.

## 1:30 – 2:30 | Load & Configure the Chromium Extension
1. Open `chrome://extensions`, toggle **Developer mode**, click **Load unpacked**, and select `extension/`.
2. Click the **PhishGuard** toolbar icon: point out **Online (v1.0.0)**, set **Staff Name / Email** (e.g. `alice@firm.com`), and save.

## 2:30 – 4:30 | Real Link Checking, Warning Page & Allow-List Override
1. Open `examples/staff_test_page.html` in Chromium.
2. Click a legitimate link (`https://docs.python.org/3/library/`) — show it opens normally.
3. Go back and click a phishing test link (`http://paypa1-secure-login.xyz/verify/account`) — show `warning.html` blocking navigation with **2+ plain-English reasons** (`.xyz` TLD, brand lookalike distance from `paypal`, unencrypted HTTP).
4. Click **Report False Positive (This Site Is Safe)**, type a short note, and submit — point out the confirmation `#ID`.
5. Also test the allow-list flow: add `internal-hr-portal.xyz` in `/admin/lists`, then click `http://internal-hr-portal.xyz/login/benefits` on the test page and show it is never blocked.

## 4:30 – 6:15 | Admin Console Walkthrough
1. Refresh `/admin`: show KPI cards, Top Flagged Domains, and Verdict History with **timestamp**, **staff user (`alice@firm.com`)**, **verdict**, **source (`model`, `cache`, `allowlist`)**, and **plain-English reasons**.
2. Open `/admin/reports`: show the staff false-positive report submitted from the extension and resolve it (Approve & Allow or Dismiss).
3. Open `/admin/models`: show held-out F1 (`0.9512`), Precision (`0.9737`), Recall (`0.9296`), Confusion Matrix (`[[390, 10], [28, 370]]`), and Top Feature Importances.

## 6:15 – 7:30 | Retraining Command, Tests & Sample Evaluation
1. Run `python -m app.scripts.evaluate_sample` to show sample dataset evaluation output.
2. Run `python -m app.ml.retrain --skip-feed-fetch --dry-run` to show console feedback merging and side-by-side metric comparison before activation.
3. Run `pytest -v` to show all automated tests passing.
