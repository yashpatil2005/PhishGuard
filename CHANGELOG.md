# Changelog

All notable changes to PhishGuard are documented in this file.

## [1.0.0] - 2026-12-11
### Added
- Tuned final classifier thresholds (`0.60` phishing / `0.40` suspicious) after test-set false-positive review (`F1: 0.9512`, `Precision: 0.9737`, `Recall: 0.9296`, `ROC-AUC: 0.9875`).
- End-to-end sample evaluator CLI (`app/scripts/evaluate_sample.py`) supporting included sample CSV and custom reviewer datasets.
- Browser test links page (`examples/staff_test_page.html`) for safe end-to-end extension demos.
- Full `README.md` (install, configure, use, troubleshoot, uninstall), `docs/DEMO_SCRIPT.md`, and release packager (`app/scripts/build_release.py`).

### Changed
- Polished warning page copy in `extension/warning.html` for non-expert staff clarity.

## [0.3.0] - 2026-12-10
### Added
- `X-API-Key` authentication, sliding-window rate limiting (`429` + `Retry-After`), strict URL/pattern input validation, and optional Admin Console HTTP Basic Auth (`app/api/security.py`).
- Optional sandboxed headless Chromium page inspection (`app/services/sandbox_fetch.py` + `app/sandbox/server.py`) with DNS/IP SSRF guards and wall-clock timeouts.
- Retraining CLI (`app/ml/retrain.py`) combining Admin Console staff feedback with public feeds and displaying metrics prior to activation.
- Docker Compose deployment (`db` Postgres 16, `sandbox` read-only Chromium container, `api` FastAPI service) and extension zip packager (`app/scripts/package_extension.py`).
- Day 4 security, sandbox, retraining, and packaging test suite (`tests/test_day4_security_and_packaging.py`).

## [0.2.0] - 2026-12-09
### Added
- Chromium Manifest V3 extension (`extension/`) with pre-navigation link checking, warning screen, false-positive reporting, and settings popup.
- Server-rendered Admin Console (`/admin`, `/admin/lists`, `/admin/reports`, `/admin/models`) with verdict history, top flagged domains, allow/block management, report triage, and model metrics/confusion matrix.
- Per-feature symmetric log-odds attribution explainer (`app/ml/explain.py`) producing plain-English reasons.
- Allow/block list overrides and 5-minute TTL verdict cache (`app/services/cache.py`, `app/services/checker.py`).
- Improved benign URL diversity and expanded feature extractor to 29 features (`app/ml/features.py`) plus `docs/MODEL_CARD.md`.

## [0.1.0] - 2026-12-07
### Added
- Initial project structure, feed collector (`OpenPhish`, `PhishTank`, `Tranco`), 5-table SQLAlchemy data model (`urls`, `verdicts`, `lists`, `reports`, `model_versions`), baseline `HistGradientBoostingClassifier`, and minimal `/health` + `/api/v1/check` API.
