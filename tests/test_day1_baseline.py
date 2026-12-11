"""Day 1 smoke tests covering feature extraction, data model, and API."""

from fastapi.testclient import TestClient

from app.api.main import app
from app.db.models import ListEntry, ModelVersion, Report, UrlRecord, Verdict
from app.db.session import SessionLocal, init_db
from app.ml.features import FEATURE_NAMES, extract_url_features, parse_url_parts


def test_feature_extraction_indicators():
    feats = extract_url_features("http://paypa1-secure-login.xyz/verify/account")
    assert set(feats.keys()) == set(FEATURE_NAMES)
    assert feats["is_https"] == 0.0
    assert feats["is_risky_tld"] == 1.0
    assert feats["suspicious_token_count"] >= 2.0
    assert feats["brand_lookalike_flag"] == 1.0


def test_parse_url_parts():
    parts = parse_url_parts("HTTPS://Sub.Example.COM/login?ref=1")
    assert parts.scheme == "https"
    assert parts.hostname == "sub.example.com"
    assert parts.domain == "example.com"
    assert parts.tld == "com"


def test_api_health_and_check(api_headers):
    init_db()
    with TestClient(app) as client:
        health_resp = client.get("/health")
        assert health_resp.status_code == 200
        health_data = health_resp.json()
        assert health_data["database"] == "ok"
        assert health_data["model_loaded"] is True

        check_resp = client.post(
            "/api/v1/check",
            headers=api_headers,
            json={
                "url": "http://paypa1-login-verify.xyz/auth/update",
                "requested_by": "test-suite",
            },
        )
        assert check_resp.status_code == 200
        body = check_resp.json()
        assert body["verdict"] in {"safe", "suspicious", "phishing"}
        assert 0.0 <= body["score"] <= 1.0
        assert len(body["reasons"]) >= 1
        assert body["decision_source"] in {"model", "cache"}

    with SessionLocal() as db:
        assert db.query(UrlRecord).count() >= 1
        assert db.query(Verdict).count() >= 1
        assert db.query(ModelVersion).count() >= 1
        assert db.query(ListEntry).count() >= 0
        assert db.query(Report).count() >= 0
