"""Day 2 tests covering engineered features, explanations, model metrics, overrides, and caching."""

from fastapi.testclient import TestClient

from app.api.main import _VERDICT_CACHE, app
from app.ml.features import extract_url_feature_details
from app.services.model_registry import load_model_artifact


def test_engineered_features_and_official_domain_exemption():
    phish = extract_url_feature_details("https://appleid-verify-support.workers.dev/signin")
    assert phish.features["is_free_hosting"] == 1.0
    assert phish.features["brand_embedded_flag"] == 1.0
    assert "signin" in phish.matched_tokens

    official = extract_url_feature_details("https://login.microsoftonline.com/")
    assert official.features["brand_lookalike_flag"] == 0.0
    assert official.features["brand_embedded_flag"] == 0.0


def test_model_meets_f1_threshold():
    artifact = load_model_artifact()
    assert artifact is not None
    assert artifact["metrics"]["f1"] >= 0.92


def test_real_world_benign_and_phishing_verdicts(api_headers):
    _VERDICT_CACHE.invalidate_all()
    with TestClient(app) as client:
        for safe_url in [
            "https://docs.python.org/3/library/",
            "https://login.microsoftonline.com/",
            "https://github.com/fastapi/fastapi",
        ]:
            resp = client.post("/api/v1/check", headers=api_headers, json={"url": safe_url, "requested_by": "day2-test"})
            assert resp.status_code == 200
            data = resp.json()
            assert data["verdict"] == "safe", f"Expected safe for {safe_url}, got {data}"

        for phish_url in [
            "http://paypa1-secure-login.xyz/verify/account",
            "https://appleid-verify-support.workers.dev/signin",
            "http://192.168.10.45/microsoft/login.php",
        ]:
            resp = client.post("/api/v1/check", headers=api_headers, json={"url": phish_url, "requested_by": "day2-test"})
            assert resp.status_code == 200
            data = resp.json()
            assert data["verdict"] in {"phishing", "suspicious"}, f"Expected flagged for {phish_url}, got {data}"
            assert len(data["reasons"]) >= 2
            assert len(data["top_contributions"]) >= 1


def test_caching_and_allow_block_list_overrides(api_headers):
    _VERDICT_CACHE.invalidate_all()
    test_url = "https://day2-override-check.example.org/portal/login"
    with TestClient(app) as client:
        r1 = client.post("/api/v1/check", headers=api_headers, json={"url": test_url, "requested_by": "day2-test"})
        assert r1.status_code == 200
        assert r1.json()["decision_source"] == "model"
        assert r1.json()["cached"] is False

        r2 = client.post("/api/v1/check", headers=api_headers, json={"url": test_url, "requested_by": "day2-test"})
        assert r2.status_code == 200
        assert r2.json()["decision_source"] == "cache"
        assert r2.json()["cached"] is True

        b_resp = client.post(
            "/api/v1/lists",
            headers=api_headers,
            json={
                "list_type": "block",
                "match_type": "domain",
                "pattern": "day2-override-check.example.org",
                "reason": "Blocked for Day 2 override test",
                "added_by": "test-admin",
            },
        )
        assert b_resp.status_code == 201
        block_id = b_resp.json()["id"]

        r3 = client.post("/api/v1/check", headers=api_headers, json={"url": test_url, "requested_by": "day2-test"})
        assert r3.status_code == 200
        assert r3.json()["verdict"] == "phishing"
        assert r3.json()["decision_source"] == "blocklist"

        a_resp = client.post(
            "/api/v1/lists",
            headers=api_headers,
            json={
                "list_type": "allow",
                "match_type": "domain",
                "pattern": "example.org",
                "reason": "Trusted parent domain",
                "added_by": "test-admin",
            },
        )
        assert a_resp.status_code == 201
        allow_id = a_resp.json()["id"]

        r4 = client.post("/api/v1/check", headers=api_headers, json={"url": test_url, "requested_by": "day2-test"})
        assert r4.status_code == 200
        assert r4.json()["verdict"] == "safe"
        assert r4.json()["score"] == 0.0
        assert r4.json()["decision_source"] == "allowlist"

        assert client.delete(f"/api/v1/lists/{allow_id}", headers=api_headers).status_code == 200
        assert client.delete(f"/api/v1/lists/{block_id}", headers=api_headers).status_code == 200
