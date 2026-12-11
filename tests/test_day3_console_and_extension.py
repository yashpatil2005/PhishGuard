"""Day 3 tests for Admin Console UI, verdicts/reports/models APIs, and MV3 extension files."""

import json
from pathlib import Path

from fastapi.testclient import TestClient

from app.api.main import app
from app.services.model_registry import VERDICT_CACHE

ROOT_DIR = Path(__file__).resolve().parent.parent


def test_extension_manifest_and_assets_exist():
    ext_dir = ROOT_DIR / "extension"
    manifest = json.loads((ext_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    assert (ext_dir / manifest["background"]["service_worker"]).exists()
    assert (ext_dir / manifest["action"]["default_popup"]).exists()
    for icon_path in manifest["icons"].values():
        assert (ext_dir / icon_path).exists()
    for cs in manifest["content_scripts"]:
        for js_file in cs["js"]:
            assert (ext_dir / js_file).exists()
    for war in manifest["web_accessible_resources"]:
        for res in war["resources"]:
            assert (ext_dir / res).exists()


def test_admin_console_pages_and_report_workflow(api_headers):
    VERDICT_CACHE.invalidate_all()
    test_url = "http://day3-portal-test.xyz/login/verify"

    with TestClient(app) as client:
        chk = client.post(
            "/api/v1/check",
            headers=api_headers,
            json={"url": test_url, "requested_by": "alice@firm.com"},
        )
        assert chk.status_code == 200
        verdict_id = chk.json()["verdict_id"]

        rep = client.post(
            "/api/v1/reports",
            headers=api_headers,
            json={
                "verdict_id": verdict_id,
                "url": test_url,
                "reported_by": "alice@firm.com",
                "report_type": "false_positive",
                "comment": "Testing staff false positive flow",
            },
        )
        assert rep.status_code == 201
        report_id = rep.json()["id"]

        overview = client.get("/admin")
        assert overview.status_code == 200
        assert "alice@firm.com" in overview.text
        assert "day3-portal-test.xyz" in overview.text

        lists_page = client.get("/admin/lists")
        assert lists_page.status_code == 200
        assert "Allow List" in lists_page.text

        reports_page = client.get("/admin/reports")
        assert reports_page.status_code == 200
        assert "Testing staff false positive flow" in reports_page.text

        models_page = client.get("/admin/models")
        assert models_page.status_code == 200
        assert "Confusion Matrix" in models_page.text
        assert "Active in Production" in models_page.text

        top = client.get("/api/v1/analytics/top-domains", headers=api_headers)
        assert top.status_code == 200
        assert any(item["domain"] == "day3-portal-test.xyz" for item in top.json())

        hist = client.get("/api/v1/verdicts", headers=api_headers, params={"search": "alice@firm.com"})
        assert hist.status_code == 200
        assert len(hist.json()) >= 1

        models_api = client.get("/api/v1/models", headers=api_headers)
        assert models_api.status_code == 200
        assert any(m["is_active"] for m in models_api.json())

        res = client.post(
            f"/api/v1/reports/{report_id}/resolve",
            headers=api_headers,
            json={
                "action": "approve_allow",
                "resolved_by": "admin-test",
                "resolution_note": "Approved during Day 3 test",
            },
        )
        assert res.status_code == 200
        assert res.json()["status"] == "approved_allow"

        recheck = client.post(
            "/api/v1/check",
            headers=api_headers,
            json={"url": test_url, "requested_by": "alice@firm.com"},
        )
        assert recheck.status_code == 200
        assert recheck.json()["verdict"] == "safe"
        assert recheck.json()["decision_source"] == "allowlist"

        lists_resp = client.get("/api/v1/lists", headers=api_headers, params={"list_type": "allow"})
        for entry in lists_resp.json():
            if entry["pattern"] == "day3-portal-test.xyz":
                assert client.delete(f"/api/v1/lists/{entry['id']}", headers=api_headers).status_code == 200
