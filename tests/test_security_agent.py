import io
import json
import socket
import sys
import threading
import time
from pathlib import Path
import pytest
import uvicorn
from fastapi.testclient import TestClient
from openpyxl import load_workbook

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR / "backend"))
sys.path.insert(0, str(ROOT_DIR))

from app.database import Base, engine
from app.main import app, _seed_defaults, browser_recording_manager
from app.security_utils import decrypt_secret, encrypt_secret, mask_dict
from mock_target.main import SECURITY_FLAGS, app as mock_app


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="module")
def mock_server_url():
    port = _free_port()
    config = uvicorn.Config(mock_app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(50):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                break
        except OSError:
            time.sleep(0.1)
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=3)


@pytest.fixture(autouse=True)
def reset_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    _seed_defaults()
    SECURITY_FLAGS["bola_fixed"] = False
    SECURITY_FLAGS["kyc_auth_fixed"] = False
    yield


def test_secret_encryption_and_masking():
    raw_secret = "super-secret-jwt-eyJhbGciOiJIUzI1NiJ9.payload.sig"
    enc = encrypt_secret(raw_secret)
    assert enc != raw_secret
    assert decrypt_secret(enc) == raw_secret

    masked = mask_dict({"Authorization": f"Bearer {raw_secret}", "nested": {"pan_number": "ABCDE1234F"}})
    assert raw_secret not in json.dumps(masked)
    assert "ABCDE1234F" not in json.dumps(masked)


@pytest.mark.parametrize("environment", ["UAT", "PROD"])
def test_web_application_recording_capture_and_history(environment, monkeypatch):
    monkeypatch.setattr(browser_recording_manager, "start", lambda *args, **kwargs: None)
    client = TestClient(app)
    qa_headers = {"X-Digipay-User": "qa-lead-test", "X-Digipay-Role": "QA Lead"}
    started = client.post(
        "/api/recording-sessions",
        json={
            "application_url": "https://example.com/login",
            "application_name": "Example Portal",
            "environment": environment,
            "consent_confirmed": True,
            "authorized_scope_confirmed": True,
        },
        headers=qa_headers,
    )
    assert started.status_code == 200, started.text
    session = started.json()
    assert session["status"] == "Recording"
    assert session["environment"] == environment
    assert session["recording_code"].startswith("REC-")

    captured = client.post(
        f"/api/recording-sessions/{session['id']}/capture",
        json={
            "pages": [{
                "page_name": "Login",
                "module_name": "Authentication",
                "url": "https://qa.example.test/login",
                "title": "Login",
            }],
            "apis": [{
                "api_name": "Authenticate",
                "endpoint": "https://example.com/api/auth/login",
                "method": "POST",
                "request_headers": {"Authorization": "Bearer super-secret"},
                "request_payload": {"password": "super-secret"},
                "response_status": 200,
                "source_page": "https://example.com/login",
            }],
        },
        headers=qa_headers,
    )
    assert captured.status_code == 200, captured.text
    assert captured.json()["pages_count"] == 1
    assert captured.json()["apis_count"] == 1

    pages = client.get(f"/api/recording-sessions/{session['id']}/pages").json()
    apis = client.get(f"/api/recording-sessions/{session['id']}/apis").json()
    assert pages[0]["module_name"] == "Authentication"
    assert apis[0]["endpoint"] == "https://example.com/api/auth/login"
    assert "super-secret" not in json.dumps(apis[0])

    updated_page = client.patch(
        f"/api/recording-sessions/{session['id']}/pages/{pages[0]['id']}",
        json={"module_name": "User Access"},
        headers=qa_headers,
    )
    assert updated_page.status_code == 200, updated_page.text
    assert updated_page.json()["module_name"] == "User Access"

    stopped = client.post(
        f"/api/recording-sessions/{session['id']}/stop",
        headers=qa_headers,
    )
    assert stopped.status_code == 200, stopped.text
    assert stopped.json()["status"] == "Stopped"

    history = client.get("/api/recording-sessions").json()
    assert any(item["id"] == session["id"] for item in history)

    if environment == "PROD":
        env = next(
            item for item in client.get("/api/environments").json()
            if item["base_url"] == "https://example.com"
        )
        assert env["is_production"] is True


def test_jenkins_integration_config():
    client = TestClient(app)
    config = client.get("/api/jenkins/config").json()
    assert config["scan_endpoint"] == "/api/scans"
    assert "human_approval" in config
    assert config["security_gate_defaults"]["critical"]["action"] == "Block release recommendation"
    assert "Checkout source code" in config["pipeline_steps"]


def test_dynamic_postman_module_discovery_and_collection_versioning():
    client = TestClient(app)
    qa_headers = {"X-Digipay-User": "qa-lead-test", "X-Digipay-Role": "QA Lead"}
    collection = {
        "info": {"name": "Dynamic Commerce Collection", "schema": "https://schema.getpostman.com/json/collection/v2.1.0"},
        "item": [{
            "name": "Customer Orders",
            "item": [{
                "name": "Create Order",
                "request": {"method": "POST", "header": [], "url": "{{baseUrl}}/orders", "body": {"mode": "raw", "raw": "{}"}},
            }],
        }],
        "variable": [{"key": "baseUrl", "value": "https://qa.example.test"}],
    }

    first = client.post(
        "/api/imports/postman",
        files={"file": ("orders.json", json.dumps(collection), "application/json")},
        data={"project_name": "Commerce QA", "release_version": "v1", "import_mode": "update"},
        headers=qa_headers,
    )
    assert first.status_code == 200, first.text
    first_data = first.json()
    assert first_data["sync_status"] == "Synchronized"
    assert first_data["previous_import_id"] is None
    assert first_data["collection_version_id"]

    eps = client.get("/api/endpoints").json()
    order_ep = next(ep for ep in eps if ep["api_name"] == "Create Order")
    assert order_ep["module_name"] == "Customer Orders"
    assert order_ep["module_id"] != "MOD-01"
    assert order_ep["response_schemas"] == {}
    assert order_ep["examples"] == []

    filtered = client.get(
        "/api/endpoints",
        params={
            "import_id": first_data["id"],
            "module_id": order_ep["module_id"],
            "method": "POST",
            "auth_type": "None",
            "security_status": "Not Tested",
            "scan_status": "Pending",
        },
    ).json()
    assert any(ep["id"] == order_ep["id"] for ep in filtered)

    collection["item"][0]["item"].append({
        "name": "Cancel Order",
        "request": {"method": "DELETE", "header": [], "url": "{{baseUrl}}/orders/{orderId}"},
    })
    second = client.post(
        "/api/imports/postman",
        files={"file": ("orders.json", json.dumps(collection), "application/json")},
        data={"project_name": "Commerce QA", "release_version": "v2", "import_mode": "update"},
        headers=qa_headers,
    )
    assert second.status_code == 200, second.text
    second_data = second.json()
    assert second_data["previous_import_id"] == first_data["id"]
    assert len(second_data["change_summary"]["added"]) == 1


def test_auth_mappings_and_environment_configuration():
    client = TestClient(app)
    qa_headers = {"X-Digipay-User": "qa-lead-test", "X-Digipay-Role": "QA Lead"}
    collection = {
        "info": {"name": "Auth Mapping Collection", "schema": "https://schema.getpostman.com/json/collection/v2.1.0"},
        "item": [{
            "name": "Wallet",
            "item": [{
                "name": "Get Wallet Balance",
                "request": {
                    "method": "GET",
                    "header": [],
                    "auth": {"type": "bearer"},
                    "url": "{{baseUrl}}/wallet/balance",
                },
            }],
        }],
    }
    imported = client.post(
        "/api/imports/postman",
        files={"file": ("wallet.json", json.dumps(collection), "application/json")},
        data={"project_name": "Wallet QA", "release_version": "v1"},
        headers=qa_headers,
    )
    assert imported.status_code == 200, imported.text

    profile = client.post(
        "/api/auth-profiles",
        json={"name": "Wallet Bearer", "auth_type": "bearer", "token": "test-secret"},
        headers=qa_headers,
    )
    assert profile.status_code == 200, profile.text
    assert "test-secret" not in json.dumps(profile.json())

    mappings = client.get("/api/auth-mappings").json()
    wallet = next(mapping for mapping in mappings if mapping["api_name"] == "Get Wallet Balance")
    assert wallet["authentication_required"] == "Yes"
    assert wallet["configuration_status"] == "Configured"
    assert "authorization" in wallet["recommendation"].lower()

    environment = client.post(
        "/api/environments",
        json={
            "name": "Wallet QA Env",
            "base_url": "https://qa.example.test",
            "env_type": "QA",
            "variables": {"baseUrl": "https://qa.example.test"},
        },
        headers=qa_headers,
    )
    assert environment.status_code == 200, environment.text
    assert environment.json()["variables"]["baseUrl"] == "https://qa.example.test"
    assert environment.json()["status"] == "Not Tested"


def test_dashboard_collection_and_module_filters():
    client = TestClient(app)
    qa_headers = {"X-Digipay-User": "qa-lead-test", "X-Digipay-Role": "QA Lead"}
    collection = {
        "info": {"name": "Dashboard Filter Collection", "schema": "https://schema.getpostman.com/json/collection/v2.1.0"},
        "item": [{
            "name": "Orders",
            "item": [{
                "name": "Create Order",
                "request": {"method": "POST", "header": [], "url": "{{baseUrl}}/orders"},
            }],
        }],
    }
    imported = client.post(
        "/api/imports/postman",
        files={"file": ("dashboard.json", json.dumps(collection), "application/json")},
        data={"project_name": "Dashboard QA", "release_version": "v4"},
        headers=qa_headers,
    )
    assert imported.status_code == 200, imported.text
    import_data = imported.json()

    dashboard = client.get(
        "/api/dashboard",
        params={
            "import_id": import_data["id"],
            "release_version": "v4",
            "method": "POST",
            "scan_status": "Pending",
        },
    ).json()
    assert dashboard["total_imported_collections"] >= 1
    assert dashboard["total_api_modules"] == 1
    assert dashboard["total_apis_discovered"] == 1


def test_ai_testcase_verification_filters_and_exports():
    client = TestClient(app)
    qa_headers = {"X-Digipay-User": "qa-lead-test", "X-Digipay-Role": "QA Lead"}
    collection = {
        "info": {"name": "Test Case Collection", "schema": "https://schema.getpostman.com/json/collection/v2.1.0"},
        "item": [{
            "name": "Orders",
            "item": [{
                "name": "Get Order",
                "request": {"method": "GET", "header": [], "url": "{{baseUrl}}/orders/{orderId}"},
            }],
        }],
    }
    imported = client.post(
        "/api/imports/postman",
        files={"file": ("test-cases.json", json.dumps(collection), "application/json")},
        data={"project_name": "Test Case QA", "release_version": "v1"},
        headers=qa_headers,
    )
    assert imported.status_code == 200, imported.text

    generated = client.post(
        "/api/test-cases/generate",
        json={"collection_id": imported.json()["id"]},
        headers=qa_headers,
    )
    assert generated.status_code == 200, generated.text
    cases = generated.json()
    assert cases
    assert all(tc["is_verified"] is False for tc in cases)
    assert all(tc["verification_status"] == "AI Generated" for tc in cases)

    tc = cases[0]
    verified = client.patch(
        f"/api/test-cases/{tc['id']}",
        json={
            "is_verified": True,
            "verification_method": "QA review against imported API documentation",
            "verification_remarks": "Endpoint and expected secure behavior reviewed.",
            "ai_confidence": 0.82,
        },
        headers=qa_headers,
    )
    assert verified.status_code == 200, verified.text
    verified_data = verified.json()
    assert verified_data["verification_status"] == "Verified"
    assert verified_data["verified_by"] == "qa-lead-test"
    assert verified_data["verification_method"]
    assert verified_data["ai_confidence"] == 0.82

    filtered = client.get(
        "/api/test-cases",
        params={"collection_id": imported.json()["id"], "verification_status": "Verified"},
    ).json()
    assert any(item["id"] == tc["id"] for item in filtered)

    for fmt, media_type in (
        ("xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        ("csv", "text/csv"),
        ("pdf", "application/pdf"),
    ):
        exported = client.get("/api/test-cases/export", params={"fmt": fmt}, headers=qa_headers)
        assert exported.status_code == 200, exported.text
        assert media_type in exported.headers["content-type"]
        assert len(exported.content) > 100


def test_end_to_end_import_scan_retest_and_reports(mock_server_url):
    client = TestClient(app)
    qa_headers = {"X-Digipay-User": "qa-lead-test", "X-Digipay-Role": "QA Lead"}
    dev_headers = {"X-Digipay-User": "dev-1", "X-Digipay-Role": "Developer"}

    # 1. Portal root & Health check
    root_res = client.get("/")
    assert root_res.status_code == 200
    assert "DigiPay API Security Agent" in root_res.text

    health = client.get("/api/health").json()
    assert health["status"] == "healthy"
    assert health["database"] == "connected"

    # 2. Import sample Postman & OpenAPI
    imp_res = client.post("/api/imports/load-sample", headers=qa_headers)
    assert imp_res.status_code == 200, imp_res.text
    imp_data = imp_res.json()
    assert imp_data["postman_endpoints"] == 6
    assert imp_data["openapi_endpoints"] == 6
    assert imp_data["doc_comparison"]["missing_in_openapi_count"] >= 1
    assert imp_data["doc_comparison"]["missing_in_postman_count"] >= 1

    # 3. Endpoint discovery & filtering + script warning flag
    eps = client.get("/api/endpoints?source_type=postman").json()
    assert len(eps) == 6
    register_ep = next(e for e in eps if "/register" in e["path_template"])
    assert register_ep["has_scripts"] is True
    assert len(register_ep["script_warnings"]) >= 1

    # 4. Generate OWASP API Top 10 test cases
    tc_res = client.post("/api/test-cases/generate", json={}, headers=qa_headers)
    assert tc_res.status_code == 200
    tcs = tc_res.json()
    assert len(tcs) >= 20
    assert all(tc["is_executed"] is False for tc in tcs)

    # 5. Register live mock environment + test production safety gate & RBAC
    env_res = client.post(
        "/api/environments",
        json={"name": "Live Mock QA", "base_url": mock_server_url, "env_type": "QA", "is_authorized": True, "rate_limit_rps": 50},
        headers=qa_headers,
    )
    assert env_res.status_code == 200
    qa_env_id = env_res.json()["id"]

    prod_env = client.post(
        "/api/environments",
        json={"name": "DigiPay Prod", "base_url": mock_server_url, "env_type": "Production", "is_authorized": True, "is_production": True},
        headers=qa_headers,
    ).json()
    blocked_prod = client.post(
        "/api/scans?sync=true",
        json={"environment_id": prod_env["id"], "auth_profile_id": 1, "scan_mode": "active", "approved": True},
        headers=qa_headers,
    )
    assert blocked_prod.status_code == 403

    unapproved = client.post(
        "/api/scans?sync=true",
        json={"environment_id": qa_env_id, "auth_profile_id": 1, "scan_mode": "active", "approved": False},
        headers=qa_headers,
    )
    assert unapproved.status_code == 403

    # Developer role cannot approve prod or launch scan
    assert client.post(f"/api/environments/{prod_env['id']}/approve-prod", headers=dev_headers).status_code == 403
    assert client.post("/api/scans?sync=true", json={"environment_id": qa_env_id}, headers=dev_headers).status_code == 403

    # 6. Execute active scan against controlled mock QA target (Postman endpoints)
    postman_ep_ids = [e["id"] for e in eps]
    scan_res = client.post(
        "/api/scans?sync=true",
        json={
            "environment_id": qa_env_id,
            "auth_profile_id": 1,
            "scan_mode": "active",
            "approved": True,
            "endpoint_ids": postman_ep_ids,
        },
        headers=qa_headers,
    )
    assert scan_res.status_code == 200, scan_res.text
    scan = scan_res.json()
    assert scan["status"] in ("Completed", "Completed with Findings")
    assert scan["findings_count"] >= 3
    for fmt, media_type in (("pdf", "application/pdf"), ("docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")):
        report = client.get(f"/api/scans/{scan['id']}/export", params={"fmt": fmt}, headers=qa_headers)
        assert report.status_code == 200, report.text
        assert media_type in report.headers["content-type"]
        assert len(report.content) > 100

    # 7. Verify findings are Potential (not auto-Confirmed) and tokens are masked in evidence
    findings = client.get("/api/findings").json()
    assert len(findings) >= 3
    first_finding = findings[0]
    assert first_finding["collection_name"]
    assert first_finding["scan_id"] >= 1
    assert first_finding["endpoint_id"] >= 1
    for fmt, media_type in (
        ("xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        ("csv", "text/csv"),
        ("pdf", "application/pdf"),
    ):
        finding_report = client.get("/api/findings/export", params={"fmt": fmt}, headers=qa_headers)
        assert finding_report.status_code == 200, finding_report.text
        assert media_type in finding_report.headers["content-type"]
        assert len(finding_report.content) > 100
    assert all(f["validation_status"] == "Potential" for f in findings)
    assert "digipay-qa-token-user-1001" not in json.dumps(findings)

    # Confirm BOLA finding on /users/{userId}/profile
    bola_finding = next(
        f for f in findings
        if "BOLA" in f["title"] and "/users/" in f["api_endpoint"]
    )
    upd = client.patch(
        f"/api/findings/{bola_finding['id']}",
        json={"validation_status": "Confirmed", "lifecycle_status": "Ready for Retest"},
        headers=qa_headers,
    )
    assert upd.status_code == 200
    assert upd.json()["validation_status"] == "Confirmed"

    # 8. Simulate developer fix on mock target & run Retest
    import httpx
    httpx.post(f"{mock_server_url}/qa-admin/toggle-fix", params={"bola_fixed": True, "kyc_auth_fixed": True}).raise_for_status()

    retest_res = client.post(
        f"/api/findings/{bola_finding['id']}/retest",
        json={"environment_id": qa_env_id, "auth_profile_id": 1},
        headers=qa_headers,
    )
    assert retest_res.status_code == 200, retest_res.text
    retest = retest_res.json()
    assert retest["passed"] is True
    assert retest["new_status"] == "Retest Passed"

    # 9. Verify Dashboard metrics
    dash = client.get("/api/dashboard").json()
    assert dash["total_apis_discovered"] >= 6
    assert dash["total_test_cases_executed"] > 0
    assert dash["retest_passed"] >= 1

    # 10. Export all 4 report formats & verify no token leakage
    for fmt in ("json", "csv", "html", "xlsx"):
        rep = client.get(f"/api/reports/export?fmt={fmt}", headers=qa_headers)
        assert rep.status_code == 200
        assert len(rep.content) > 50
        if fmt != "xlsx":
            assert "digipay-qa-token-user-1001" not in rep.text
        else:
            wb = load_workbook(io.BytesIO(rep.content))
            assert "Executive Summary" in wb.sheetnames
            assert "Detailed Findings" in wb.sheetnames

    # 11. Verify scan cancellation & audit logs
    async_scan = client.post(
        "/api/scans",
        json={"environment_id": qa_env_id, "auth_profile_id": 1, "scan_mode": "passive", "endpoint_ids": postman_ep_ids},
        headers=qa_headers,
    )
    assert async_scan.status_code == 200
    cancel_res = client.post(f"/api/scans/{async_scan.json()['id']}/cancel", headers=qa_headers)
    assert cancel_res.status_code == 200
    assert cancel_res.json()["cancel_requested"] is True

    audits = client.get("/api/audit-logs").json()
    assert len(audits) >= 5

