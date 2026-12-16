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
from app.main import app, _seed_defaults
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
        json={"environment_id": prod_env["id"], "auth_profile_id": 1, "scan_mode": "active"},
        headers=qa_headers,
    )
    assert blocked_prod.status_code == 403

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
            "endpoint_ids": postman_ep_ids,
        },
        headers=qa_headers,
    )
    assert scan_res.status_code == 200, scan_res.text
    scan = scan_res.json()
    assert scan["status"] == "Completed"
    assert scan["findings_count"] >= 3

    # 7. Verify findings are Potential (not auto-Confirmed) and tokens are masked in evidence
    findings = client.get("/api/findings").json()
    assert len(findings) >= 3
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

