import csv
import html
import io
import json
from datetime import datetime, timezone
from typing import Any
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill
from sqlalchemy.orm import Session

from ..models import ApiEndpoint, RetestHistory, SecurityTestCase, VulnerabilityFinding
from ..security_utils import mask_dict
from .ai_engine import generate_executive_summary


def build_report_payload(db: Session, project_name: str | None = None, release_version: str | None = None, module_id: str | None = None) -> dict[str, Any]:
    ep_q = db.query(ApiEndpoint)
    f_q = db.query(VulnerabilityFinding)
    if project_name:
        ep_q = ep_q.filter(ApiEndpoint.project_name == project_name)
        f_q = f_q.filter(VulnerabilityFinding.project_name == project_name)
    if release_version:
        ep_q = ep_q.filter(ApiEndpoint.release_version == release_version)
        f_q = f_q.filter(VulnerabilityFinding.release_version == release_version)
    if module_id:
        ep_q = ep_q.filter(ApiEndpoint.module_id == module_id)
        f_q = f_q.filter(VulnerabilityFinding.module_id == module_id)

    endpoints = ep_q.all()
    ep_ids = [e.id for e in endpoints]
    test_cases = db.query(SecurityTestCase).filter(SecurityTestCase.endpoint_id.in_(ep_ids)).all() if ep_ids else []
    findings = f_q.all()
    retests = db.query(RetestHistory).all()

    sev_counts = {s: 0 for s in ("Critical", "High", "Medium", "Low", "Informational")}
    for f in findings:
        if f.validation_status != "False Positive":
            sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

    executed_tcs = [tc for tc in test_cases if tc.is_executed]
    passed_tcs = [tc for tc in executed_tcs if tc.execution_status == "Passed"]
    failed_tcs = [tc for tc in executed_tcs if tc.execution_status == "Failed"]

    stats = {
        "total_apis": len(endpoints),
        "tested_apis": len([e for e in endpoints if e.scan_status == "Completed"]),
        "total_test_cases": len(test_cases),
        "executed_test_cases": len(executed_tcs),
        "passed_test_cases": len(passed_tcs),
        "failed_test_cases": len(failed_tcs),
        "critical": sev_counts["Critical"],
        "high": sev_counts["High"],
        "medium": sev_counts["Medium"],
        "low": sev_counts["Low"],
        "informational": sev_counts["Informational"],
        "confirmed": len([f for f in findings if f.validation_status == "Confirmed"]),
        "potential": len([f for f in findings if f.validation_status == "Potential"]),
        "false_positives": len([f for f in findings if f.validation_status == "False Positive"]),
    }

    exec_summary = generate_executive_summary(stats)
    qa_conclusion = (
        "Conditional / Hold Release: Critical or High confirmed/potential security findings must be remediated and retested."
        if (stats["critical"] > 0 or stats["high"] > 0)
        else "Approved for QA Security Sign-off: No open Critical or High vulnerabilities detected."
    )

    return mask_dict({
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "project_release_info": {
            "organization": "DigiPay.Guru",
            "project": project_name or "DigiPay Core",
            "release": release_version or "All Releases",
            "module_filter": module_id or "All Modules",
        },
        "executive_summary": exec_summary,
        "coverage_metrics": stats,
        "severity_distribution": sev_counts,
        "api_inventory": [
            {
                "endpoint_code": e.endpoint_code,
                "module": f"{e.module_id} ({e.module_name})",
                "api_name": e.api_name,
                "method": e.method,
                "path": e.path_template,
                "auth_type": e.auth_type,
                "security_status": e.security_status,
                "scan_status": e.scan_status,
            }
            for e in endpoints
        ],
        "executed_test_cases": [
            {
                "test_case_code": tc.test_case_code,
                "api_name": tc.api_name,
                "category": tc.security_category,
                "scenario": tc.test_scenario,
                "risk_level": tc.risk_level,
                "status": tc.execution_status,
                "verified": tc.is_verified,
            }
            for tc in executed_tcs
        ],
        "detailed_findings": [
            {
                "vuln_code": f.vuln_code,
                "title": f.title,
                "module_id": f.module_id,
                "method": f.http_method,
                "endpoint": f.api_endpoint,
                "category": f.security_category,
                "severity": f.severity,
                "cvss_score": f.cvss_score,
                "confidence": f.confidence_level,
                "validation_status": f.validation_status,
                "lifecycle_status": f.lifecycle_status,
                "description": f.description,
                "business_impact": f.risk_business_impact,
                "remediation": f.recommended_remediation,
                "evidence": f.evidence,
            }
            for f in findings
        ],
        "retesting_status": [
            {
                "finding_id": r.finding_id,
                "retested_by": r.retested_by,
                "previous_status": r.previous_status,
                "new_status": r.new_status,
                "passed": r.passed,
                "summary": r.comparison_summary,
                "retested_at": r.created_at.isoformat(),
            }
            for r in retests
        ],
        "qa_security_conclusion": qa_conclusion,
    })


def export_json_report(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, indent=2, default=str).encode("utf-8")


def export_csv_report(payload: dict[str, Any]) -> bytes:
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Vuln ID", "Title", "Module", "Method", "Endpoint", "OWASP Category",
        "Severity", "CVSS", "Confidence", "Validation Status", "Lifecycle Status", "Remediation",
    ])
    for f in payload["detailed_findings"]:
        writer.writerow([
            f["vuln_code"], f["title"], f["module_id"], f["method"], f["endpoint"],
            f["category"], f["severity"], f["cvss_score"], f["confidence"],
            f["validation_status"], f["lifecycle_status"], f["remediation"],
        ])
    return output.getvalue().encode("utf-8")


def export_excel_report(payload: dict[str, Any]) -> bytes:
    wb = Workbook()
    header_fill = PatternFill(start_color="0F172A", end_color="0F172A", fill_type="solid")
    header_font = Font(color="FFFFFF", bold=True)

    # Sheet 1: Executive Summary
    ws_sum = wb.active
    ws_sum.title = "Executive Summary"
    rows = [
        ("Organization", payload["project_release_info"]["organization"]),
        ("Project", payload["project_release_info"]["project"]),
        ("Release", payload["project_release_info"]["release"]),
        ("Generated At", payload["generated_at"]),
        ("Executive Summary", payload["executive_summary"]),
        ("QA Conclusion", payload["qa_security_conclusion"]),
    ]
    for r in rows:
        ws_sum.append(list(r))
    ws_sum.append([])
    ws_sum.append(["Metric", "Value"])
    for k, v in payload["coverage_metrics"].items():
        ws_sum.append([k.replace("_", " ").title(), v])

    # Sheet 2: Findings
    ws_find = wb.create_sheet("Detailed Findings")
    f_headers = ["Vuln ID", "Title", "Module", "Method", "Endpoint", "Category", "Severity", "CVSS", "Confidence", "Validation", "Lifecycle", "Remediation"]
    ws_find.append(f_headers)
    for cell in ws_find[1]:
        cell.fill = header_fill
        cell.font = header_font
    for f in payload["detailed_findings"]:
        ws_find.append([
            f["vuln_code"], f["title"], f["module_id"], f["method"], f["endpoint"],
            f["category"], f["severity"], f["cvss_score"], f["confidence"],
            f["validation_status"], f["lifecycle_status"], f["remediation"],
        ])

    # Sheet 3: API Inventory
    ws_inv = wb.create_sheet("API Inventory")
    inv_headers = ["Endpoint ID", "Module", "API Name", "Method", "Path", "Auth", "Security Status", "Scan Status"]
    ws_inv.append(inv_headers)
    for cell in ws_inv[1]:
        cell.fill = header_fill
        cell.font = header_font
    for e in payload["api_inventory"]:
        ws_inv.append([e["endpoint_code"], e["module"], e["api_name"], e["method"], e["path"], e["auth_type"], e["security_status"], e["scan_status"]])

    # Sheet 4: Executed Test Cases
    ws_tc = wb.create_sheet("Executed Test Cases")
    tc_headers = ["Test Case ID", "API Name", "OWASP Category", "Scenario", "Risk Level", "Status", "Verified"]
    ws_tc.append(tc_headers)
    for cell in ws_tc[1]:
        cell.fill = header_fill
        cell.font = header_font
    for tc in payload["executed_test_cases"]:
        ws_tc.append([tc["test_case_code"], tc["api_name"], tc["category"], tc["scenario"], tc["risk_level"], tc["status"], str(tc["verified"])])

    # Sheet 5: Retest History
    ws_ret = wb.create_sheet("Retesting Status")
    r_headers = ["Finding ID", "Retested By", "Previous Status", "New Status", "Passed", "Summary", "Timestamp"]
    ws_ret.append(r_headers)
    for cell in ws_ret[1]:
        cell.fill = header_fill
        cell.font = header_font
    for r in payload["retesting_status"]:
        ws_ret.append([r["finding_id"], r["retested_by"], r["previous_status"], r["new_status"], str(r["passed"]), r["summary"], r["retested_at"]])

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def export_html_report(payload: dict[str, Any]) -> bytes:
    esc = html.escape
    metrics = payload["coverage_metrics"]
    finding_rows = "".join(
        f"<tr><td>{esc(f['vuln_code'])}</td><td>{esc(f['severity'])}</td><td>{esc(str(f['cvss_score']))}</td>"
        f"<td>{esc(f['method'])} {esc(f['endpoint'])}</td><td>{esc(f['title'])}</td>"
        f"<td>{esc(f['validation_status'])}</td><td>{esc(f['lifecycle_status'])}</td>"
        f"<td>{esc(f['remediation'])}</td></tr>"
        for f in payload["detailed_findings"]
    )
    inv_rows = "".join(
        f"<tr><td>{esc(e['endpoint_code'])}</td><td>{esc(e['module'])}</td><td>{esc(e['method'])}</td>"
        f"<td>{esc(e['path'])}</td><td>{esc(e['auth_type'])}</td><td>{esc(e['security_status'])}</td></tr>"
        for e in payload["api_inventory"]
    )
    tc_rows = "".join(
        f"<tr><td>{esc(t['test_case_code'])}</td><td>{esc(t['api_name'])}</td><td>{esc(t['category'])}</td>"
        f"<td>{esc(t['scenario'])}</td><td>{esc(t['status'])}</td></tr>"
        for t in payload["executed_test_cases"]
    )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>DigiPay API Security Assessment Report</title>
<style>
  body {{ font-family: Segoe UI, Arial, sans-serif; margin: 32px; color: #0f172a; background: #f8fafc; }}
  h1, h2 {{ color: #0f172a; }}
  .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 20px; margin-bottom: 20px; }}
  .grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; }}
  .stat {{ background: #f1f5f9; padding: 12px; border-radius: 6px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 8px; text-align: left; }}
  th {{ background: #0f172a; color: #fff; }}
</style>
</head>
<body>
  <h1>DigiPay API Security Agent — Security Assessment Report</h1>
  <div class="card">
    <h2>1. Executive Summary &amp; 2. Project Information</h2>
    <p><strong>Organization:</strong> {esc(payload['project_release_info']['organization'])} |
       <strong>Project:</strong> {esc(payload['project_release_info']['project'])} |
       <strong>Release:</strong> {esc(payload['project_release_info']['release'])} |
       <strong>Generated:</strong> {esc(payload['generated_at'])}</p>
    <p>{esc(payload['executive_summary'])}</p>
  </div>
  <div class="card">
    <h2>3. Coverage &amp; Vulnerability Summary</h2>
    <div class="grid">
      <div class="stat"><strong>Total APIs:</strong> {metrics['total_apis']}</div>
      <div class="stat"><strong>Tested APIs:</strong> {metrics['tested_apis']}</div>
      <div class="stat"><strong>Executed Cases:</strong> {metrics['executed_test_cases']} / {metrics['total_test_cases']}</div>
      <div class="stat"><strong>Critical / High:</strong> {metrics['critical']} / {metrics['high']}</div>
    </div>
  </div>
  <div class="card">
    <h2>4. API Inventory</h2>
    <table><thead><tr><th>ID</th><th>Module</th><th>Method</th><th>Path</th><th>Auth</th><th>Status</th></tr></thead><tbody>{inv_rows}</tbody></table>
  </div>
  <div class="card">
    <h2>5. Detailed Findings &amp; Remediation</h2>
    <table><thead><tr><th>ID</th><th>Severity</th><th>CVSS</th><th>Endpoint</th><th>Title</th><th>Validation</th><th>Lifecycle</th><th>Remediation</th></tr></thead><tbody>{finding_rows}</tbody></table>
  </div>
  <div class="card">
    <h2>6. Executed Security Test Cases</h2>
    <table><thead><tr><th>ID</th><th>API</th><th>Category</th><th>Scenario</th><th>Result</th></tr></thead><tbody>{tc_rows}</tbody></table>
  </div>
  <div class="card">
    <h2>7. QA Security Conclusion</h2>
    <p><strong>{esc(payload['qa_security_conclusion'])}</strong></p>
  </div>
</body>
</html>"""
    return doc.encode("utf-8")
