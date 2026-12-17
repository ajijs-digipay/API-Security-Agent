import csv
import html
import io
import json
import zipfile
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


def export_findings_csv(findings: list[VulnerabilityFinding]) -> bytes:
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Finding ID", "Scan ID", "Collection", "Collection Version", "Module", "API Name",
        "Endpoint", "Method", "Test Case ID", "Title", "Severity", "OWASP Category",
        "Validation", "Lifecycle", "Description", "Evidence", "Remediation",
    ])
    for finding in findings:
        ep = finding.endpoint
        writer.writerow([
            finding.vuln_code, finding.scan_id, finding.collection_name,
            finding.collection_version_id, finding.module_id, finding.api_name,
            finding.api_endpoint, finding.http_method, finding.test_case_id or "",
            finding.title, finding.severity, finding.security_category,
            finding.validation_status, finding.lifecycle_status, finding.description,
            json.dumps(finding.evidence), finding.recommended_remediation,
        ])
    return output.getvalue().encode("utf-8")


def export_findings_excel(findings: list[VulnerabilityFinding]) -> bytes:
    wb = Workbook()
    ws = wb.active
    ws.title = "Vulnerability Findings"
    headers = [
        "Finding ID", "Scan ID", "Collection", "Collection Version", "Module", "API Name",
        "Endpoint", "Method", "Test Case ID", "Title", "Severity", "OWASP Category",
        "Validation", "Lifecycle", "Description", "Evidence", "Remediation",
    ]
    ws.append(headers)
    header_fill = PatternFill(start_color="0F172A", end_color="0F172A", fill_type="solid")
    header_font = Font(color="FFFFFF", bold=True)
    for cell in ws[1]:
        cell.fill = header_fill
        cell.font = header_font
    for finding in findings:
        ws.append([
            finding.vuln_code, finding.scan_id, finding.collection_name,
            finding.collection_version_id, finding.module_id, finding.api_name,
            finding.api_endpoint, finding.http_method, finding.test_case_id or "",
            finding.title, finding.severity, finding.security_category,
            finding.validation_status, finding.lifecycle_status, finding.description,
            json.dumps(finding.evidence), finding.recommended_remediation,
        ])
    ws.auto_filter.ref = ws.dimensions
    retests = wb.create_sheet("Retest History")
    retests.append([
        "Original Finding ID", "Retested By", "Previous Status", "Retest Result",
        "Passed", "Evidence", "Remarks", "Retest Date",
    ])
    for finding in findings:
        for history in finding.retests:
            retests.append([
                finding.vuln_code, history.retested_by, history.previous_status,
                history.new_status, str(history.passed),
                json.dumps(history.new_evidence),
                history.comparison_summary, history.created_at.isoformat(),
            ])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def export_findings_pdf(findings: list[VulnerabilityFinding]) -> bytes:
    lines = ["DigiPay API Security Agent - Vulnerability Findings"]
    for finding in findings:
        lines.extend([
            f"{finding.vuln_code} | {finding.severity} | {finding.collection_name}",
            f"{finding.http_method} {finding.api_endpoint} | Scan: {finding.scan_id}",
            f"{finding.title}",
            f"Evidence: {json.dumps(finding.evidence, default=str)[:500]}",
            f"Remediation: {finding.recommended_remediation}",
            f"Validation: {finding.validation_status} | Lifecycle: {finding.lifecycle_status}",
            "",
        ])
    escaped = [line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")[:180] for line in lines]
    stream = "BT\n/F1 9 Tf\n50 790 Td\n"
    for index, line in enumerate(escaped):
        stream += f"{'0 -12 Td' if index else ''}\n({line}) Tj\n"
    stream += "\nET"
    stream_bytes = stream.encode("latin-1", "replace")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length " + str(len(stream_bytes)).encode("ascii") + b" >>\nstream\n" + stream_bytes + b"\nendstream",
    ]
    pdf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for number, obj in enumerate(objects, 1):
        offsets.append(len(pdf))
        pdf.extend(f"{number} 0 obj\n".encode("ascii") + obj + b"\nendobj\n")
    xref = len(pdf)
    pdf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    pdf.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        pdf.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    pdf.extend(f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF".encode("ascii"))
    return bytes(pdf)


def export_test_cases_csv(test_cases: list[SecurityTestCase]) -> bytes:
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "TC ID", "Collection", "Module", "API Name", "Method", "Security Category",
        "Scenario", "Preconditions", "Test Steps", "Test Data", "Expected Result",
        "Severity", "Status", "Verification", "Verified By", "Verification Date",
        "Verification Method", "Verification Remarks", "AI Confidence",
    ])
    for tc in test_cases:
        ep = tc.endpoint
        imp = ep.collection_import
        writer.writerow([
            tc.test_case_code,
            imp.source_name,
            ep.module_name,
            tc.api_name,
            ep.method,
            tc.security_category,
            tc.test_scenario,
            tc.preconditions,
            " | ".join(tc.test_steps),
            json.dumps(tc.required_test_data),
            tc.expected_result,
            tc.risk_level,
            tc.execution_status,
            tc.verification_status,
            tc.verified_by or "",
            tc.verified_at.isoformat() if tc.verified_at else "",
            tc.verification_method,
            tc.verification_remarks,
            tc.ai_confidence if tc.ai_confidence is not None else "",
        ])
    return output.getvalue().encode("utf-8")


def export_test_cases_excel(test_cases: list[SecurityTestCase]) -> bytes:
    wb = Workbook()
    ws = wb.active
    ws.title = "Security Test Cases"
    headers = [
        "TC ID", "Collection", "Module", "API Name", "Method", "Security Category",
        "Scenario", "Preconditions", "Test Steps", "Test Data", "Expected Result",
        "Severity", "Status", "Verification", "Verified By", "Verification Date",
        "Verification Method", "Verification Remarks", "AI Confidence",
    ]
    ws.append(headers)
    header_fill = PatternFill(start_color="0F172A", end_color="0F172A", fill_type="solid")
    header_font = Font(color="FFFFFF", bold=True)
    for cell in ws[1]:
        cell.fill = header_fill
        cell.font = header_font
    for tc in test_cases:
        ep = tc.endpoint
        ws.append([
            tc.test_case_code, ep.collection_import.source_name, ep.module_name, tc.api_name, ep.method,
            tc.security_category, tc.test_scenario, tc.preconditions, " | ".join(tc.test_steps),
            json.dumps(tc.required_test_data), tc.expected_result, tc.risk_level, tc.execution_status,
            tc.verification_status, tc.verified_by or "",
            tc.verified_at.isoformat() if tc.verified_at else "", tc.verification_method,
            tc.verification_remarks, tc.ai_confidence if tc.ai_confidence is not None else "",
        ])
    ws.auto_filter.ref = ws.dimensions
    for column in ws.columns:
        max_length = min(max(len(str(cell.value or "")) for cell in column), 60)
        ws.column_dimensions[column[0].column_letter].width = max_length + 2
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def export_test_cases_pdf(test_cases: list[SecurityTestCase]) -> bytes:
    lines = ["DigiPay API Security Agent - Security Test Cases"]
    for tc in test_cases:
        ep = tc.endpoint
        lines.extend([
            f"{tc.test_case_code} | {ep.collection_import.source_name} | {ep.module_name}",
            f"{tc.api_name} - {ep.method} {ep.path_template}",
            f"Category: {tc.security_category} | Severity: {tc.risk_level}",
            f"Scenario: {tc.test_scenario}",
            f"Expected: {tc.expected_result}",
            f"Status: {tc.execution_status} | Verification: {tc.verification_status}",
            f"Verified by: {tc.verified_by or 'Not verified'}",
            "",
        ])

    escaped = []
    for line in lines:
        safe = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        escaped.append(safe[:180])
    content_stream = "BT\n/F1 10 Tf\n50 790 Td\n"
    for index, line in enumerate(escaped):
        content_stream += f"0 -14 Td\n({line}) Tj\n" if index else f"({line}) Tj\n"
    content_stream += "\nET"
    stream = content_stream.encode("latin-1", "replace")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"\nendstream",
    ]
    pdf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for number, obj in enumerate(objects, 1):
        offsets.append(len(pdf))
        pdf.extend(f"{number} 0 obj\n".encode("ascii") + obj + b"\nendobj\n")
    xref = len(pdf)
    pdf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    pdf.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        pdf.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    pdf.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF".encode("ascii")
    )
    return bytes(pdf)


def export_scan_pdf(scan: Any, findings: list[Any], env: Any) -> bytes:
    summary = scan.approval_summary or {}
    lines = [
        "DigiPay API Security Agent - Security Scan Report",
        f"Scan: {scan.scan_code}",
        f"Project: {scan.project_name} | Release: {scan.release_version}",
        f"Environment: {env.name} | Status: {scan.status}",
        f"Recording Session: {summary.get('recording_code', 'N/A')}",
        f"Recorded Pages / Modules / APIs: {summary.get('pages_discovered', 0)} / "
        f"{summary.get('modules_discovered', 0)} / {summary.get('apis_discovered', 0)}",
        f"APIs Scanned: {len(scan.endpoint_ids)} | Checks: {scan.completed_checks}",
        f"Findings: {len(findings)}",
        "",
        "Executive Summary",
        "The result is not proof of an insecure application where no finding is detected.",
        "Assessment limitations and uncovered functionality must be reviewed before remediation decisions.",
        "",
        "Detailed Findings",
    ]
    for finding in findings:
        lines.extend([
            f"{finding.vuln_code} | {finding.severity} | {finding.api_endpoint}",
            f"Vulnerability: {finding.title}",
            f"Evidence: {json.dumps(finding.evidence, default=str)[:800]}",
            f"Recommendation: {finding.recommended_remediation}",
            f"Validation: {finding.validation_status} | Retest: {finding.lifecycle_status}",
            "",
        ])
    escaped = [
        line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")[:180]
        for line in lines
    ]
    stream = "BT\n/F1 9 Tf\n50 790 Td\n"
    for index, line in enumerate(escaped):
        stream += f"{'0 -12 Td' if index else ''}\n({line}) Tj\n"
    stream += "\nET"
    stream_bytes = stream.encode("latin-1", "replace")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length " + str(len(stream_bytes)).encode("ascii") + b" >>\nstream\n" + stream_bytes + b"\nendstream",
    ]
    pdf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for number, obj in enumerate(objects, 1):
        offsets.append(len(pdf))
        pdf.extend(f"{number} 0 obj\n".encode("ascii") + obj + b"\nendobj\n")
    xref = len(pdf)
    pdf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    pdf.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        pdf.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    pdf.extend(f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF".encode("ascii"))
    return bytes(pdf)


def export_scan_docx(scan: Any, findings: list[Any], env: Any) -> bytes:
    summary = scan.approval_summary or {}
    paragraphs = [
        "DigiPay API Security Agent - Security Scan Report",
        f"Scan: {scan.scan_code}",
        f"Project: {scan.project_name} | Release: {scan.release_version}",
        f"Environment: {env.name}",
        f"Recording Session: {summary.get('recording_code', 'N/A')}",
        f"Recorded Pages / Modules / APIs: {summary.get('pages_discovered', 0)} / "
        f"{summary.get('modules_discovered', 0)} / {summary.get('apis_discovered', 0)}",
        f"Status: {scan.status} | APIs Scanned: {len(scan.endpoint_ids)} | Checks: {scan.completed_checks}",
        "Executive Summary",
        "No finding should not be interpreted as proof that the API is secure.",
        "Assessment limitations and uncovered functionality must be reviewed before remediation decisions.",
        "Detailed Findings",
    ]
    for finding in findings:
        paragraphs.extend([
            f"{finding.vuln_code} - {finding.severity} - {finding.title}",
            f"Endpoint: {finding.http_method} {finding.api_endpoint}",
            f"Description: {finding.description}",
            f"Evidence: {json.dumps(finding.evidence, default=str)[:1200]}",
            f"Impact: {finding.risk_business_impact}",
            f"Recommendation: {finding.recommended_remediation}",
        ])
    body = "".join(
        f"<w:p><w:r><w:t>{html.escape(paragraph)}</w:t></w:r></w:p>"
        for paragraph in paragraphs
    )
    document = (
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
        "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">"
        f"<w:body>{body}<w:sectPr/></w:body></w:document>"
    )
    content_types = (
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Types "
        "xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">"
        "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>"
        "<Default Extension=\"xml\" ContentType=\"application/xml\"/>"
        "<Override PartName=\"/word/document.xml\" "
        "ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>"
        "</Types>"
    )
    rels = (
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Relationships "
        "xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">"
        "<Relationship Id=\"rId1\" "
        "Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" "
        "Target=\"word/document.xml\"/></Relationships>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", content_types)
        archive.writestr("_rels/.rels", rels)
        archive.writestr("word/document.xml", document)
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
