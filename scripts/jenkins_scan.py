"""Jenkins CI/CD runner for DigiPay API Security Agent (Section 8.4 / D-11)."""
import argparse
import json
import sys
from pathlib import Path
import httpx


def main() -> int:
    parser = argparse.ArgumentParser(description="Run DigiPay API Security Scan from Jenkins")
    parser.add_argument("--api-url", default="http://127.0.0.1:8082")
    parser.add_argument("--env-id", type=int, required=True)
    parser.add_argument("--auth-id", type=int, default=1)
    parser.add_argument("--module", default="")
    parser.add_argument("--collection-id", type=int, default=None)
    parser.add_argument("--fail-on-medium", type=int, default=None)
    parser.add_argument("--fail-on-low", type=int, default=None)
    parser.add_argument("--mode", choices=["active", "passive"], default="active")
    parser.add_argument("--approved", choices=["true", "false"], default="true")
    parser.add_argument("--project", default="DigiPay Core")
    parser.add_argument("--release", default="v1.0.0")
    parser.add_argument("--fail-on-critical", type=int, default=1)
    parser.add_argument("--fail-on-high", type=int, default=5)
    parser.add_argument("--report-dir", default="reports")
    args = parser.parse_args()

    headers = {"X-Digipay-User": "jenkins-ci", "X-Digipay-Role": "QA Lead"}
    base = args.api_url.rstrip("/")

    with httpx.Client(timeout=120.0, headers=headers) as client:
        # Ensure endpoints exist; load sample if empty
        eps = client.get(f"{base}/api/endpoints").json()
        if not eps:
            client.post(f"{base}/api/imports/load-sample", params={"project_name": args.project, "release_version": args.release}).raise_for_status()

        scan_resp = client.post(
            f"{base}/api/scans",
            params={"sync": "true"},
            json={
                "project_name": args.project,
                "release_version": args.release,
                "module_filter": args.module or None,
                "environment_id": args.env_id,
                "auth_profile_id": args.auth_id,
                "scan_mode": args.mode,
                "collection_id": args.collection_id,
                "approved": args.mode == "passive" or args.approved.lower() == "true",
            },
        )
        scan_resp.raise_for_status()
        scan = scan_resp.json()
        print(f"Scan {scan['scan_code']} finished: status={scan['status']} checks={scan['completed_checks']}/{scan['total_checks']} findings={scan['findings_count']}")

        out_dir = Path(args.report_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        for fmt in ("json", "html", "csv", "xlsx"):
            rep = client.get(f"{base}/api/reports/export", params={"fmt": fmt, "project_name": args.project})
            rep.raise_for_status()
            (out_dir / f"digipay_security_report.{fmt}").write_bytes(rep.content)

        dash = client.get(f"{base}/api/dashboard").json()
        crit = dash.get("critical_vulnerabilities", 0)
        high = dash.get("high_vulnerabilities", 0)
        medium = dash.get("medium_vulnerabilities", 0)
        low = dash.get("low_vulnerabilities", 0)
        print(json.dumps({"critical": crit, "high": high, "medium": medium, "low": low, "total_apis": dash.get("total_apis_discovered")}, indent=2))

        medium_exceeded = args.fail_on_medium is not None and medium >= args.fail_on_medium
        low_exceeded = args.fail_on_low is not None and low >= args.fail_on_low
        if crit >= args.fail_on_critical or high >= args.fail_on_high or medium_exceeded or low_exceeded:
            print(f"Threshold exceeded: Critical={crit}, High={high}, Medium={medium}, Low={low}")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
