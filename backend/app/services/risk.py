from dataclasses import dataclass


@dataclass(frozen=True)
class RiskProfile:
    severity: str
    cvss_score: float
    cvss_vector: str
    confidence: str


MODULE_CRITICALITY = {
    "MOD-01": "User Onboarding & Account Access",
    "MOD-02": "Wallet Top-up & Funding",
    "MOD-03": "P2P / Account Transfer",
    "MOD-04": "Bank Payout & Disbursement",
    "MOD-05": "Payment Request Collection",
    "MOD-06": "Transaction Ledger & History",
    "MOD-07": "Customer KYC & PII Verification",
}

HIGH_IMPACT_MODULES = {"MOD-02", "MOD-03", "MOD-04", "MOD-07"}


DEFAULT_RISK_MAP: dict[str, RiskProfile] = {
    "auth_missing": RiskProfile("Critical", 9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "High"),
    "auth_invalid": RiskProfile("High", 8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", "High"),
    "auth_scheme_mismatch": RiskProfile("High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "High"),
    "bola_idor": RiskProfile("Critical", 9.0, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N", "High"),
    "bfla_privilege": RiskProfile("Critical", 8.8, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "High"),
    "mass_assignment": RiskProfile("High", 8.1, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:L", "Medium"),
    "input_injection": RiskProfile("High", 8.6, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "Medium"),
    "ssrf_probe": RiskProfile("High", 7.8, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N", "Medium"),
    "rate_limiting": RiskProfile("Medium", 5.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", "Medium"),
    "error_disclosure": RiskProfile("Medium", 5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "High"),
    "security_headers": RiskProfile("Low", 3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", "High"),
    "tls_transport": RiskProfile("Medium", 5.9, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", "High"),
}


def classify_finding(check_key: str, module_id: str) -> tuple[str, float, str, str, str]:
    profile = DEFAULT_RISK_MAP.get(
        check_key,
        RiskProfile("Medium", 5.0, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", "Medium"),
    )
    severity = profile.severity
    score = profile.cvss_score
    if module_id in HIGH_IMPACT_MODULES and severity == "High" and check_key in ("mass_assignment", "input_injection"):
        severity = "Critical"
        score = min(9.8, round(score + 0.9, 1))

    domain = MODULE_CRITICALITY.get(module_id, "Fintech API Operations")
    impact = (
        f"Affects {domain} ({module_id}). Exploitation could expose sensitive customer/KYC records, "
        f"compromise wallet/transfer integrity, or weaken regulatory compliance."
    )
    return severity, score, profile.cvss_vector, profile.confidence, impact
