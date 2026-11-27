REQUIRED_FIELDS = {
    "category", "severity", "affected_assets",
    "incident_summary", "observed_impact",
    "missing_information", "recommended_actions",
    "escalation_required"
}

CATEGORIES = {
    "phishing", "malware", "unauthorized_access",
    "data_exposure", "lost_or_stolen_device",
    "suspicious_activity", "unknown"
}

SEVERITIES = {"low", "medium", "high", "critical", "unknown"}

def validate_report(report):
    if not isinstance(report, dict):
        return False

    if set(report) != REQUIRED_FIELDS:
        return False

    if report["category"] not in CATEGORIES:
        return False

    if report["severity"] not in SEVERITIES:
        return False

    for field in ("affected_assets", "missing_information", "recommended_actions"):
        if not isinstance(report[field], list):
            return False
        if not all(isinstance(item, str) for item in report[field]):
            return False

    for field in ("incident_summary", "observed_impact"):
        if not isinstance(report[field], str):
            return False

    if type(report["escalation_required"]) is not bool:
        return False

    return report["escalation_required"] == (
        report["severity"] in ("high", "critical")
    )
