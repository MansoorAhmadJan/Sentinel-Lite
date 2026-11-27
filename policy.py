def assess_severity(evidence, model_severity="unknown"):
    rules = [
        ("widespread_confirmed_harm", "critical"),
        ("confirmed_sensitive_exposure", "high"),
        ("confirmed_compromise", "high"),
        ("authentication_secret_disclosed", "high"),
        ("sensitive_or_unlocked_device_lost", "high"),
        ("unresolved_device_loss", "medium"),
        ("credible_unresolved_concern", "medium"),
        ("prevented_incident", "low"),
    ]

    for fact, severity in rules:
        if evidence.get(fact) is True:
            return {
                "severity": severity,
                "escalation_required": severity in ("high", "critical"),
                "policy_reason": fact,
                "human_review_required": True
            }

    return {
        "severity": model_severity,
        "escalation_required": model_severity in ("high", "critical"),
        "policy_reason": "No verified policy condition",
        "human_review_required": True
    }
