from policy import assess_severity

tests = [
    ({"widespread_confirmed_harm": True}, "critical"),
    ({"confirmed_sensitive_exposure": True}, "high"),
    ({"confirmed_compromise": True}, "high"),
    ({"authentication_secret_disclosed": True}, "high"),
    ({"sensitive_or_unlocked_device_lost": True}, "high"),
    ({"unresolved_device_loss": True}, "medium"),
    ({"credible_unresolved_concern": True}, "medium"),
    ({"prevented_incident": True}, "low"),
    ({}, "unknown"),
    ({"confirmed_compromise": True, "prevented_incident": True}, "high")
]

for i, (evidence, expected) in enumerate(tests, 1):
    result = assess_severity(evidence)
    assert result["severity"] == expected
    assert result["escalation_required"] == (expected in ("high", "critical"))
    assert result["human_review_required"] is True
    print(f"Test {i}: PASS")

print("All policy tests passed.")
