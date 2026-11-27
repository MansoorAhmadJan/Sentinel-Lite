import json
import urllib.request
from policy import assess_severity
from validator import validate_report

MODEL = "sentinel-lite-v2"

def analyze_incident(incident, verified_evidence=None):
    payload = {
        "model": MODEL,
        "messages": [{"role": "user", "content": incident}],
        "stream": False,
        "options": {"temperature": 0, "num_predict": 512}
    }

    request = urllib.request.Request(
        "http://localhost:11434/api/chat",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"}
    )

    with urllib.request.urlopen(request, timeout=120) as response:
        result = json.load(response)

    report = json.loads(result["message"]["content"])

    if not validate_report(report):
        raise ValueError("Model output failed validation. Human review required.")

    decision = assess_severity(
        verified_evidence or {}, report["severity"]
    )

    return {
        "model_report": report,
        "policy_decision": decision
    }
