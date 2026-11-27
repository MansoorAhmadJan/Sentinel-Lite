import json
from engine import analyze_incident

rows = [
    json.loads(line)
    for line in open("sentinel-lite-dataset-v1.0/eval.jsonl", encoding="utf-8")
]

metrics = dict(schema=0, category=0, severity=0, assets=0, escalation=0)
records = []

for i, row in enumerate(rows, 1):
    incident = row["messages"][-2]["content"]
    expected = json.loads(row["messages"][-1]["content"])

    try:
        actual = analyze_incident(incident)["model_report"]
        metrics["schema"] += 1
        metrics["category"] += actual["category"] == expected["category"]
        metrics["severity"] += actual["severity"] == expected["severity"]
        metrics["assets"] += sorted(actual["affected_assets"]) == sorted(expected["affected_assets"])
        metrics["escalation"] += actual["escalation_required"] == expected["escalation_required"]

        records.append({"incident": incident, "expected": expected, "actual": actual})
    except Exception as error:
        records.append({"incident": incident, "error": str(error)})

    print(f"Completed {i}/{len(rows)}", flush=True)

for name, score in metrics.items():
    print(f"{name}: {score}/{len(rows)} ({score/len(rows):.1%})")

with open("local-evaluation.json", "w", encoding="utf-8") as f:
    json.dump({"metrics": metrics, "total": len(rows), "records": records}, f, indent=2)
