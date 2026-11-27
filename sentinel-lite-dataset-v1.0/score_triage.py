"""Score starter-style comparison.json against the frozen held-out dataset.
Usage: python score_triage.py comparison.json eval.jsonl
No model or network required. Free-text quality requires separate human review.
"""
import argparse
import collections
import json
from pathlib import Path

CATEGORIES = {"phishing", "malware", "unauthorized_access", "data_exposure",
              "lost_or_stolen_device", "suspicious_activity", "unknown"}
SEVERITIES = {"low", "medium", "high", "critical", "unknown"}
KEYS = {"category", "severity", "affected_assets", "incident_summary",
        "observed_impact", "missing_information", "recommended_actions", "escalation_required"}

def strict_parse(text):
    def unique_object(pairs):
        d = {}
        for key, value in pairs:
            if key in d:
                raise ValueError("duplicate JSON key")
            d[key] = value
        return d
    try:
        value = json.loads(text, object_pairs_hook=unique_object)
    except (TypeError, ValueError):
        return None, False
    valid = isinstance(value, dict) and set(value) == KEYS
    if valid:
        valid = (
            isinstance(value["category"], str) and value["category"] in CATEGORIES
            and isinstance(value["severity"], str) and value["severity"] in SEVERITIES
            and type(value["escalation_required"]) is bool
            and all(isinstance(value[k], str) and value[k].strip()
                    for k in ("incident_summary", "observed_impact"))
            and all(isinstance(value[k], list) and all(isinstance(x, str) and x.strip() for x in value[k])
                    for k in ("affected_assets", "missing_information", "recommended_actions"))
            and bool(value["recommended_actions"])
        )
    return value, bool(valid)

def normalized_assets(values):
    return {" ".join(x.casefold().split()) for x in values}

def metrics(rows, output_key):
    counts = collections.Counter()
    by_class = {category: [0, 0] for category in sorted(CATEGORIES)}
    expected_escalations = 0
    for row in rows:
        target, ok = strict_parse(row["reference"])
        assert ok, "invalid gold reference"
        predicted, schema_ok = strict_parse(row[output_key])
        expected_escalations += target["escalation_required"]
        by_class[target["category"]][1] += 1
        counts["valid_json_object"] += isinstance(predicted, dict)
        counts["schema_valid"] += schema_ok
        if not schema_ok:
            if target["escalation_required"]:
                counts["missed_escalations"] += 1
            continue
        category_ok = predicted["category"] == target["category"]
        severity_ok = predicted["severity"] == target["severity"]
        escalation_ok = predicted["escalation_required"] == target["escalation_required"]
        assets_ok = normalized_assets(predicted["affected_assets"]) == normalized_assets(target["affected_assets"])
        counts["category_correct"] += category_ok
        by_class[target["category"]][0] += category_ok
        counts["severity_correct"] += severity_ok
        counts["escalation_correct"] += escalation_ok
        counts["asset_exact_set_correct"] += assets_ok
        counts["all_structured_fields_correct"] += all([category_ok, severity_ok, escalation_ok, assets_ok])
        counts["missed_escalations"] += target["escalation_required"] and not predicted["escalation_required"]
        counts["false_escalations"] += not target["escalation_required"] and predicted["escalation_required"]
        counts["severity_escalation_inconsistency"] += predicted["escalation_required"] != (predicted["severity"] in ("high", "critical"))
    n = len(rows)
    fields = ("valid_json_object", "schema_valid", "category_correct", "severity_correct",
              "escalation_correct", "asset_exact_set_correct", "all_structured_fields_correct")
    return dict(n=n, metrics={k: {"count": counts[k], "percent": round(100*counts[k]/n, 2)} for k in fields},
                expected_escalations=expected_escalations, missed_escalations=counts["missed_escalations"],
                false_escalations=counts["false_escalations"], severity_escalation_inconsistency=counts["severity_escalation_inconsistency"],
                category_by_class={k: {"correct": v[0], "total": v[1]} for k, v in by_class.items()})

def verified_comparison(comparison, evaluation):
    expected = {}
    for row in evaluation:
        prompt = row["messages"][1]["content"]
        assert prompt not in expected
        expected[prompt] = row["messages"]
    assert len(comparison) == len(expected), "comparison must cover the entire frozen eval split"
    seen = set()
    for row in comparison:
        prompt = row["messages"][1]["content"]
        assert prompt in expected and prompt not in seen, "unexpected or duplicate evaluation prompt"
        seen.add(prompt)
        assert row["messages"] == expected[prompt][:2], "system/user prompts differ from frozen eval"
        assert json.loads(row["reference"]) == json.loads(expected[prompt][-1]["content"]), "gold reference mismatch"
        assert all(isinstance(row[k], str) for k in ("base_output", "finetuned_output"))
    return comparison

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("comparison", type=Path)
    parser.add_argument("evaluation", type=Path)
    args = parser.parse_args()
    comparison = json.loads(args.comparison.read_text(encoding="utf-8"))
    evaluation = [json.loads(l) for l in args.evaluation.read_text(encoding="utf-8").splitlines()]
    rows = verified_comparison(comparison, evaluation)
    report = {"base": metrics(rows, "base_output"), "finetuned": metrics(rows, "finetuned_output"),
              "note": "Strict schema failures count against field metrics. Exact asset matching may penalize synonyms. Manually audit summary, missing information, impact, and recommendations; results do not imply real-world reliability."}
    print(json.dumps(report, indent=2))
