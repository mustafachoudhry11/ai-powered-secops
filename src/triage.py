"""Explainable synthetic security alert triage engine; no external actions."""
import argparse
import json
from pathlib import Path

SEVERITY_POINTS = {"informational": 0, "low": 5, "medium": 15, "high": 25, "critical": 35}
INDICATOR_POINTS = {
    "multiple_failed_logins": 20,
    "success_after_failures": 25,
    "suspicious_process": 20,
    "malware_detection": 30,
    "privileged_account": 15,
    "unusual_location": 10,
}

def triage_alert(alert):
    required = ("id", "title", "category", "severity", "description")
    if not isinstance(alert, dict) or any(not alert.get(k) for k in required):
        raise ValueError("Each alert must include id, title, category, severity and description.")
    severity = str(alert["severity"]).lower()
    if severity not in SEVERITY_POINTS:
        raise ValueError(f"Unsupported severity: {severity}")
    indicators = alert.get("indicators", [])
    if not isinstance(indicators, list) or any(i not in INDICATOR_POINTS for i in indicators):
        raise ValueError("Indicators must be a list of supported indicator names.")
    score = SEVERITY_POINTS[severity] + sum(INDICATOR_POINTS[i] for i in set(indicators))
    score = min(score, 100)
    if score >= 70:
        priority = "Critical"
    elif score >= 45:
        priority = "High"
    elif score >= 20:
        priority = "Medium"
    else:
        priority = "Low"
    recommendations = {
        "Critical": ["Escalate immediately to the incident response lead.", "Validate account and endpoint evidence.", "Consider containment only after authorised human approval."],
        "High": ["Prioritise analyst investigation.", "Correlate identity, endpoint and network telemetry.", "Escalate if corroborating evidence is found."],
        "Medium": ["Review event context and related activity.", "Check whether the behaviour is expected.", "Document the analyst disposition."],
        "Low": ["Record the alert and review for related events.", "Close only after validating the available evidence."],
    }
    return {
        "id": alert["id"],
        "title": alert["title"],
        "category": alert["category"],
        "priority": priority,
        "risk_score": score,
        "summary": alert["description"],
        "indicators": sorted(set(indicators)),
        "recommended_actions": recommendations[priority],
        "requires_human_review": True,
        "response_executed": False,
        "assessment_note": "Rule-based lab prioritisation; not proof of compromise or an AI model prediction.",
    }

def assess_alerts(alerts):
    if not isinstance(alerts, list):
        raise ValueError("Input must be a JSON array of alerts.")
    return [triage_alert(alert) for alert in alerts]

def main():
    parser = argparse.ArgumentParser(description="Triage synthetic security alerts.")
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    alerts = json.loads(Path(args.input).read_text(encoding="utf-8"))
    results = assess_alerts(alerts)
    Path(args.output).write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"Assessed {len(results)} synthetic alert(s); wrote {args.output}")

if __name__ == "__main__":
    main()
