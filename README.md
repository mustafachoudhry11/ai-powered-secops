# AI-Powered Security Operations (AI SecOps)

A portfolio lab demonstrating explainable, AI-assisted security alert triage and incident investigation using synthetic security events.

## What this project demonstrates
- Normalising and validating security alert data.
- Risk scoring and severity prioritisation using transparent rules.
- Evidence-based triage summaries and investigation recommendations.
- Human approval gates before any response action.
- Unit tests and continuous integration.

## Important scope and limitations
This is a **synthetic, offline demonstration**. It does not connect to a SIEM, cloud tenant, endpoint, threat-intelligence service or LLM API. The triage engine is deterministic and rule-based; it simulates an AI-assisted workflow but does not claim to be a production AI model. No response actions are executed.

## Run locally
Requires Python 3.10+ and no third-party packages.

```bash
python -m unittest discover -s tests -v
python src/triage.py --input samples/alerts.json --output triage-report.json
```

## Risk scoring
The engine assigns points for alert severity, suspicious indicators, repeated activity and privileged-account context. Scores are mapped to Critical, High, Medium or Low. The score is a prioritisation aid, not a probability of compromise.

## Human oversight
Every result includes a recommended next step and `requires_human_review: true`. Analysts must validate the evidence and approve any response outside this lab.

## Example scenarios
- Multiple failed sign-ins followed by a successful sign-in.
- Suspicious PowerShell execution on an endpoint.
- Unusual privileged account activity.
- Malware detection on a workstation.

All identities, hosts, addresses and events are fictional.