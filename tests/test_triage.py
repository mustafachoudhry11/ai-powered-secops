import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from triage import assess_alerts, triage_alert

class TriageTests(unittest.TestCase):
    def test_high_risk_signin_is_critical(self):
        alert={"id":"T1","title":"Sign-in anomaly","category":"Identity","severity":"high","description":"Synthetic test","indicators":["multiple_failed_logins","success_after_failures","unusual_location"]}
        result=triage_alert(alert)
        self.assertEqual(result["priority"], "Critical")
        self.assertTrue(result["requires_human_review"])
        self.assertFalse(result["response_executed"])

    def test_malware_detection_scores_high(self):
        alert={"id":"T2","title":"Malware","category":"Endpoint","severity":"high","description":"Synthetic test","indicators":["malware_detection"]}
        self.assertEqual(triage_alert(alert)["priority"], "High")

    def test_duplicate_indicators_count_once(self):
        alert={"id":"T3","title":"Repeated","category":"Identity","severity":"medium","description":"Synthetic test","indicators":["privileged_account","privileged_account"]}
        self.assertEqual(triage_alert(alert)["risk_score"], 30)

    def test_missing_required_field_rejected(self):
        with self.assertRaises(ValueError):
            triage_alert({"id":"T4","title":"Incomplete"})

    def test_unknown_indicator_rejected(self):
        alert={"id":"T5","title":"Bad indicator","category":"Other","severity":"low","description":"Synthetic test","indicators":["unknown"]}
        with self.assertRaises(ValueError):
            triage_alert(alert)

    def test_all_sample_alerts_assessed(self):
        import json
        sample=Path(__file__).resolve().parents[1] / "samples" / "alerts.json"
        results=assess_alerts(json.loads(sample.read_text(encoding="utf-8")))
        self.assertEqual(len(results), 4)
        self.assertTrue(all(x["requires_human_review"] for x in results))

if __name__ == "__main__":
    unittest.main()
