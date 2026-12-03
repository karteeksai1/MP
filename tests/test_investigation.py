import json
import unittest
from unittest.mock import patch
from casetrace.events import parse_events
from casetrace.investigation import investigate
from casetrace.llm import explain
from casetrace.simulation import evaluate_scenario

class InvestigationTests(unittest.TestCase):
    def test_pipeline(self):
        rows=[dict(timestamp=f"2026-01-01T10:00:0{i}Z",asset="demo",action="login",
                   request_id="shared",status=200,duration_ms=30,bytes_sent=1200) for i in range(2)]
        result=investigate(parse_events(json.dumps(rows),"json"))
        self.assertEqual(result["links"][0]["evidence_ids"],["E1","E2"])
        self.assertEqual(len(result["predictions"]),2)
        self.assertEqual(len(result["predictions"][0]["scores"]),2)
    @patch.dict("os.environ", {"CASETRACE_LLM":"groq","GROQ_API_KEY":""})
    def test_missing_key(self):
        self.assertEqual(explain([])["status"],"missing API key")
    def test_controlled_scenario_has_truth_and_metrics(self):
        result=evaluate_scenario()
        self.assertEqual(result["events"],6)
        self.assertGreaterEqual(result["link_recall"],0)
        self.assertEqual(len(result["ground_truth"]),6)
