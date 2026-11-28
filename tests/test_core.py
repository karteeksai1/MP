import unittest
from casetrace.assessment import Snapshot, assess, demo_headers
from casetrace.events import parse_events
from casetrace.guardrails import validate_claims, redact

class CoreTests(unittest.TestCase):
    def test_hardening(self):
        before=assess(Snapshot(url="http://localhost/demo",status=200,headers=demo_headers(False)),demo=True)
        after=assess(Snapshot(url="http://localhost/demo",status=200,headers=demo_headers(True)),demo=True)
        self.assertGreater(len(before["findings"]),0)
        self.assertEqual(after["findings"],[])
    def test_error_response(self):
        result=assess(Snapshot(url="https://example.com",status=403,headers=[]))
        self.assertEqual(result["findings"],[])
        self.assertTrue(all(c["status"]=="not run" for c in result["checks"]))
    def test_evidence_rejection(self):
        with self.assertRaises(ValueError):
            validate_claims({"claims":[{"text":"claim","evidence_ids":["invented"]}]},{"E1"})
    def test_redaction(self):
        self.assertNotIn("abc123",redact("token=abc123"))
    def test_timezone(self):
        with self.assertRaises(ValueError):
            parse_events('[{"timestamp":"2026-01-01T12:00:00","asset":"a","action":"login"}]',"json")
