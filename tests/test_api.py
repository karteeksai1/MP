import tempfile
import unittest
from pathlib import Path
from fastapi.testclient import TestClient
from casetrace.main import app
from casetrace import store

class ApiTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.old=store.DB
        store.DB=Path(self.temp.name)/"test.sqlite"
        self.client=TestClient(app)
    def tearDown(self):
        store.DB=self.old
        self.temp.cleanup()
    def test_assessment_history(self):
        response=self.client.post("/api/assess/demo",json={"path":"/demo/before"})
        self.assertEqual(response.status_code,200)
        self.assertEqual(len(self.client.get("/api/records").json()),1)
    def test_invalid_demo(self):
        self.assertEqual(self.client.post("/api/assess/demo",json={"path":"/etc/passwd"}).status_code,422)
    def test_missing_record(self):
        self.assertEqual(self.client.post("/api/records/missing/explain").status_code,404)
    def test_home(self):
        self.assertEqual(self.client.get("/").status_code,200)
