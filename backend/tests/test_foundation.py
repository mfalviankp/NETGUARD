import unittest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool
from app.main import app
from app.database.base import Base
from app.database.session import get_db


class FoundationTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        def test_db():
            with Session(self.engine) as db:
                yield db
        app.dependency_overrides[get_db] = test_db
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        app.dependency_overrides.clear()
        self.engine.dispose()

    def event(self):
        r = self.client.post("/api/security/events", json={"title": "Lab alert", "event_type": "test", "severity": "high"})
        self.assertEqual(r.status_code, 201, r.text)
        return r.json()["id"]

    def incident(self, **changes):
        data = {"title": "Lab incident", "severity": "high", "risk_score": 75, "event_ids": [self.event()]}
        data.update(changes)
        return self.client.post("/api/incidents", json=data)

    def test_create_detail_and_links(self):
        r = self.incident()
        self.assertEqual(r.status_code, 201, r.text)
        item = r.json()
        self.assertEqual(item["status"], "open")
        self.assertTrue(item["created_at"].endswith("+00:00"))
        url = "/api/incidents/" + str(item["id"])
        self.assertEqual(self.client.get(url).json(), item)
        self.assertEqual([e["id"] for e in self.client.get(url + "/events").json()], item["event_ids"])

    def test_many_to_many(self):
        event_id = self.event()
        a = self.incident(event_ids=[event_id])
        b = self.incident(event_ids=[event_id])
        self.assertEqual((a.status_code, b.status_code), (201, 201))
        self.assertNotEqual(a.json()["id"], b.json()["id"])

    def test_missing_event_is_atomic(self):
        self.assertEqual(self.incident(event_ids=[99999]).status_code, 404)
        self.assertEqual(self.client.get("/api/incidents/summary").json()["total_incidents"], 0)

    def test_validation(self):
        for changes in ({"event_ids": [1, 1]}, {"risk_score": 101}, {"severity": "invalid"}, {"title": "   "}, {"source_ip": "invalid"}):
            with self.subTest(changes=changes):
                self.assertEqual(self.incident(**changes).status_code, 422)

    def test_status_lifecycle(self):
        url = "/api/incidents/" + str(self.incident().json()["id"]) + "/status"
        self.assertEqual(self.client.patch(url, json={"status": "investigating"}).json()["status"], "investigating")
        self.assertIsNotNone(self.client.patch(url, json={"status": "resolved", "reason": "Laboratory investigation completed."}).json()["resolved_at"])
        self.assertEqual(self.client.get("/api/incidents/summary").json()["active_incidents"], 0)
        self.assertIsNone(self.client.patch(url, json={"status": "open", "reason": "Additional laboratory evidence requires review."}).json()["resolved_at"])
        self.assertEqual(self.client.patch(url, json={"status": "invalid"}).status_code, 422)

    def test_filter_pagination_and_404(self):
        self.incident()
        self.assertEqual(len(self.client.get("/api/incidents?severity=high&status=open&limit=1").json()), 1)
        self.assertEqual(self.client.get("/api/incidents?severity=low").json(), [])
        self.assertEqual(self.client.get("/api/incidents?offset=1").json(), [])
        self.assertEqual(self.client.get("/api/incidents?limit=0").status_code, 422)
        self.assertEqual(self.client.get("/api/incidents/99999").status_code, 404)
        self.assertEqual(self.client.get("/api/incidents/99999/events").status_code, 404)


if __name__ == "__main__":
    unittest.main(verbosity=2)
