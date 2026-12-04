"""Unit tests for database schema, queries/alerts repositories, and auth persistence using a temporary DB."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import config
from auth.service import authenticate_user, create_user
from database.alerts_repo import get_alerts
from database.queries_repo import (
    clear_observations,
    complete_response,
    get_dashboard_stats,
    get_domain_names,
    get_domain_profile,
    get_queries,
    record_observation,
)
from database.schema import init_db


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.temp_db = Path(self.temp_dir.name) / "test_dns.db"
        self.db_patch = patch.object(config, "DB_PATH", self.temp_db)
        self.db_patch.start()
        init_db()

    def tearDown(self):
        self.db_patch.stop()
        self.temp_dir.cleanup()

    def test_record_query_alert_profile_and_clear(self):
        qid = record_observation(
            timestamp="2026-12-03T10:00:00.000+00:00",
            source_ip="192.168.1.10",
            destination_ip="8.8.8.8",
            domain="g00gle.xyz",
            query_type="A",
            risk_score=75,
            status="HIGH RISK",
            reasons=["Lookalike domain", "Suspicious TLD"],
            anomaly=False,
            event_key="evt-1" + "0" * 32,
        )
        self.assertIsNotNone(qid)
        complete_response("evt-1" + "0" * 32, "NOERROR: 1.2.3.4")

        queries = get_queries()
        self.assertEqual(len(queries), 1)
        self.assertEqual(queries[0]["response"], "NOERROR: 1.2.3.4")
        self.assertEqual(get_domain_names(), ["g00gle.xyz"])

        profile = get_domain_profile("g00gle.xyz")
        self.assertIsNotNone(profile)
        self.assertEqual(profile["query_count"], 1)

        alerts = get_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

        stats = get_dashboard_stats()
        self.assertEqual(stats["total_queries"], 1)
        self.assertEqual(stats["high_risk_domains"], 1)

        deleted = clear_observations()
        self.assertEqual(deleted, 1)
        self.assertEqual(get_queries(), [])
        self.assertEqual(get_alerts(), [])

    def test_user_creation_and_authentication(self):
        created = create_user("analyst_1", "StrongPass123!")
        self.assertEqual(created, "analyst_1")
        self.assertTrue(authenticate_user("analyst_1", "StrongPass123!"))
        self.assertFalse(authenticate_user("analyst_1", "WrongPass"))
        with self.assertRaises(ValueError):
            create_user("analyst_1", "AnotherPass123!")


if __name__ == "__main__":
    unittest.main()
