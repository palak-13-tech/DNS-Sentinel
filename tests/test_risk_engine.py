"""Unit tests for core.risk_engine."""
import unittest
from unittest.mock import patch

from core.risk_engine import analyze_domain


class RiskEngineTests(unittest.TestCase):
    def test_clean_domain_without_vt_returns_safe_internal_band(self):
        with patch("core.risk_engine._virustotal_reputation", return_value={"available": False, "reason": "not configured"}):
            result = analyze_domain("example.com")
        self.assertEqual(result["classification"], "SAFE")
        self.assertEqual(result["risk_score"], 0)
        self.assertFalse(result["lookalike"])

    def test_lookalike_and_punycode_heuristics_score_points(self):
        with patch("core.risk_engine._virustotal_reputation", return_value={"available": False, "reason": "not configured"}):
            lookalike = analyze_domain("g00gle.com")
            puny = analyze_domain("xn--bcher-kva.example")
            exact = analyze_domain("google.com")
        self.assertTrue(lookalike["lookalike"])
        self.assertGreaterEqual(lookalike["risk_score"], 20)
        self.assertGreaterEqual(puny["risk_score"], 20)
        self.assertFalse(exact["lookalike"])
        self.assertEqual(exact["risk_score"], 0)

    def test_tunneling_anomaly_flags_high_entropy_and_frequency(self):
        label = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3"
        with patch("core.risk_engine._virustotal_reputation", return_value={"available": False, "reason": "not configured"}):
            result = analyze_domain(f"{label}.example.com", query_frequency=30, unique_subdomains=20)
        self.assertTrue(result["anomaly"])
        self.assertEqual(result["classification"], "HIGH RISK")


if __name__ == "__main__":
    unittest.main()
