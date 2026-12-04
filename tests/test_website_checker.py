"""Unit tests for services.website_checker and views.website_checker."""
import os
import socket
import ssl
import unittest
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, Mock, patch

from intel import virustotal
from intel.dns_resolver import _is_non_public_ip, _resolve_dns
from intel.tls_check import _check_tls_certificate
from services.website_checker import check_website
from views.website_checker import render_website_checker


def _make_ssl_verify_error(code: int, message: str) -> ssl.SSLCertVerificationError:
    err = ssl.SSLCertVerificationError(1, message)
    err.verify_code = code
    err.verify_message = message
    return err


class WebsiteCheckerModuleTests(unittest.TestCase):
    def setUp(self):
        with virustotal._VT_LOCK:
            virustotal._VT_CACHE.clear()

    def test_vt_cache_and_extra_attributes(self):
        resp = Mock(status_code=200)
        resp.json.return_value = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 50, "undetected": 5},
                    "reputation": 100,
                    "categories": {"Vendor": "search engines"},
                    "creation_date": 874281600,
                }
            }
        }
        with patch.dict(os.environ, {"DNS_VIRUSTOTAL_API_KEY": "key-1"}):
            with patch("intel.virustotal.requests.get", return_value=resp) as get_mock:
                result = virustotal._virustotal_reputation("google.com")
        self.assertTrue(result["available"])
        self.assertIn("google.com", virustotal._VT_CACHE)
        self.assertEqual(result["reputation"], 100)
        self.assertEqual(result["categories"], ["search engines"])
        self.assertEqual(result["creation_date"], "1997-09-15")
        self.assertEqual(get_mock.call_count, 1)

    def test_dns_nxdomain_and_non_public_ip(self):
        nx_err = socket.gaierror(getattr(socket, "EAI_NONAME", 11001), "Name or service not known")
        with patch("intel.dns_resolver.socket.getaddrinfo", side_effect=nx_err):
            res = _resolve_dns("nonexistent-domain-abc123xyz.com", timeout=1.0)
        self.assertFalse(res["resolved"])
        self.assertEqual(res["status"], "nxdomain")
        self.assertIsNotNone(_is_non_public_ip("127.0.0.1"))
        self.assertIsNone(_is_non_public_ip("8.8.8.8"))

    def test_tls_expired_and_self_signed(self):
        with patch("intel.tls_check.socket.create_connection", side_effect=_make_ssl_verify_error(10, "certificate has expired")):
            expired = _check_tls_certificate("expired.badssl.com")
        self.assertEqual(expired["status"], "expired")
        self.assertEqual(expired["risk_points"], 25)

        with patch("intel.tls_check.socket.create_connection", side_effect=_make_ssl_verify_error(18, "self-signed certificate")):
            self_signed = _check_tls_certificate("self-signed.badssl.com")
        self.assertEqual(self_signed["status"], "self-signed")
        self.assertEqual(self_signed["risk_points"], 25)

    def test_check_website_never_returns_false_safe_without_reputation(self):
        env_clean = {
            "DNS_VIRUSTOTAL_API_KEY": "",
            "DNS_SAFE_BROWSING_API_KEY": "",
            "DNS_URLHAUS_AUTH_KEY": "",
        }
        with patch.dict(os.environ, env_clean):
            with patch("services.website_checker._resolve_dns", return_value={
                "resolved": True, "status": "resolved", "ips": ["142.250.1.1"], "is_ip_literal": False,
                "detail": "Resolved to 142.250.1.1.",
            }):
                with patch("services.website_checker._check_tls_certificate", return_value={
                    "status": "valid", "valid": True, "cert_invalid": False,
                    "issuer": "Google Trust Services", "expiry": "2030-01-01", "detail": "Valid.", "risk_points": 0,
                }):
                    with patch("services.website_checker._lookup_rdap_domain_age", return_value={
                        "available": True, "age_days": 9000, "registration_date": "1997-09-15",
                        "detail": "Registered on 1997-09-15 (9000 days ago).",
                    }):
                        res = check_website("google.com")
        self.assertEqual(res["classification"], "UNVERIFIED")
        self.assertEqual(res["verification_status"], "LIMITED")

    def test_check_website_low_risk_and_new_xyz_suspicious(self):
        env_vt = {
            "DNS_VIRUSTOTAL_API_KEY": "vt-key",
            "DNS_SAFE_BROWSING_API_KEY": "",
            "DNS_URLHAUS_AUTH_KEY": "",
        }
        with patch.dict(os.environ, env_vt):
            with patch("services.website_checker._resolve_dns", return_value={
                "resolved": True, "status": "resolved", "ips": ["142.250.1.1"], "is_ip_literal": False,
                "detail": "Resolved to 142.250.1.1.",
            }):
                with patch("services.website_checker._check_tls_certificate", return_value={
                    "status": "valid", "valid": True, "cert_invalid": False,
                    "issuer": "Google Trust Services", "expiry": "2030-01-01", "detail": "Valid.", "risk_points": 0,
                }):
                    with patch("services.website_checker._lookup_rdap_domain_age", return_value={
                        "available": True, "age_days": 9000, "registration_date": "1997-09-15",
                        "detail": "Registered on 1997-09-15 (9000 days ago).",
                    }):
                        with patch("core.risk_engine._virustotal_reputation", return_value={
                            "available": True, "malicious": 0, "suspicious": 0,
                            "harmless": 70, "undetected": 5, "source": "VirusTotal",
                        }):
                            res_low = check_website("google.com")
        self.assertEqual(res_low["classification"], "LOW RISK")
        self.assertEqual(res_low["verification_status"], "COMPLETE")

        with patch.dict(os.environ, {**env_vt, "DNS_VIRUSTOTAL_API_KEY": ""}):
            with patch("services.website_checker._resolve_dns", return_value={
                "resolved": True, "status": "resolved", "ips": ["1.1.1.1"], "is_ip_literal": False,
                "detail": "Resolved to 1.1.1.1.",
            }):
                with patch("services.website_checker._check_tls_certificate", return_value={
                    "status": "valid", "valid": True, "cert_invalid": False,
                    "issuer": "Let's Encrypt", "expiry": "2027-01-01", "detail": "Valid.", "risk_points": 0,
                }):
                    with patch("services.website_checker._lookup_rdap_domain_age", return_value={
                        "available": True, "age_days": 5,
                        "registration_date": (datetime.now(timezone.utc) - timedelta(days=5)).strftime("%Y-%m-%d"),
                        "detail": "Registered 5 days ago.",
                    }):
                        res_new = check_website("q8x4m2p9v7k3.xyz")
        self.assertEqual(res_new["classification"], "SUSPICIOUS")

    def test_render_website_checker_ui(self):
        sample = {
            "domain": "example.com",
            "classification": "LOW RISK",
            "verification_status": "COMPLETE",
            "risk_score": 0,
            "reasons": ["No threats"],
            "resolved_ips": ["93.184.216.34"],
            "dns_status": "resolved",
            "dns_detail": "Resolved to 93.184.216.34.",
            "tls": {"status": "valid", "valid": True, "issuer": "DigiCert", "expiry": "2030-01-01", "detail": "Valid"},
            "domain_age_days": 5000,
            "domain_age_detail": "Registered 5000 days ago.",
            "reputation_sources": [{"name": "VirusTotal", "status": "clean", "detail": "malicious=0"}],
        }

        def make_cols(spec):
            count = spec if isinstance(spec, int) else len(spec)
            cols = []
            for _ in range(count):
                col = MagicMock()
                col.__enter__.return_value = col
                col.__exit__.return_value = False
                cols.append(col)
            return cols

        with (
            patch("views.website_checker.st.form", return_value=nullcontext()),
            patch("views.website_checker.st.text_input", return_value="example.com"),
            patch("views.website_checker.st.form_submit_button", return_value=True),
            patch("views.website_checker.st.spinner", return_value=nullcontext()),
            patch("views.website_checker.st.columns", side_effect=make_cols),
            patch("views.website_checker.st.markdown"),
            patch("views.website_checker.st.caption"),
            patch("views.website_checker.st.info"),
            patch("views.website_checker.st.success") as success_m,
            patch("views.website_checker.check_website", return_value=sample),
        ):
            render_website_checker()
        success_m.assert_called_once_with("LOW RISK — no known threats found")


if __name__ == "__main__":
    unittest.main()
