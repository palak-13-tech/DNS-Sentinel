"""Unit tests for core.domain_parser."""
import unittest

from core.domain_parser import normalize_website_target, parse_domain_components


class DomainParserTests(unittest.TestCase):
    def test_parse_standard_and_multi_label_suffix_domains(self):
        std = parse_domain_components("https://api.example.com/v1")
        self.assertEqual(std["clean_domain"], "api.example.com")
        self.assertEqual(std["subdomain"], "api")
        self.assertEqual(std["sld"], "example")
        self.assertEqual(std["tld"], "com")

        uk = parse_domain_components("portal.bank.co.uk.")
        self.assertEqual(uk["subdomain"], "portal")
        self.assertEqual(uk["sld"], "bank")
        self.assertEqual(uk["tld"], "co.uk")

    def test_normalize_website_target_valid_inputs(self):
        self.assertEqual(
            normalize_website_target("https://Sub.Example.com:8443/login?token=x"),
            "sub.example.com",
        )
        self.assertEqual(normalize_website_target("https://bücher.example"), "xn--bcher-kva.example")
        self.assertEqual(normalize_website_target("192.0.2.10"), "192.0.2.10")
        self.assertEqual(normalize_website_target("https://[2001:db8::1]/"), "2001:db8::1")

    def test_normalize_website_target_rejects_invalid_inputs(self):
        for bad in ("", "ftp://example.com", "https://user:pass@example.com", "https://bad host/", "https://example.com:99999"):
            with self.subTest(target=bad):
                with self.assertRaises(ValueError):
                    normalize_website_target(bad)


if __name__ == "__main__":
    unittest.main()
