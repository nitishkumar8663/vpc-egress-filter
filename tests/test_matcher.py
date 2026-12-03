import unittest

from egress.matcher import Match, is_ip_literal, match_domain, normalize_host
from egress.parser import Rule


class TestNormalizeHost(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(normalize_host(""), "")

    def test_lowercase(self):
        self.assertEqual(normalize_host("API.EXAMPLE.COM"), "api.example.com")

    def test_trailing_dot(self):
        self.assertEqual(normalize_host("api.example.com."), "api.example.com")

    def test_bare_host_port(self):
        self.assertEqual(normalize_host("api.example.com:443"), "api.example.com")

    def test_bracketed_ipv6_with_port(self):
        self.assertEqual(normalize_host("[2001:db8::1]:443"), "2001:db8::1")

    def test_bracketed_ipv6_no_port(self):
        self.assertEqual(normalize_host("[2001:db8::1]"), "2001:db8::1")

    def test_bare_ipv6_untouched(self):
        self.assertEqual(normalize_host("2001:db8::1"), "2001:db8::1")
        self.assertEqual(normalize_host("::1"), "::1")


class TestIsIpLiteral(unittest.TestCase):
    def test_ipv4(self):
        self.assertTrue(is_ip_literal("203.0.113.7"))

    def test_ipv6(self):
        self.assertTrue(is_ip_literal("2001:db8::1"))
        self.assertTrue(is_ip_literal("::1"))

    def test_domain_is_not_ip(self):
        self.assertFalse(is_ip_literal("api.example.com"))

    def test_decimal_looking_is_not_ip(self):
        self.assertFalse(is_ip_literal("2130706433"))

    def test_hex_is_not_ip(self):
        self.assertFalse(is_ip_literal("0x7f.0.0.1"))

    def test_empty(self):
        self.assertFalse(is_ip_literal(""))


class TestMatchDomain(unittest.TestCase):
    def setUp(self):
        self.rules = [Rule("api.example.com", False),
                      Rule("cdn.example.com", True)]

    def test_exact(self):
        self.assertEqual(match_domain("api.example.com", self.rules),
                         Match.EXACT)

    def test_exact_case_and_dot_insensitive(self):
        self.assertEqual(match_domain("API.EXAMPLE.COM", self.rules),
                         Match.EXACT)
        self.assertEqual(match_domain("api.example.com.", self.rules),
                         Match.EXACT)

    def test_subdomain_of_exact_only_is_none(self):
        self.assertEqual(match_domain("sub.api.example.com", self.rules),
                         Match.NONE)

    def test_subdomain_allowed(self):
        self.assertEqual(match_domain("www.cdn.example.com", self.rules),
                         Match.SUBDOMAIN)
        self.assertEqual(match_domain("a.b.cdn.example.com", self.rules),
                         Match.SUBDOMAIN)

    def test_evil_suffixes_never_match(self):
        self.assertEqual(
            match_domain("cdn.example.com.evil.com", self.rules), Match.NONE)
        self.assertEqual(match_domain("xcdn.example.com", self.rules),
                         Match.NONE)

    def test_no_match(self):
        self.assertEqual(match_domain("evil.com", self.rules), Match.NONE)

    def test_exact_beats_subdomain(self):
        rules = [Rule("example.com", True), Rule("sub.example.com", False)]
        self.assertEqual(match_domain("sub.example.com", rules), Match.EXACT)
        rules = [Rule("sub.example.com", False), Rule("example.com", True)]
        self.assertEqual(match_domain("sub.example.com", rules), Match.EXACT)

    def test_ip_literal_never_matches(self):
        self.assertEqual(match_domain("203.0.113.7", self.rules), Match.NONE)

    def test_empty_domain(self):
        self.assertEqual(match_domain("", self.rules), Match.NONE)

    def test_empty_rules(self):
        self.assertEqual(match_domain("api.example.com", []), Match.NONE)
