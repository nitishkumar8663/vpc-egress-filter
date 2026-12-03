import unittest

from egress.filter import Decision, Verdict, decide, filter_domain
from egress.parser import load_config_text


CONFIG_JSON = """{
  "allow_list": [
    {"domain": "api.example.com", "subdomain": false},
    {"domain": "cdn.example.com", "subdomain": true},
    {"domain": "internal.corp.net", "subdomain": true}
  ],
  "private_route": {"db.corp.net": "198.51.100.5"},
  "sinkhole_ip": "127.0.0.1",
  "ip_allow_list": ["203.0.113.7", "2001:db8::1"]
}"""

# db.corp.net is both routed and allow-listed: the route must win.
ROUTED_AND_LISTED_JSON = """{
  "allow_list": [{"domain": "db.corp.net", "subdomain": false}],
  "private_route": {"db.corp.net": "198.51.100.5"},
  "sinkhole_ip": "127.0.0.1",
  "ip_allow_list": []
}"""


class TestDecideAllow(unittest.TestCase):
    def setUp(self):
        self.config = load_config_text(CONFIG_JSON)

    def test_allow_exact(self):
        result = decide("api.example.com", self.config)
        self.assertEqual(result, Decision(Verdict.ALLOW, None))

    def test_allow_exact_case_insensitive(self):
        self.assertEqual(decide("API.EXAMPLE.COM", self.config).verdict,
                         Verdict.ALLOW)

    def test_allow_exact_trailing_dot(self):
        self.assertEqual(decide("api.example.com.", self.config).verdict,
                         Verdict.ALLOW)

    def test_allow_exact_with_port(self):
        self.assertEqual(decide("api.example.com:8443", self.config).verdict,
                         Verdict.ALLOW)

    def test_allow_subdomain(self):
        self.assertEqual(decide("www.cdn.example.com", self.config).verdict,
                         Verdict.ALLOW)

    def test_allow_deep_subdomain(self):
        self.assertEqual(decide("a.b.cdn.example.com", self.config).verdict,
                         Verdict.ALLOW)


class TestDecideDeny(unittest.TestCase):
    def setUp(self):
        self.config = load_config_text(CONFIG_JSON)

    def test_deny_unknown_domain(self):
        result = decide("evil.com", self.config)
        self.assertEqual(result, Decision(Verdict.DENY, "127.0.0.1"))

    def test_deny_subdomain_of_exact_only_rule(self):
        self.assertEqual(decide("www.api.example.com", self.config).verdict,
                         Verdict.DENY)

    def test_deny_lookalike_suffix(self):
        self.assertEqual(
            decide("api.example.com.evil.com", self.config).verdict,
            Verdict.DENY)
        self.assertEqual(
            decide("evilapi.example.com", self.config).verdict, Verdict.DENY)

    def test_deny_empty_host(self):
        result = decide("", self.config)
        self.assertEqual(result, Decision(Verdict.DENY, "127.0.0.1"))

    def test_deny_subdomain_of_routed_domain(self):
        # A routed domain routes; its subdomain does not (exact only).
        self.assertEqual(decide("www.db.corp.net", self.config).verdict,
                         Verdict.DENY)

    def test_deny_decimal_looking_host(self):
        # 2130706433 is not an IP literal and not a listed domain.
        self.assertEqual(decide("2130706433", self.config).verdict,
                         Verdict.DENY)

    def test_deny_uses_custom_sinkhole(self):
        self.assertEqual(decide("evil.com", self.config).resolved_ip,
                         "127.0.0.1")

    def test_empty_allow_list_denies_all(self):
        config = load_config_text('{"allow_list": []}')
        self.assertEqual(decide("api.example.com", config).verdict,
                         Verdict.DENY)


class TestDecideRoutePrivate(unittest.TestCase):
    def setUp(self):
        self.config = load_config_text(CONFIG_JSON)

    def test_route_private_exact(self):
        result = decide("db.corp.net", self.config)
        self.assertEqual(result, Decision(Verdict.ROUTE_PRIVATE, "198.51.100.5"))

    def test_route_private_case_insensitive(self):
        self.assertEqual(decide("DB.CORP.NET", self.config).verdict,
                         Verdict.ROUTE_PRIVATE)

    def test_route_private_trailing_dot(self):
        self.assertEqual(decide("db.corp.net.", self.config).verdict,
                         Verdict.ROUTE_PRIVATE)

    def test_route_private_with_port(self):
        self.assertEqual(decide("db.corp.net:5432", self.config).verdict,
                         Verdict.ROUTE_PRIVATE)

    def test_route_beats_allow_list(self):
        config = load_config_text(ROUTED_AND_LISTED_JSON)
        result = decide("db.corp.net", config)
        self.assertEqual(result, Decision(Verdict.ROUTE_PRIVATE, "198.51.100.5"))


class TestDecideIpLiteral(unittest.TestCase):
    def setUp(self):
        self.config = load_config_text(CONFIG_JSON)

    def test_ip_literal_allowed_ipv4(self):
        result = decide("203.0.113.7", self.config)
        self.assertEqual(result, Decision(Verdict.ALLOW, None))

    def test_ip_literal_allowed_ipv4_with_port(self):
        self.assertEqual(decide("203.0.113.7:8080", self.config).verdict,
                         Verdict.ALLOW)

    def test_ip_literal_allowed_ipv4_trailing_dot(self):
        self.assertEqual(decide("203.0.113.7.", self.config).verdict,
                         Verdict.ALLOW)

    def test_ip_literal_denied(self):
        result = decide("198.51.100.9", self.config)
        self.assertEqual(result, Decision(Verdict.DENY, "127.0.0.1"))

    def test_ip_literal_ipv6_allowed(self):
        self.assertEqual(decide("2001:db8::1", self.config).verdict,
                         Verdict.ALLOW)

    def test_ip_literal_ipv6_allowed_bracketed_with_port(self):
        self.assertEqual(decide("[2001:db8::1]:443", self.config).verdict,
                         Verdict.ALLOW)

    def test_ip_literal_ipv6_allowed_expanded_form(self):
        # Parsed-object comparison: the expanded form matches the
        # compressed allow-list entry. A raw string compare would fail.
        expanded = "2001:0db8:0000:0000:0000:0000:0000:0001"
        self.assertEqual(decide(expanded, self.config).verdict, Verdict.ALLOW)

    def test_ip_literal_ipv6_allowed_uppercase(self):
        self.assertEqual(decide("2001:DB8::1", self.config).verdict,
                         Verdict.ALLOW)

    def test_ip_literal_ipv6_denied(self):
        self.assertEqual(decide("2001:db8::2", self.config).verdict,
                         Verdict.DENY)

    def test_ip_literal_never_takes_private_route(self):
        # 198.51.100.5 is a private-route value, not an allow-listed IP:
        # as an IP literal it must DENY, never ROUTE_PRIVATE.
        result = decide("198.51.100.5", self.config)
        self.assertEqual(result, Decision(Verdict.DENY, "127.0.0.1"))


class TestFilterDomain(unittest.TestCase):
    def setUp(self):
        self.config = load_config_text(CONFIG_JSON)

    def test_filter_domain_returns_verdict(self):
        self.assertEqual(filter_domain("api.example.com", self.config),
                         Verdict.ALLOW)
        self.assertEqual(filter_domain("evil.com", self.config),
                         Verdict.DENY)
        self.assertEqual(filter_domain("db.corp.net", self.config),
                         Verdict.ROUTE_PRIVATE)

    def test_decision_is_frozen_dataclass(self):
        result = decide("api.example.com", self.config)
        self.assertIsInstance(result, Decision)
        self.assertEqual(result.verdict, Verdict.ALLOW)
        self.assertIsNone(result.resolved_ip)
        with self.assertRaises(AttributeError):
            result.verdict = Verdict.DENY


if __name__ == "__main__":
    unittest.main()
