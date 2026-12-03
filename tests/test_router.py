import unittest
from egress import router
from egress.parser import load_config_text


class TestRouter(unittest.TestCase):
    def test_route_private_exact(self):
        config = load_config_text('{"private_route": {"example.com": "192.0.2.1"}, "allow_list": []}')
        self.assertEqual(router.route_private("example.com", config), "192.0.2.1")

    def test_route_private_case_insensitive(self):
        config = load_config_text('{"private_route": {"EXAMPLE.COM": "192.0.2.1"}, "allow_list": []}')
        self.assertEqual(router.route_private("example.com", config), "192.0.2.1")

    def test_route_private_trailing_dot(self):
        config = load_config_text('{"private_route": {"example.com.": "192.0.2.1"}, "allow_list": []}')
        self.assertEqual(router.route_private("example.com", config), "192.0.2.1")

    def test_route_private_port_stripping(self):
        # Port stripped from the lookup, not from the rule key: the key
        # stays "example.com", the lookup "example.com:443" normalizes
        # to "example.com" and matches.
        config = load_config_text('{"private_route": {"example.com": "192.0.2.1"}, "allow_list": []}')
        self.assertEqual(router.route_private("example.com:443", config), "192.0.2.1")

    def test_route_private_subdomain_none(self):
        config = load_config_text('{"private_route": {"example.com": "192.0.2.1"}, "allow_list": []}')
        self.assertIsNone(router.route_private("a.example.com", config))

    def test_route_private_mismatch_none(self):
        config = load_config_text('{"private_route": {"example.com": "192.0.2.1"}, "allow_list": []}')
        self.assertIsNone(router.route_private("evil.com", config))

    def test_route_private_ipv6_literal(self):
        # Brackets stripped from the lookup; the rule key is the bare
        # literal.
        config = load_config_text('{"private_route": {"2001:db8::1": "192.0.2.1"}, "allow_list": []}')
        self.assertEqual(router.route_private("[2001:db8::1]", config), "192.0.2.1")

    def test_route_private_multiple_colons(self):
        # A bare host with 2+ colons is IPv6 and has no port: the lookup
        # normalizes to itself and matches the key exactly.
        config = load_config_text('{"private_route": {"a:b:c.d.e": "192.0.2.1"}, "allow_list": []}')
        self.assertEqual(router.route_private("a:b:c.d.e", config), "192.0.2.1")

    def test_route_private_no_route_returns_none(self):
        config = load_config_text('{"private_route": {}, "allow_list": []}')
        self.assertIsNone(router.route_private("example.com", config))

    def test_route_private_trailing_dots_preserve_one(self):
        config = load_config_text('{"private_route": {"example.com.": "192.0.2.1"}, "allow_list": []}')
        self.assertEqual(router.route_private("example.com.", config), "192.0.2.1")

    def test_route_private_bracketed_ipv6_port_stripping(self):
        # Brackets and :port stripped from the lookup; the rule key is
        # the bare literal.
        config = load_config_text('{"private_route": {"2001:db8::1": "192.0.2.1"}, "allow_list": []}')
        self.assertEqual(router.route_private("[2001:db8::1]:443", config), "192.0.2.1")

    def test_route_private_ipv4_port_stripping(self):
        # Port stripped from the lookup; the rule key is the bare IP.
        config = load_config_text('{"private_route": {"192.0.2.1": "198.51.100.1"}, "allow_list": []}')
        self.assertEqual(router.route_private("192.0.2.1:8080", config), "198.51.100.1")

    def test_route_private_ipv4_trailing_dot(self):
        config = load_config_text('{"private_route": {"192.0.2.1.": "198.51.100.1"}, "allow_list": []}')
        self.assertEqual(router.route_private("192.0.2.1", config), "198.51.100.1")

    def test_route_private_ipv4_case_insensitive(self):
        config = load_config_text('{"private_route": {"192.0.2.1": "198.51.100.1"}, "allow_list": []}')
        self.assertEqual(router.route_private("192.0.2.1", config), "198.51.100.1")

    def test_route_private_domain_subdomain_mismatch(self):
        config = load_config_text('{"private_route": {"corp.net": "192.0.2.1"}, "allow_list": []}')
        self.assertIsNone(router.route_private("api.corp.net", config))

    def test_route_private_domain_case_routes(self):
        # SPEC: "A routed domain in another case still routes" - the
        # parser lowercases rule keys, so Corp.Net and corp.net are the
        # same key and the lookup hits.
        config = load_config_text('{"private_route": {"Corp.Net": "192.0.2.1"}, "allow_list": []}')
        self.assertEqual(router.route_private("corp.net", config), "192.0.2.1")

    def test_route_private_domain_trailing_dot_routes(self):
        # SPEC: "Trailing dot ignored" - the parser strips one trailing
        # dot from rule keys, so example.com. and example.com are the
        # same key and the lookup hits.
        config = load_config_text('{"private_route": {"example.com.": "192.0.2.1"}, "allow_list": []}')
        self.assertEqual(router.route_private("example.com", config), "192.0.2.1")
