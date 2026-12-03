import unittest
import tempfile
import os
from egress import errors, parser

class TestParser(unittest.TestCase):
    def test_minimal_valid_config(self):
        config = parser.load_config_text('{"allow_list": []}')
        self.assertEqual(config.allow_list, [])
        self.assertEqual(config.sinkhole_ip, "0.0.0.0")
        self.assertEqual(config.ip_allow_list, [])
        self.assertEqual(config.private_route, {})

    def test_allow_list_present(self):
        with self.assertRaises(errors.ConfigError):
            parser.load_config_text('{}')

    def test_empty_allow_list(self):
        config = parser.load_config_text('{"allow_list": []}')
        self.assertEqual(config.allow_list, [])

    def test_allow_list_entry_validation(self):
        # Missing domain
        with self.assertRaises(errors.ConfigError):
            parser.load_config_text('{"allow_list": [{}]}')
        
        # Non-string domain
        with self.assertRaises(errors.ConfigError):
            parser.load_config_text('{"allow_list": [{"domain": 123}]}')
        
        # Empty domain
        with self.assertRaises(errors.ConfigError):
            parser.load_config_text('{"allow_list": [{"domain": ""}]}')
        
        # Wildcard domain
        with self.assertRaises(errors.ConfigError):
            parser.load_config_text('{"allow_list": [{"domain": "*"}]}')

    def test_subdomain_validation(self):
        # Non-boolean subdomain
        with self.assertRaises(errors.ConfigError):
            parser.load_config_text('{"allow_list": [{"domain": "example.com", "subdomain": "yes"}]}')
        
        # Boolean subdomain is fine
        config = parser.load_config_text('{"allow_list": [{"domain": "example.com", "subdomain": true}]}')
        self.assertTrue(config.allow_list[0].subdomain)

    def test_duplicate_domains_keep_last(self):
        config = parser.load_config_text('{"allow_list": [{"domain": "a.com", "subdomain": false}, {"domain": "b.com"}, {"domain": "a.com", "subdomain": true}] }')
        self.assertEqual(len(config.allow_list), 2)
        self.assertEqual(config.allow_list[0].domain, "a.com")
        self.assertTrue(config.allow_list[0].subdomain)  # last wins
        self.assertEqual(config.allow_list[1].domain, "b.com")

    def test_normalization(self):
        config = parser.load_config_text('{"allow_list": [{"domain": "A.COM."}, {"domain": "EXAMPLE.COM:443"}] }')
        self.assertEqual(len(config.allow_list), 2)
        self.assertEqual(config.allow_list[0].domain, "a.com")
        self.assertEqual(config.allow_list[1].domain, "example.com:443")

    def test_leading_dot_preserved(self):
        config = parser.load_config_text('{"allow_list": [{"domain": ".EXAMPLE.COM"}] }')
        self.assertEqual(config.allow_list[0].domain, ".example.com")

    def test_private_route_validation(self):
        # Non-string value
        with self.assertRaises(errors.ConfigError):
            parser.load_config_text('{"allow_list": [], "private_route": {"a.com": 123}}')
        
        # Invalid IP
        with self.assertRaises(errors.ConfigError):
            parser.load_config_text('{"allow_list": [], "private_route": {"a.com": "not.an.ip"}}')

    def test_ipv6_in_private_route(self):
        config = parser.load_config_text('{"allow_list": [], "private_route": {"a.com": "::1"}}')
        self.assertEqual(config.private_route["a.com"], "::1")

    def test_sinkhole_ip_validation(self):
        # Non-string
        with self.assertRaises(errors.ConfigError):
            parser.load_config_text('{"allow_list": [], "sinkhole_ip": 123}')
        
        # Invalid IPv4
        with self.assertRaises(errors.ConfigError):
            parser.load_config_text('{"allow_list": [], "sinkhole_ip": "invalid.ip"}')
        
        # Valid IPv4
        config = parser.load_config_text('{"allow_list": [], "sinkhole_ip": "192.0.2.1"}')
        self.assertEqual(config.sinkhole_ip, "192.0.2.1")

    def test_ip_allow_list_validation(self):
        # Non-string entry
        with self.assertRaises(errors.ConfigError):
            parser.load_config_text('{"allow_list": [], "ip_allow_list": [123]}')
        
        # Invalid IP
        with self.assertRaises(errors.ConfigError):
            parser.load_config_text('{"allow_list": [], "ip_allow_list": ["not.an.ip"]}')

    def test_ipv6_in_ip_allow_list(self):
        config = parser.load_config_text('{"allow_list": [], "ip_allow_list": ["::1", "2001:db8::1"]}')
        self.assertEqual(config.ip_allow_list, ["::1", "2001:db8::1"])

    def test_config_file_roundtrip(self):
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            config_text = '{"allow_list": [{"domain": "a.com"}], "private_route": {"b.com": "192.0.2.1"}, "sinkhole_ip": "198.51.100.1", "ip_allow_list": ["203.0.113.1"]}'
            f.write(config_text)
            config_path = f.name
        
        try:
            parsed = parser.parse_config(config_path)
            self.assertEqual(parsed.allow_list[0].domain, "a.com")
            self.assertEqual(parsed.private_route["b.com"], "192.0.2.1")
            self.assertEqual(parsed.sinkhole_ip, "198.51.100.1")
            self.assertEqual(parsed.ip_allow_list, ["203.0.113.1"])
        finally:
            os.unlink(config_path)

    def test_json_error(self):
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            f.write('{"allow_list": [{"domain": "a.com"}]}')
            config_path = f.name
        
        try:
            with open(config_path, 'w') as f:
                f.write('{"invalid": "json`')
            with self.assertRaises(errors.ConfigError):
                parser.parse_config(config_path)
        finally:
            os.unlink(config_path)

    def test_io_error(self):
        with self.assertRaises(errors.ConfigError):
            parser.parse_config('/path/that/does/not/exist.json')

if __name__ == '__main__':
    unittest.main()
