import unittest
import tempfile
import json
from egress.parser import load_config_text
from egress.filter import decide, filter_domain
from egress.cli import main

class TestCLICase(unittest.TestCase):
    def test_check_valid(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = f"{tmpdir}/config.json"
            config = {
                "allow_list": [
                    {"domain": "example.com", "subdomain": True}
                ],
                "sinkhole_ip": "0.0.0.0"
            }
            with open(config_path, 'w') as f:
                json.dump(config, f)
            
            result = main(['check', 'test.example.com', '--config', config_path])
            self.assertEqual(result, 0)

    def test_check_invalid(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = f"{tmpdir}/config.json"
            config = {
                "allow_list": [
                    {"domain": "example.com", "subdomain": False}
                ],
                "sinkhole_ip": "0.0.0.0"
            }
            with open(config_path, 'w') as f:
                json.dump(config, f)
            
            result = main(['check', 'test.example.com', '--config', config_path])
            self.assertEqual(result, 1)

    def test_resolve_valid(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = f"{tmpdir}/config.json"
            config = {
                "allow_list": [
                    {"domain": "example.com", "subdomain": True}
                ],
                "private_route": {
                    "example.com": "198.51.100.1"
                },
                "sinkhole_ip": "0.0.0.0"
            }
            with open(config_path, 'w') as f:
                json.dump(config, f)
            
            result = main(['resolve', 'test.example.com', '--config', config_path])
            self.assertEqual(result, 0)

    def test_config_error(self):
        result = main(['check', 'example.com'])
        self.assertEqual(result, 2)

    def test_missing_subcommand(self):
        result = main([])
        self.assertEqual(result, 2)

    def test_invalid_subcommand(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = f"{tmpdir}/config.json"
            with open(config_path, 'w') as f:
                f.write('{}')
            
            result = main(['invalid', 'example.com', '--config', config_path])
            self.assertEqual(result, 2)

    def test_missing_domain(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = f"{tmpdir}/config.json"
            with open(config_path, 'w') as f:
                f.write('{}')
            
            result = main(['check', '--config', config_path])
            self.assertEqual(result, 2)

    def test_missing_config(self):
        result = main(['check', 'example.com'])
        self.assertEqual(result, 2)
