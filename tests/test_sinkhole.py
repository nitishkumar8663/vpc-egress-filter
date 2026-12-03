import unittest
from egress import sinkhole
from egress.parser import load_config_text


class TestSinkhole(unittest.TestCase):
    def test_sinkhole_ip(self):
        config = load_config_text('{"sinkhole_ip": "192.0.2.1", "allow_list": []}')
        self.assertEqual(sinkhole.sinkhole_ip(config), "192.0.2.1")

    def test_resolve_blocked(self):
        config = load_config_text('{"sinkhole_ip": "192.0.2.1", "allow_list": []}')
        self.assertEqual(sinkhole.resolve_blocked("example.com", config), "192.0.2.1")

    def test_default_sinkhole_ip(self):
        config = load_config_text('{"allow_list": []}')
        self.assertEqual(sinkhole.sinkhole_ip(config), "0.0.0.0")
