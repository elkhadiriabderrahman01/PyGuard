import unittest

from firewall.engine import FirewallEngine
from tests.packets import packet


class SecurityTests(unittest.TestCase):
    def test_alert_blocks_source_until_original_deadline(self):
        engine = FirewallEngine(
            default_policy="ALLOW", port_scan_threshold=3, block_duration=60
        )
        for i in range(2):
            self.assertEqual(engine.evaluate(packet(80 + i), i)["action"], "ALLOW")
        blocked = engine.evaluate(packet(82), 2)
        self.assertEqual(blocked["alerts"][0]["threat_type"], "PORT_SCAN")
        self.assertTrue(blocked["blocked"])
        self.assertEqual(blocked["action"], "BLOCK")
        repeated = engine.evaluate(packet(), 61)
        self.assertEqual(repeated["action"], "BLOCK")
        self.assertFalse(repeated["alerts"])
        self.assertEqual(engine.evaluate(packet(), 62)["action"], "ALLOW")

    def test_alert_only_mode_preserves_policy(self):
        engine = FirewallEngine(
            default_policy="ALLOW", connection_threshold=1, auto_block=False
        )
        result = engine.evaluate(packet())
        self.assertTrue(result["alerts"])
        self.assertFalse(result["blocked"])
        self.assertEqual(result["action"], "ALLOW")
