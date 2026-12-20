"""Run directly or through unittest discovery."""

import unittest

from firewall.engine import FirewallEngine
from firewall.rules import FirewallRule
from tests.packets import packet


class FirewallPolicyTests(unittest.TestCase):
    def test_ordered_rules_and_default(self):
        engine = FirewallEngine()
        for port in (80, 443):
            engine.add_rule(FirewallRule("ALLOW", "TCP", destination_port=port))
        engine.add_rule(FirewallRule("BLOCK", "TCP", destination_port=22))

        for port, action, reason in (
            (80, "ALLOW", "Matched rule #1"),
            (443, "ALLOW", "Matched rule #2"),
            (22, "BLOCK", "Matched rule #3"),
            (9999, "BLOCK", "No matching rule - default policy"),
        ):
            with self.subTest(port=port):
                result = engine.evaluate(packet(port))
                self.assertEqual((result["action"], result["reason"]), (action, reason))
        self.assertEqual(engine.evaluate(packet(80, protocol="UDP"))["action"], "BLOCK")

    def test_first_match_wins(self):
        engine = FirewallEngine()
        engine.add_rule(FirewallRule("BLOCK", source_ip="192.0.2.0/24"))
        engine.add_rule(FirewallRule("ALLOW"))
        self.assertEqual(engine.evaluate(packet())["action"], "BLOCK")


if __name__ == "__main__":
    unittest.main()
