import unittest

from firewall.engine import FirewallEngine
from firewall.rules import FirewallRule
from tests.packets import packet, reply


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.engine = FirewallEngine(threat_detection=False)
        self.engine.add_rule(FirewallRule("ALLOW", "TCP", destination_port=80))

    def test_only_allowed_connections_admit_replies(self):
        for port, action in ((80, "ALLOW"), (22, "BLOCK")):
            request = packet(port)
            self.assertEqual(self.engine.evaluate(request)["action"], action)
            self.assertEqual(self.engine.evaluate(reply(request))["action"], action)

    def test_expired_flow_disappears_but_active_flow_stays(self):
        active = packet(source_port=51000)
        self.engine.evaluate(packet(), 0)
        self.engine.evaluate(active, 10)
        self.assertEqual(self.engine.cleanup_connections(300), 1)
        self.assertEqual(self.engine.get_allowed_flow_count(), 1)
        self.assertEqual(self.engine.evaluate(reply(active), 301)["action"], "ALLOW")
        self.assertEqual(self.engine.evaluate(reply(packet()), 301)["action"], "BLOCK")

    def test_timeout_between_housekeeping_passes(self):
        self.engine.evaluate(packet(), 0)
        self.engine.evaluate(packet(22), 299)
        result = self.engine.evaluate(reply(packet()), 300)
        self.assertEqual(result["connection_state"], "NEW")
        self.assertEqual(result["action"], "BLOCK")
        self.assertFalse(self.engine.allowed_flows)

    def test_continuous_runtime_reclaims_idle_flows(self):
        self.engine.evaluate(packet(), 0)
        self.engine.evaluate(packet(22), 301)
        self.assertEqual(self.engine.get_connection_count(), 1)
        self.assertEqual(self.engine.get_allowed_flow_count(), 0)

    def test_reset_and_final_fin_cannot_reauthorize_closed_flow(self):
        for flags in ("R", "F"):
            with self.subTest(flags=flags):
                self.engine.evaluate(packet())
                if flags == "F":
                    self.engine.evaluate(reply(packet(), "F"))
                result = self.engine.evaluate(packet(flags=flags))
                self.assertEqual(result["connection_state"], "CLOSED")
                self.assertFalse(self.engine.allowed_flows)

    def test_udp_reply_requires_live_approval(self):
        self.engine.add_rule(FirewallRule("ALLOW", "UDP", destination_port=53))
        request = packet(53, protocol="UDP")
        self.engine.evaluate(request, 0)
        self.assertEqual(self.engine.evaluate(reply(request), 1)["action"], "ALLOW")
        self.assertEqual(self.engine.evaluate(reply(request), 301)["action"], "BLOCK")

    def test_default_allow_also_expires(self):
        engine = FirewallEngine(default_policy="ALLOW")
        engine.evaluate(packet(), 0)
        self.assertEqual(engine.get_allowed_flow_count(), 1)
        engine.cleanup_connections(301)
        self.assertEqual(engine.get_allowed_flow_count(), 0)

    def test_missing_ports_do_not_create_approval(self):
        self.engine.evaluate(packet(source_port=None))
        self.assertFalse(self.engine.allowed_flows)
