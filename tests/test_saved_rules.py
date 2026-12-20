# Run with python -B -m unittest tests.test_saved_rules -v
# This checks the intended policy in config/rules.json, not a mock policy.
import unittest

from firewall.engine import FirewallEngine
from firewall.policy_manager import PolicyManager
from settings import RULES
from tests.packets import packet, reply

ALLOWED = (80, 443)
DENIED = (23, 21, 445, 3389, 3306)


def saved_engine(default='BLOCK'):
    engine = FirewallEngine(default_policy=default, threat_detection=False)
    for rule in PolicyManager(RULES).load_rules():
        engine.add_rule(rule)
    return engine


class SavedPolicyTests(unittest.TestCase):
    def test_each_port_matches_its_own_rule(self):
        engine = saved_engine()
        for number, port in enumerate(ALLOWED + DENIED, 1):
            with self.subTest(port=port):
                decision = engine.evaluate(packet(port))
                expected = 'ALLOW' if port in ALLOWED else 'BLOCK'
                self.assertEqual(decision['action'], expected)
                self.assertEqual(decision['reason'], f'Matched rule #{number}')
                print(f'TCP {port}: {expected} via rule #{number}')

    def test_blocks_do_not_depend_on_default_drop(self):
        engine = saved_engine('ALLOW')
        self.assertEqual(engine.evaluate(packet(8080))['action'], 'ALLOW')
        for port in DENIED:
            with self.subTest(port=port):
                self.assertEqual(engine.evaluate(packet(port))['action'], 'BLOCK')

    def test_udp_does_not_match_tcp_rules(self):
        for port in ALLOWED + DENIED:
            with self.subTest(port=port):
                decision = saved_engine().evaluate(packet(port, protocol='UDP'))
                self.assertEqual(decision['action'], 'BLOCK')
                self.assertIn('default policy', decision['reason'])

    def test_unmatched_tcp_uses_default(self):
        decision = saved_engine().evaluate(packet(8080))
        self.assertEqual(decision['action'], 'BLOCK')
        self.assertIn('default policy', decision['reason'])

    def test_source_port_does_not_grant_access(self):
        for port in ALLOWED:
            with self.subTest(port=port):
                request = packet(8080, source_port=port)
                self.assertEqual(saved_engine().evaluate(request)['action'], 'BLOCK')

    def test_reverse_path_only_for_allowed_requests(self):
        for port in ALLOWED + DENIED:
            with self.subTest(port=port):
                engine = saved_engine()
                request = packet(port)
                engine.evaluate(request)
                expected = 'ALLOW' if port in ALLOWED else 'BLOCK'
                self.assertEqual(engine.evaluate(reply(request))['action'], expected)
