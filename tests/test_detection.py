import unittest

from security.block_manager import BlockManager
from security.threat_detector import ThreatDetector
from tests.packets import packet


class DetectionTests(unittest.TestCase):
    def test_distinct_ports_and_cooldown(self):
        detector = ThreatDetector(port_scan_threshold=3, connection_threshold=20)
        self.assertEqual(detector.analyze(packet(80), 0), [])
        self.assertEqual(detector.analyze(packet(80), 1), [])
        self.assertEqual(detector.analyze(packet(81), 2), [])
        alerts = detector.analyze(packet(82), 3)
        self.assertEqual([a["threat_type"] for a in alerts], ["PORT_SCAN"])
        self.assertEqual(detector.analyze(packet(83), 4), [])
        detector.cleanup(35)
        self.assertFalse(detector.connections)
        self.assertFalse(detector.last_alert)

    def test_repeated_attempts_only_count_initiations_in_window(self):
        detector = ThreatDetector(window_seconds=5, connection_threshold=2)
        self.assertEqual(detector.analyze(packet(), 0), [])
        self.assertEqual(detector.analyze(packet(flags="A"), 1), [])
        self.assertEqual(detector.analyze(packet(), 6), [])
        alerts = detector.analyze(packet(), 7)
        self.assertEqual(alerts[0]["threat_type"], "REPEATED_CONNECTION_ATTEMPTS")

    def test_temporary_block_expires_at_deadline(self):
        manager = BlockManager()
        address = packet()["source_ip"]
        manager.block(address, duration=60, timestamp=105)
        self.assertEqual(manager.get_block(address, 110)["remaining_seconds"], 55)
        self.assertTrue(manager.is_blocked(address, 164))
        self.assertFalse(manager.is_blocked(address, 165))
        self.assertEqual(manager.list_blocked(165), {})
