import unittest

from firewall.connection_tracker import ConnectionTracker
from tests.packets import packet, reply


class ConnectionTests(unittest.TestCase):
    def test_bidirectional_tcp_lifecycle(self):
        tracker = ConnectionTracker()
        request = packet()
        for current, expected in (
            (request, "NEW"),
            (reply(request), "SYN_ACK_RECEIVED"),
            (packet(flags="A"), "ESTABLISHED"),
            (packet(flags="F"), "CLOSING"),
            (packet(flags="F"), "CLOSING"),
            (reply(request, "F"), "CLOSED"),
            (request, "NEW"),
        ):
            self.assertEqual(tracker.update(current), expected)
            self.assertEqual(len(tracker.connections), 1)

    def test_udp_ages_from_last_activity(self):
        tracker = ConnectionTracker(timeout=5)
        request = packet(53, protocol="UDP")
        self.assertEqual(tracker.update(request, 0), "NEW")
        self.assertEqual(tracker.update(reply(request), 2), "ESTABLISHED")
        self.assertEqual(tracker.cleanup(6), 0)
        self.assertEqual(tracker.cleanup(7), 1)
        self.assertEqual(tracker.get_state(request), "UNKNOWN")
