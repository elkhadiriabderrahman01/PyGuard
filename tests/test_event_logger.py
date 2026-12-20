from pathlib import Path
import tempfile
import unittest

from audit.event_correlator import EventCorrelator
from audit.event_logger import EventLogger
from audit.incident_manager import IncidentManager
from firewall.engine import FirewallEngine
from firewall.rules import FirewallRule
from tests.packets import packet


class AuditTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.database = Path(directory) / "events.db"
        self.logger = EventLogger(self.database)
        self.engine = FirewallEngine()
        self.engine.add_rule(FirewallRule("ALLOW", "TCP", destination_port=80))

    def test_log_search_and_statistics(self):
        for port in (80, 22):
            self.logger.log_event(self.engine.evaluate(packet(port)))
        self.assertEqual(self.logger.get_events(limit=1)[0]["action"], "BLOCK")
        self.assertEqual(len(self.logger.search_by_ip(packet()["source_ip"])), 2)
        self.assertEqual(len(self.logger.search_by_ip(packet()["destination_ip"])), 2)
        self.assertEqual(self.logger.get_statistics(), {
            "total_events": 2, "allowed_events": 1,
            "blocked_events": 1, "threat_events": 0,
        })

    def test_correlation_incident_deduplication_and_history(self):
        for _ in range(5):
            self.logger.log_event(self.engine.evaluate(packet(22)))
        report = EventCorrelator(self.logger.get_events()).correlate()
        self.assertEqual(report["total_incidents"], 1)
        self.assertEqual(report["incidents"][0]["type"], "REPEATED_BLOCKS")
        manager = IncidentManager(self.database)
        self.assertEqual(manager.create_from_report(report)["created"], 1)
        self.assertEqual(manager.create_from_report(report)["updated"], 1)
        self.assertEqual(len(manager.list_incidents()), 1)
        entry = manager.update_incident(
            manager.list_incidents()[0]["id"], status="INVESTIGATING"
        )
        self.assertEqual([row["action"] for row in entry["history"]],
                         ["INCIDENT_CREATED", "STATUS_CHANGED"])
