"""Exercise the local workflow without contacting providers or the kernel."""
import csv
import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import dashboard
from audit.event_correlator import EventCorrelator
from audit.event_logger import EventLogger
from audit.incident_manager import IncidentManager
from firewall.engine import FirewallEngine
from firewall.policy_manager import PolicyManager
from maintenance import maintain
from tests.packets import packet


class WorkflowTests(unittest.TestCase):
    def test_decision_to_review_export_and_snapshot(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        db = root / 'local.db'
        config = root / 'rules.json'
        config.write_text(json.dumps({'rules': [
            dict(action='ALLOW', protocol='TCP', destination_port=443)
        ]}))
        self.enterContext(patch.object(dashboard, 'DB', db))
        self.enterContext(patch.object(dashboard, 'CONFIG', config))
        engine = FirewallEngine()
        for rule in PolicyManager(config).load_rules():
            engine.add_rule(rule)
        logger = EventLogger(db)
        for i, port in enumerate([443, 22, 22, 22, 22, 22]):
            logger.log_event(engine.evaluate(packet(port, source_port=30000+i), i))
        report = EventCorrelator(logger.get_events()).correlate()
        manager = IncidentManager(db)
        self.assertEqual(manager.create_from_report(report)['created'], 1)
        state = dashboard.state()
        self.assertEqual(state['stats']['total'], 6)
        self.assertEqual(state['stats']['blocked'], 5)
        case, = state['cases']
        self.assertEqual(case['incident_type'], 'REPEATED_BLOCKS')
        dashboard.update(case['id'], dashboard.Change(
            status='INVESTIGATING', severity='HIGH', version=case['updated_at']))
        rows = list(csv.DictReader(io.StringIO(dashboard.report().body.decode())))
        self.assertEqual(len(rows), 6)
        self.assertEqual(sum(r['action'] == 'BLOCK' for r in rows), 5)
        with closing(sqlite3.connect(maintain(db))) as snapshot:
            self.assertEqual(snapshot.execute('SELECT status FROM incidents').fetchone(),
                             ('INVESTIGATING',))
            self.assertEqual(snapshot.execute('SELECT count(*) FROM security_events').fetchone(),
                             (6,))
