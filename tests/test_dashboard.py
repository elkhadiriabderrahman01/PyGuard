import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import dashboard as web
from audit.event_logger import EventLogger
from audit.incident_manager import IncidentManager
from firewall.engine import FirewallEngine
from tests.packets import packet


class DashboardTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(web, 'DB', root / 'test.db'))
        self.enterContext(patch.object(web, 'CONFIG', root / 'rules.json'))
        web.CONFIG.write_text('{"rules":[]}')
        self.manager = IncidentManager(web.DB)
        EventLogger(web.DB).log_event(FirewallEngine().evaluate(packet()))

    def test_chart_and_export(self):
        state = web.state()
        self.assertEqual(state['stats']['blocked'], 1)
        self.assertEqual(state['hours'][0]['blocked'], 1)
        self.assertIn(b'BLOCK', web.report().body)
        self.assertTrue(web.safe_cell('=1').startswith("'"))

    def test_policy_backup_and_conflict(self):
        policy = web.Policy(previous=[], rules=[web.Rule(action='BLOCK')])
        result = web.save(policy)
        self.assertTrue((web.CONFIG.parent / 'backups' / result['backup']).exists())
        with self.assertRaises(web.HTTPException) as exc:
            web.save(policy)
        self.assertEqual(exc.exception.status_code, 409)

    def test_incident_history_and_conflict(self):
        self.manager.create_from_report({'incidents': [
            dict(source_ip='192.0.2.1', type='TEST', severity='LOW')
        ]})
        change = web.Change(status='INVESTIGATING', severity='HIGH',
                            version=web.incident(1)['updated_at'])
        web.update(1, change)
        self.assertEqual(web.incident(1)['status'], 'INVESTIGATING')
        self.assertGreater(len(web.incident(1)['history']), 1)
        with self.assertRaises(web.HTTPException):
            web.update(1, change)
