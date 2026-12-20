import json
import logging
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import date
from pathlib import Path

from deploy import install
from maintenance import maintain
from serve import log_handler
from settings import CONFIG, load


class DeploymentTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_config_rejects_invalid_settings(self):
        path = self.root / 'settings.json'
        for changes in (dict(dashboard_port=0), dict(backup_slots=True),
                        dict(log_archives=-1), dict(unexpected=42)):
            path.write_text(json.dumps(CONFIG | changes))
            with self.assertRaises(ValueError):
                load(path)

    def test_backup_rotation_and_integrity(self):
        path = self.root / 'test.db'
        with closing(sqlite3.connect(path)) as db:
            db.execute('CREATE TABLE sample(n INTEGER)')
            for day in range(1, 4):
                db.execute('INSERT INTO sample VALUES (?)', (day,))
                db.commit()
                snapshot = maintain(path, date(2026, 1, day), slots=2)
        self.assertEqual(len(list(snapshot.parent.glob('*.db'))), 2)
        self.assertEqual(snapshot.stat().st_mode & 0o777, 0o600)
        with closing(sqlite3.connect(snapshot)) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM sample').fetchone()[0], 3)
        path.write_bytes(b'corrupt test input')
        before = snapshot.read_bytes()
        with self.assertRaises(sqlite3.DatabaseError):
            maintain(path, date(2026, 1, 3), slots=2)
        self.assertEqual(snapshot.read_bytes(), before)

    def test_rotating_logs(self):
        handler = log_handler(self.root / 'test.log', 64, 2)
        self.addCleanup(handler.close)
        for i in range(20):
            handler.emit(logging.makeLogRecord({'msg': 'sample ' * 6}))
        self.assertEqual(len(list(self.root.glob('test.log*'))), 3)

    def test_install_is_repeatable_and_preserves_foreign_files(self):
        install(self.root, preview=True)
        install(self.root, preview=True)
        path = self.root / 'pyguard-dashboard.service'
        path.write_text('custom unit')
        with self.assertRaises(FileExistsError):
            install(self.root, preview=True)
        self.assertEqual(path.read_text(), 'custom unit')
