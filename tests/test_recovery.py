import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from contextlib import redirect_stdout
from io import StringIO

from firewall.policy_manager import PolicyManager
from firewall.runtime import PyGuardRuntime


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(folder) / 'rules.json'
        self.path.write_text(json.dumps({'rules': []}))
        self.manager = PolicyManager(self.path)

    def test_save_and_restore_are_reversible(self):
        updated = {'rules': [{'action': 'BLOCK'}]}
        first = self.manager.save(updated)
        self.assertEqual(self.manager.load_configuration(), updated)
        second = self.manager.restore(first.name)
        self.assertEqual(self.manager.load_configuration(), {'rules': []})
        self.assertEqual(json.loads(second.read_text()), updated)

    def test_invalid_backup_preserves_original(self):
        original = self.path.read_bytes()
        backup = self.manager.backup()
        backup.write_text(json.dumps({'rules': [{'action': 'invalid'}]}))
        for name in (backup.name, '../rules.json', 'missing.json'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.manager.restore(name)
            self.assertEqual(self.path.read_bytes(), original)

    def test_failed_replace_preserves_original(self):
        original = self.path.read_bytes()
        with patch.object(Path, 'replace', side_effect=OSError('write failed')):
            with self.assertRaises(OSError):
                self.manager.save({'rules': []})
        self.assertEqual(self.path.read_bytes(), original)
        self.assertFalse(list(self.manager.backup_dir.iterdir()))

    def test_cleanup_after_partial_start(self):
        runtime = PyGuardRuntime('lo', config_path=self.path,
                                 database_path=self.path.with_suffix('.db'),
                                 enforcement=True)
        with patch('firewall.runtime.NftablesBackend') as backend:
            backend.return_value.initialize.side_effect = RuntimeError('failed')
            with redirect_stdout(StringIO()), self.assertRaises(RuntimeError):
                runtime.start()
            backend.return_value.close.assert_called_once()
        self.assertFalse(runtime.running)
