from contextlib import redirect_stdout
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from firewall.runtime import PyGuardRuntime
from tests.packets import packet


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(redirect_stdout(io.StringIO()))
        self.backend = self.enterContext(patch("firewall.runtime.NftablesBackend"))
        self.capture = self.enterContext(patch("firewall.runtime.PacketCapture"))
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        config = directory / "rules.json"
        config.write_text('{"rules": []}', encoding="utf-8")
        self.runtime = PyGuardRuntime(
            interface="eth0", database_path=directory / "temp.db", config_path=config
        )

    def test_monitor_only_never_touches_nftables(self):
        self.runtime.start()
        self.backend.assert_not_called()
        self.capture.return_value.start.assert_called_once_with()

    def test_backend_receives_engine_policy_and_closes_on_capture_failure(self):
        self.runtime.enforcement = True
        self.capture.return_value.start.side_effect = RuntimeError("capture failed")
        with self.assertRaisesRegex(RuntimeError, "capture failed"):
            self.runtime.start()
        backend = self.backend.return_value
        backend.initialize.assert_called_once_with(
            rules=[], interface="eth0", default_policy="BLOCK"
        )
        self.assertEqual(self.runtime.engine.default_policy, "BLOCK")
        backend.close.assert_called_once_with()
        self.assertFalse(self.runtime.running)

    def test_repeated_blocked_traffic_does_not_renew_kernel_timeout(self):
        self.runtime.enforcement = True
        self.runtime.initialize()
        self.runtime.engine.threat_detector.connection_threshold = 1
        self.runtime.process_packet(packet())
        self.runtime.process_packet(packet())
        self.backend.return_value.block_ip.assert_called_once_with(
            packet()["source_ip"], duration=self.runtime.engine.block_duration
        )
        self.assertEqual(self.runtime.statistics["kernel_blocks"], 1)
        self.assertEqual(self.runtime.statistics["blocked"], 2)
        self.assertEqual(self.runtime.statistics["errors"], 0)
