import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys

import main as cli


class IncidentEnrichmentTests(unittest.TestCase):
    def setUp(self):
        temporary = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(cli, "DATABASE_FILE", Path(temporary) / "test.db"))
        self.enterContext(patch(
            "security.threat_intelligence.os.getenv", return_value="offline-test-key"
        ))
        self.request = self.enterContext(patch(
            "security.threat_intelligence.requests.get",
            side_effect=AssertionError("Unexpected provider request"),
        ))

    def add_incident(self, address):
        manager = cli.get_incident_manager()
        manager.create_from_report({"incidents": [{
            "source_ip": address,
            "type": "PORT_SCAN",
            "severity": "HIGH",
            "description": "Test-only metadata",
        }]})
        return next(
            row["id"] for row in manager.list_incidents()
            if row["source_ip"] == address
        )

    @staticmethod
    def run_cli(incident_id):
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", ["main.py", "incidents", "enrich", str(incident_id)]):
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                result = cli.main()
        return result, stdout.getvalue(), stderr.getvalue()

    def test_public_lookup_then_cache_does_not_change_incident(self):
        incident_id = self.add_incident("8.8.8.8")
        before = cli.get_incident_manager().get_incident(incident_id)
        self.request.side_effect = None
        self.request.return_value.json.return_value = {"data": {
            "abuseConfidenceScore": 17,
            "totalReports": 4,
        }}

        status, out, err = self.run_cli(incident_id)
        self.assertEqual((status, err), (0, ""))
        self.assertIn("Abuse score: 17%", out)
        self.assertIn("Total reports: 4", out)
        self.assertIn("Result source: Live API", out)
        self.request.assert_called_once()
        self.assertEqual(self.request.call_args.kwargs["params"],
                         {"ipAddress": "8.8.8.8", "maxAgeInDays": 90})

        self.request.side_effect = AssertionError("A cache hit must stay offline")
        status, out, err = self.run_cli(incident_id)
        self.assertEqual((status, err), (0, ""))
        self.assertIn("Result source: SQLite cache", out)
        self.request.assert_called_once()
        self.assertEqual(cli.get_incident_manager().get_incident(incident_id), before)

    def test_nonpublic_sources_skip_before_provider_initialization(self):
        for address in ("192.168.1.10", "fd00::1", "224.0.0.1", "not-an-ip"):
            with self.subTest(address=address):
                incident_id = self.add_incident(address)
                with patch.object(cli, "get_threat_intelligence") as get_intel:
                    status, out, err = self.run_cli(incident_id)
                self.assertEqual((status, err), (0, ""))
                self.assertIn("[SKIPPED]", out)
                get_intel.assert_not_called()
        self.request.assert_not_called()

    def test_unknown_incident_does_not_call_provider(self):
        status, out, err = self.run_cli(999)
        self.assertEqual(status, 1)
        self.assertIn("Incident #999 not found", err)
        self.request.assert_not_called()

    def test_lookup_error_returns_nonzero(self):
        incident_id = self.add_incident("8.8.4.4")
        with patch.object(cli, "get_threat_intelligence", side_effect=RuntimeError("unavailable")):
            status, out, err = self.run_cli(incident_id)
        self.assertEqual(status, 1)
        self.assertIn("lookup failed: unavailable", err)
        self.request.assert_not_called()


if __name__ == "__main__":
    unittest.main()
