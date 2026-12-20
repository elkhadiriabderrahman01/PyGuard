import unittest
from unittest.mock import patch

from firewall.nftables_backend import NftablesBackend
from firewall.rules import FirewallRule


class NftablesTests(unittest.TestCase):
    def setUp(self):
        self.run = self.enterContext(patch("firewall.nftables_backend.subprocess.run"))
        self.run.return_value.returncode = 1  # The dedicated table is absent.
        self.enterContext(patch("firewall.nftables_backend.shutil.which", return_value="nft"))
        self.enterContext(patch.object(NftablesBackend, "_require_root"))
        self.backend = NftablesBackend()
        self.apply = self.enterContext(patch.object(self.backend, "_apply_script"))

    def test_scope_temporary_blocks_and_policy_order(self):
        rule = FirewallRule("ALLOW", "TCP", destination_port=443)
        self.backend.initialize([rule], interface="eth0")
        script = self.apply.call_args.args[0]
        self.assertIn("policy drop", script)
        ordered = [
            "meta nfproto != ipv4 accept",
            'iifname != "eth0" accept',
            "ip saddr @blocked_ipv4 drop",
            "th dport 443 accept",
            "ct state established,related accept",
        ]
        positions = [script.index(text) for text in ordered]
        self.assertEqual(positions, sorted(positions))
        self.backend.close()
        self.backend.close()
        self.assertEqual(self.apply.call_count, 2)
        self.assertEqual(self.apply.call_args.args[0].strip(), "delete table inet pyguard")

    def test_explicit_allow_policy(self):
        self.backend.initialize(interface="eth0", default_policy="ALLOW")
        self.assertIn("policy accept", self.apply.call_args.args[0])

    def test_invalid_interface_or_policy_rejected_before_nft(self):
        for name in ("", "eth*", "bad name", 'eth0"', None, "x" * 16):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.backend.initialize(interface=name)
        with self.assertRaises(ValueError):
            self.backend.initialize(interface="eth0", default_policy="INVALID")
        self.run.assert_not_called()
        self.apply.assert_not_called()

    def test_existing_table_is_never_overwritten(self):
        self.run.return_value.returncode = 0
        with self.assertRaises(RuntimeError):
            self.backend.initialize(interface="eth0")
        self.backend.close()
        self.apply.assert_not_called()

    def test_unsupported_rule_rejected_before_nft(self):
        rule = FirewallRule("ALLOW", connection_state="CLOSING")
        with self.assertRaises(ValueError):
            self.backend.initialize([rule], interface="eth0")
        self.run.assert_not_called()
        self.apply.assert_not_called()
