"""Opt-in Linux kernel checks. Run with python -B -m tests.nft_isolated."""

import os
import socket
import subprocess
import sys
import unittest

from firewall.nftables_backend import NftablesBackend
from firewall.rules import FirewallRule


class KernelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Refuse to configure the network unless the launcher created a new
        # namespace with no external interfaces and a separate user namespace.
        for kind in ("net", "user"):
            actual = os.readlink(f"/proc/self/ns/{kind}")
            original = os.environ.get(f"PYGUARD_PARENT_{kind.upper()}")
            if not original or actual == original:
                raise RuntimeError("Run python -B -m tests.nft_isolated")
        if [name for _, name in socket.if_nameindex()] != ["lo"]:
            raise RuntimeError("Expected loopback only")
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)

    def setUp(self):
        self.backend = NftablesBackend()
        self.addCleanup(self.backend.close)

    def listener(self, ipv6=False):
        family = socket.AF_INET6 if ipv6 else socket.AF_INET
        server = self.enterContext(socket.socket(family, socket.SOCK_STREAM))
        server.bind(("::1" if ipv6 else "127.0.0.1", 0))
        server.listen()
        server.settimeout(1)
        return server

    def connect(self, server):
        with socket.socket(server.family, socket.SOCK_STREAM) as client:
            client.settimeout(0.5)
            client.connect(server.getsockname())
            with server.accept()[0] as peer:
                peer.sendall(b"ok")
                self.assertEqual(client.recv(2), b"ok")

    def test_saved_policy_on_loopback(self):
        from firewall.policy_manager import PolicyManager
        from settings import RULES
        from tests.test_saved_rules import ALLOWED, DENIED

        servers = {}
        for port in ALLOWED + DENIED + (8080,):
            server = self.enterContext(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            server.bind(('127.0.0.1', port))
            server.listen()
            server.settimeout(1)
            servers[port] = server
            self.connect(server)  # Positive control before installing rules.

        rules = PolicyManager(RULES).load_rules()
        for fallback in ('BLOCK', 'ALLOW'):
            self.backend.initialize(rules, interface='lo', default_policy=fallback)
            try:
                for port, server in servers.items():
                    with self.subTest(port=port, fallback=fallback):
                        drop = port in DENIED or (port == 8080 and fallback == 'BLOCK')
                        if drop:
                            with self.assertRaises(TimeoutError):
                                self.connect(server)
                        else:
                            self.connect(server)
                        outcome = 'DROP' if drop else 'ACCEPT'
                        print(f'Kernel TCP {port}: {outcome} with default {fallback}')
            finally:
                self.backend.close()

    def test_port_allow_default_drop_and_cleanup(self):
        allowed, other = self.listener(), self.listener()
        port = allowed.getsockname()[1]
        rule = FirewallRule("ALLOW", "TCP", destination_port=port)
        self.backend.initialize([rule], interface="lo")
        self.connect(allowed)
        with self.assertRaises(TimeoutError):
            self.connect(other)
        self.backend.close()
        self.connect(other)

    def test_other_interfaces_are_unaffected(self):
        self.backend.initialize(interface="other0")
        self.connect(self.listener())

    def test_ipv6_is_unaffected(self):
        self.backend.initialize(interface="lo")
        self.connect(self.listener(ipv6=True))

    def test_allow_default_and_temporary_source_block(self):
        server = self.listener()
        self.backend.initialize(interface="lo", default_policy="ALLOW")
        self.connect(server)
        self.backend.block_ip("127.0.0.1", duration=30)
        with self.assertRaises(TimeoutError):
            self.connect(server)
        self.assertTrue(self.backend.unblock_ip("127.0.0.1"))
        self.connect(server)


if __name__ == "__main__":
    if sys.argv[1:] == ["--isolated"]:
        unittest.main(argv=[sys.argv[0]], verbosity=2)
    else:
        env = os.environ.copy()
        for kind in ("net", "user"):
            env[f"PYGUARD_PARENT_{kind.upper()}"] = os.readlink(f"/proc/self/ns/{kind}")
        result = subprocess.run([
            "unshare", "--user", "--map-root-user", "--net", "--",
            sys.executable, "-B", "-m", "tests.nft_isolated", "--isolated"
        ], env=env, timeout=30)
        sys.exit(result.returncode)
