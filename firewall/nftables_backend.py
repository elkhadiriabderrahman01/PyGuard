
import ipaddress
import os
import re
import shutil
import subprocess

from firewall.policy_compiler import NftablesPolicyCompiler
from firewall.rules import DEFAULT_POLICY


class NftablesBackend:
    """
    Dedicated nftables backend for PyGuard.

    Supports:
    - Temporary IPv4 source-IP blocks
    - Compiled incoming IPv4 firewall rules
    - Safe dedicated table management

    Does not flush or modify unrelated firewall tables.
    """

    TABLE = "pyguard"
    SET_NAME = "blocked_ipv4"
    CHAIN = "input"

    def __init__(self):

        self.nft_path = shutil.which("nft")

        if not self.nft_path:
            raise RuntimeError(
                "nft command not found. Install nftables first."
            )

        self.initialized = False
        self.compiler = NftablesPolicyCompiler()

    def _require_root(self):

        if os.name != "posix" or not hasattr(os, "geteuid"):
            raise RuntimeError(
                "This backend requires a Linux environment."
            )

        if os.geteuid() != 0:
            raise PermissionError(
                "Kernel enforcement requires root privileges."
            )

    def _apply_script(self, script):

        result = subprocess.run(
            [self.nft_path, "-f", "-"],
            input=script,
            capture_output=True,
            text=True,
            check=False,
            timeout=15
        )

        if result.returncode != 0:
            raise RuntimeError(
                result.stderr.strip()
                or "nftables transaction failed"
            )

        return result

    @staticmethod
    def _validate_ipv4(address):

        try:
            return str(ipaddress.IPv4Address(address))

        except (ipaddress.AddressValueError, TypeError) as error:
            raise ValueError(
                "A valid IPv4 address is required."
            ) from error

    @staticmethod
    def _validate_duration(duration):

        if (
            not isinstance(duration, (int, float))
            or isinstance(duration, bool)
            or duration <= 0
        ):
            raise ValueError(
                "Duration must be a positive number."
            )

        return f"{duration:g}s"

    def initialize(self, rules=None, *, interface, default_policy=DEFAULT_POLICY):

        self._require_root()

        if self.initialized:
            raise RuntimeError(
                "PyGuard nftables backend is already initialized."
            )

        # Never install a default drop on unrelated interfaces or IPv6.
        if not isinstance(interface, str) or not re.fullmatch(
            r"[A-Za-z0-9_.-]{1,15}", interface
        ):
            raise ValueError("A single interface name is required for enforcement.")

        if default_policy not in ("ALLOW", "BLOCK"):
            raise ValueError("Default policy must be ALLOW or BLOCK")
        verdict = "drop" if default_policy == "BLOCK" else "accept"

        if rules is None:
            rules = []

        # Compile everything before modifying the kernel ruleset.
        compiled_rules = self.compiler.compile_rules(rules)

        existing = subprocess.run(
            [
                self.nft_path,
                "list",
                "table",
                "inet",
                self.TABLE
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=15
        )

        if existing.returncode == 0:
            raise RuntimeError(
                "The inet pyguard table already exists. "
                "Refusing to overwrite it."
            )

        base_script = f"""
create table inet {self.TABLE}

add set inet {self.TABLE} {self.SET_NAME} {{
    type ipv4_addr
    flags timeout
}}

add chain inet {self.TABLE} {self.CHAIN} {{
    type filter hook input priority 0
    policy {verdict}
}}
"""

        prefix = f"add rule inet {self.TABLE} {self.CHAIN}"
        statements = [
            f"{prefix} meta nfproto != ipv4 accept",
            f'{prefix} iifname != "{interface}" accept',
            f"{prefix} ip saddr @{self.SET_NAME} drop",
            *compiled_rules,
            # Keep return traffic working under a default drop policy.
            f"{prefix} ct state established,related accept",
        ]
        base_script += "\n".join(statements) + "\n"

        self._apply_script(base_script)

        self.initialized = True

        return {
            "table": self.TABLE,
            "compiled_rules": len(compiled_rules)
        }

    def block_ip(self, address, duration=300):

        if not self.initialized:
            raise RuntimeError(
                "Initialize the nftables backend first."
            )

        address = self._validate_ipv4(address)
        timeout = self._validate_duration(duration)

        if self._element_exists(address):
            self._apply_script(
                f"""
delete element inet {self.TABLE} {self.SET_NAME} {{
    {address}
}}
"""
            )

        self._apply_script(
            f"""
add element inet {self.TABLE} {self.SET_NAME} {{
    {address} timeout {timeout}
}}
"""
        )

        return address

    def _element_exists(self, address):

        result = subprocess.run(
            [
                self.nft_path,
                "get",
                "element",
                "inet",
                self.TABLE,
                self.SET_NAME,
                "{",
                address,
                "}"
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=15
        )

        return result.returncode == 0

    def unblock_ip(self, address):

        if not self.initialized:
            raise RuntimeError(
                "Initialize the nftables backend first."
            )

        address = self._validate_ipv4(address)

        if not self._element_exists(address):
            return False

        self._apply_script(
            f"""
delete element inet {self.TABLE} {self.SET_NAME} {{
    {address}
}}
"""
        )

        return True

    def get_status(self):

        if not self.initialized:
            raise RuntimeError(
                "Initialize the nftables backend first."
            )

        result = subprocess.run(
            [
                self.nft_path,
                "list",
                "table",
                "inet",
                self.TABLE
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=15
        )

        if result.returncode != 0:
            raise RuntimeError(
                result.stderr.strip()
                or "Could not retrieve PyGuard ruleset."
            )

        return result.stdout

    def close(self):

        if not self.initialized:
            return

        self._apply_script(
            f"delete table inet {self.TABLE}\n"
        )

        self.initialized = False
