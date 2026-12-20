
import ipaddress
import time


class BlockManager:
    """
    Manages temporary IP address blocks.

    This is an application-level block list.
    Actual network enforcement requires nftables integration.
    """

    def __init__(self):
        self.blocked_ips = {}

    def block(
        self,
        ip_address,
        duration=300,
        reason="Suspicious activity",
        timestamp=None
    ):

        try:
            ip_address = str(ipaddress.ip_address(ip_address))
        except ValueError as error:
            raise ValueError("Invalid IP address") from error

        if not isinstance(duration, (int, float)) or isinstance(duration, bool):
            raise ValueError("Duration must be a number")

        if duration <= 0:
            raise ValueError("Duration must be greater than zero")

        now = time.monotonic() if timestamp is None else timestamp

        self.blocked_ips[ip_address] = {
            "reason": reason,
            "blocked_at": now,
            "expires_at": now + duration
        }

        return self.blocked_ips[ip_address]

    def is_blocked(self, ip_address, timestamp=None):

        try:
            ip_address = str(ipaddress.ip_address(ip_address))
        except ValueError:
            return False

        now = time.monotonic() if timestamp is None else timestamp

        entry = self.blocked_ips.get(ip_address)

        if entry is None:
            return False

        if now >= entry["expires_at"]:
            del self.blocked_ips[ip_address]
            return False

        return True

    def get_block(self, ip_address, timestamp=None):

        if not self.is_blocked(ip_address, timestamp):
            return None

        normalized_ip = str(ipaddress.ip_address(ip_address))
        entry = self.blocked_ips[normalized_ip].copy()

        now = time.monotonic() if timestamp is None else timestamp

        entry["remaining_seconds"] = max(
            0,
            entry["expires_at"] - now
        )

        return entry

    def unblock(self, ip_address):

        try:
            ip_address = str(ipaddress.ip_address(ip_address))
        except ValueError:
            return False

        return self.blocked_ips.pop(ip_address, None) is not None

    def cleanup(self, timestamp=None):

        now = time.monotonic() if timestamp is None else timestamp

        expired = [
            ip
            for ip, entry in self.blocked_ips.items()
            if now >= entry["expires_at"]
        ]

        for ip in expired:
            del self.blocked_ips[ip]

        return len(expired)

    def list_blocked(self, timestamp=None):

        now = time.monotonic() if timestamp is None else timestamp

        self.cleanup(now)

        return self.blocked_ips.copy()
