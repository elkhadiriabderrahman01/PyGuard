
import time

from firewall.rules import DEFAULT_POLICY, FirewallRule
from firewall.connection_tracker import ConnectionTracker

from security.threat_detector import ThreatDetector
from security.block_manager import BlockManager


class FirewallEngine:
    """
    Stateful firewall engine.

    Features:
    - Ordered firewall rules
    - Connection tracking
    - Stateful handling of previously allowed flows
    - Suspicious traffic detection
    - Automatic temporary IP blocking
    """

    STATEFUL_PROTOCOLS = ("TCP", "UDP")

    RETURN_STATES = (
        "SYN_ACK_RECEIVED",
        "ESTABLISHED",
        "CLOSING"
    )

    def __init__(
        self,
        default_policy=DEFAULT_POLICY,
        threat_detection=True,
        auto_block=True,
        block_duration=300,
        window_seconds=10,
        port_scan_threshold=10,
        connection_threshold=20
    ):

        if not isinstance(default_policy, str):
            raise ValueError("Default policy must be a string")

        default_policy = default_policy.upper()

        if default_policy not in ("ALLOW", "BLOCK"):
            raise ValueError("Default policy must be ALLOW or BLOCK")

        if not isinstance(threat_detection, bool):
            raise ValueError("threat_detection must be a boolean")

        if not isinstance(auto_block, bool):
            raise ValueError("auto_block must be a boolean")

        if (
            not isinstance(block_duration, (int, float))
            or isinstance(block_duration, bool)
            or block_duration <= 0
        ):
            raise ValueError("Block duration must be a positive number")

        self.default_policy = default_policy
        self.threat_detection_enabled = threat_detection
        self.auto_block = auto_block
        self.block_duration = block_duration

        self.rules = []

        self.tracker = ConnectionTracker()

        self._last_cleanup = None

        self.threat_detector = (
            ThreatDetector(
                window_seconds=window_seconds,
                port_scan_threshold=port_scan_threshold,
                connection_threshold=connection_threshold
            )
            if threat_detection
            else None
        )

        self.block_manager = BlockManager()

    def add_rule(self, rule):

        if not isinstance(rule, FirewallRule):
            raise TypeError("Expected a FirewallRule object")

        self.rules.append(rule)

    @property
    def allowed_flows(self):
        """Snapshot of approved flows, derived from the tracker."""
        return {
            key for key, connection in self.tracker.connections.items()
            if connection["allowed"]
        }

    def _maintain(self, now):
        if self._last_cleanup is None:
            self._last_cleanup = now
        elif now - self._last_cleanup >= min(30, self.tracker.timeout):
            self.cleanup_connections(now)
            self.cleanup_threats(now)
            self.cleanup_blocks(now)
            self._last_cleanup = now

    def evaluate(self, packet, timestamp=None):

        if not isinstance(packet, dict):
            raise TypeError("Packet must be a dictionary")

        required_fields = (
            "source_ip",
            "destination_ip",
            "protocol"
        )

        for field in required_fields:
            if field not in packet:
                raise ValueError(f"Missing packet field: {field}")

        packet = packet.copy()

        if not isinstance(packet["protocol"], str):
            raise ValueError("Packet protocol must be a string")

        packet["protocol"] = packet["protocol"].upper()

        source_ip = packet["source_ip"]

        timestamp = time.monotonic() if timestamp is None else timestamp
        self._maintain(timestamp)

        # 1. Check temporary IP blocks.
        if self.block_manager.is_blocked(source_ip, timestamp):

            return {
                "action": "BLOCK",
                "reason": "Source IP is temporarily blocked",
                "connection_state": self.tracker.get_state(packet),
                "alerts": [],
                "blocked": True,
                "packet": packet
            }

        # 2. Update connection tracking.
        connection = self.tracker.update_connection(packet, timestamp)
        connection_state = connection["state"]

        packet["connection_state"] = connection_state

        # 3. Inspect suspicious traffic.
        alerts = []

        if self.threat_detector is not None:

            alerts = self.threat_detector.analyze(
                packet,
                timestamp=timestamp
            )

        # 4. Automatically block suspicious sources.
        if alerts and self.auto_block:

            first_alert = alerts[0]

            self.block_manager.block(
                source_ip,
                duration=self.block_duration,
                reason=first_alert["threat_type"],
                timestamp=timestamp
            )

            return {
                "action": "BLOCK",
                "reason": (
                    f"Automatically blocked: "
                    f"{first_alert['threat_type']}"
                ),
                "connection_state": connection_state,
                "alerts": alerts,
                "blocked": True,
                "packet": packet
            }

        # 5. Only a still-live approved connection can admit return traffic.
        if connection["allowed"] and connection_state in self.RETURN_STATES:
            action = "ALLOW"
            reason = "Existing allowed connection"
        else:
            # 6. The first matching rule wins, then the default policy.
            action = self.default_policy
            reason = "No matching rule - default policy"
            for index, rule in enumerate(self.rules, start=1):
                if rule.matches(packet):
                    action = rule.action
                    reason = f"Matched rule #{index}"
                    break

            connection["allowed"] = (
                action == "ALLOW"
                and connection_state != "CLOSED"
                and packet["protocol"] in self.STATEFUL_PROTOCOLS
                and packet.get("source_port") is not None
                and packet.get("destination_port") is not None
            )

        return {
            "action": action,
            "reason": reason,
            "connection_state": connection_state,
            "alerts": alerts,
            "blocked": False,
            "packet": packet
        }

    def get_rules(self):
        return self.rules.copy()

    def get_connection_count(self):
        return len(self.tracker.connections)

    def get_allowed_flow_count(self):
        return len(self.allowed_flows)

    def cleanup_connections(self, timestamp=None):
        return self.tracker.cleanup(timestamp)

    def cleanup_threats(self, timestamp=None):

        if self.threat_detector is not None:
            self.threat_detector.cleanup(timestamp)

    def cleanup_blocks(self, timestamp=None):
        return self.block_manager.cleanup(timestamp)

    def get_blocked_ips(self, timestamp=None):
        return self.block_manager.list_blocked(timestamp)
