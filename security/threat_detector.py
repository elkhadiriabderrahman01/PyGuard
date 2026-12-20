
import ipaddress
import time

from collections import defaultdict, deque


class ThreatDetector:
    """
    Detects suspicious network behavior.

    Detection mechanisms:
    - Port scanning
    - Repeated connection attempts

    Uses a sliding time window per source IP.
    """

    def __init__(
        self,
        window_seconds=10,
        port_scan_threshold=10,
        connection_threshold=20,
        alert_cooldown=30
    ):

        self.window_seconds = window_seconds
        self.port_scan_threshold = port_scan_threshold
        self.connection_threshold = connection_threshold
        self.alert_cooldown = alert_cooldown

        self.connections = defaultdict(deque)
        self.last_alert = {}

    def analyze(self, packet, timestamp=None):

        now = time.monotonic() if timestamp is None else timestamp

        source_ip = packet.get("source_ip")
        destination_port = packet.get("destination_port")
        protocol = packet.get("protocol", "").upper()

        # Validate source IP.
        try:
            ipaddress.ip_address(source_ip)
        except (ValueError, TypeError):
            raise ValueError("Invalid source IP address")

        if protocol not in ("TCP", "UDP"):
            return []

        if not isinstance(destination_port, int):
            return []

        if not 1 <= destination_port <= 65535:
            return []

        # Only count TCP connection initiation packets.
        if protocol == "TCP":
            flags = str(packet.get("tcp_flags", "")).upper()

            if "S" not in flags or "A" in flags:
                return []

        attempts = self.connections[source_ip]

        # Record the current connection attempt.
        attempts.append({
            "timestamp": now,
            "destination_port": destination_port
        })

        # Remove expired attempts.
        while attempts and now - attempts[0]["timestamp"] > self.window_seconds:
            attempts.popleft()

        unique_ports = {
            attempt["destination_port"]
            for attempt in attempts
        }

        alerts = []

        # Detect a possible port scan.
        if len(unique_ports) >= self.port_scan_threshold:

            event = self._create_alert(
                source_ip,
                "PORT_SCAN",
                now,
                f"Access attempts to {len(unique_ports)} "
                f"different destination ports"
            )

            if event:
                alerts.append(event)

        # Detect repeated connection attempts.
        if len(attempts) >= self.connection_threshold:

            event = self._create_alert(
                source_ip,
                "REPEATED_CONNECTION_ATTEMPTS",
                now,
                f"{len(attempts)} connection attempts "
                f"within {self.window_seconds} seconds"
            )

            if event:
                alerts.append(event)

        return alerts

    def _create_alert(self, source_ip, threat_type, now, description):

        alert_key = (source_ip, threat_type)

        previous_alert = self.last_alert.get(alert_key)

        # Avoid generating the same alert continuously.
        if (
            previous_alert is not None
            and now - previous_alert < self.alert_cooldown
        ):
            return None

        self.last_alert[alert_key] = now

        return {
            "source_ip": source_ip,
            "threat_type": threat_type,
            "description": description,
            "timestamp": now
        }

    def cleanup(self, timestamp=None):

        now = time.monotonic() if timestamp is None else timestamp

        for source_ip in list(self.connections):

            attempts = self.connections[source_ip]

            while attempts and now - attempts[0]["timestamp"] > self.window_seconds:
                attempts.popleft()

            if not attempts:
                del self.connections[source_ip]

        expired_alerts = [
            key
            for key, alert_time in self.last_alert.items()
            if now - alert_time > self.alert_cooldown
        ]

        for key in expired_alerts:
            del self.last_alert[key]
