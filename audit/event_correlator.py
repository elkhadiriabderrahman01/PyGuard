
from collections import defaultdict
from datetime import datetime, timezone


class EventCorrelator:
    """
    Correlate security events into incident-like findings.

    This is a heuristic correlation engine, not a full SIEM.
    """

    def __init__(
        self,
        events,
        window_seconds=300,
        port_scan_threshold=5,
        connection_threshold=10,
        blocked_threshold=5
    ):
        self.events = events
        self.window_seconds = window_seconds
        self.port_scan_threshold = port_scan_threshold
        self.connection_threshold = connection_threshold
        self.blocked_threshold = blocked_threshold

    @staticmethod
    def _parse_timestamp(value):
        if not value:
            return None

        try:
            parsed = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )

            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)

            return parsed
        except (ValueError, TypeError, AttributeError):
            return None

    @staticmethod
    def _destination_port(event):
        port = event.get("destination_port")

        if port is None:
            return None

        try:
            port = int(port)
        except (ValueError, TypeError):
            return None

        if 1 <= port <= 65535:
            return port

        return None

    def _group_by_source(self):
        grouped = defaultdict(list)

        for event in self.events:
            source_ip = event.get("source_ip")

            if not source_ip:
                continue

            timestamp = self._parse_timestamp(
                event.get("timestamp")
            )

            if timestamp is None:
                continue

            grouped[source_ip].append({
                "event": event,
                "timestamp": timestamp
            })

        for source_ip in grouped:
            grouped[source_ip].sort(
                key=lambda item: item["timestamp"]
            )

        return grouped

    def _find_activity_windows(self, source_events):
        """
        Generate sliding windows of related events.
        Each window contains events within window_seconds.
        """

        windows = []
        start = 0

        for end in range(len(source_events)):
            while (
                source_events[end]["timestamp"]
                - source_events[start]["timestamp"]
            ).total_seconds() > self.window_seconds:
                start += 1

            current_window = source_events[start:end + 1]

            if len(current_window) >= 2:
                windows.append(current_window)

        return windows

    def _analyze_window(self, source_ip, window):
        events = [item["event"] for item in window]

        destination_ports = {
            self._destination_port(event)
            for event in events
        }

        destination_ports.discard(None)

        blocked_events = [
            event for event in events
            if str(event.get("action", "")).upper() == "BLOCK"
        ]

        findings = []

        if len(destination_ports) >= self.port_scan_threshold:
            findings.append({
                "type": "POSSIBLE_PORT_SCAN",
                "severity": "HIGH",
                "source_ip": source_ip,
                "event_count": len(events),
                "unique_destination_ports": len(destination_ports),
                "description": (
                    f"Source {source_ip} contacted "
                    f"{len(destination_ports)} different destination "
                    "ports within the correlation window."
                )
            })

        if len(events) >= self.connection_threshold:
            findings.append({
                "type": "CONNECTION_BURST",
                "severity": "MEDIUM",
                "source_ip": source_ip,
                "event_count": len(events),
                "unique_destination_ports": len(destination_ports),
                "description": (
                    f"Source {source_ip} generated "
                    f"{len(events)} events within the correlation window."
                )
            })

        if len(blocked_events) >= self.blocked_threshold:
            findings.append({
                "type": "REPEATED_BLOCKS",
                "severity": "HIGH",
                "source_ip": source_ip,
                "event_count": len(events),
                "blocked_count": len(blocked_events),
                "description": (
                    f"Source {source_ip} was blocked "
                    f"{len(blocked_events)} times within the "
                    "correlation window."
                )
            })

        return findings

    def correlate(self):
        grouped = self._group_by_source()
        findings = []

        for source_ip, source_events in grouped.items():
            windows = self._find_activity_windows(source_events)

            for window in windows:
                findings.extend(
                    self._analyze_window(source_ip, window)
                )

        # Keep one finding of each type per source IP.
        unique_findings = {}
        for finding in findings:
            key = (
                finding["source_ip"],
                finding["type"]
            )

            previous = unique_findings.get(key)

            if (
                previous is None
                or finding["event_count"] > previous["event_count"]
            ):
                unique_findings[key] = finding

        results = list(unique_findings.values())

        severity_order = {
            "HIGH": 0,
            "MEDIUM": 1,
            "LOW": 2
        }

        results.sort(
            key=lambda item: (
                severity_order.get(item["severity"], 3),
                item["source_ip"]
            )
        )

        return {
            "events_analyzed": len(self.events),
            "sources_analyzed": len(grouped),
            "total_incidents": len(results),
            "incidents": results
        }
