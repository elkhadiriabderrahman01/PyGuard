
import time


class ConnectionTracker:
    """
    Simplified bidirectional connection tracker.

    TCP states:
        NEW
        SYN_ACK_RECEIVED
        ESTABLISHED
        CLOSING
        CLOSED
    """

    def __init__(self, timeout=300):
        self.connections = {}
        self.timeout = timeout

    @staticmethod
    def _get_flow(packet):
        source = (
            packet["source_ip"],
            packet.get("source_port")
        )
        destination = (
            packet["destination_ip"],
            packet.get("destination_port")
        )

        # Both directions of the same connection share one key.
        endpoints = tuple(sorted((source, destination)))

        return packet["protocol"].upper(), endpoints

    def update(self, packet, timestamp=None):
        return self.update_connection(packet, timestamp)["state"]

    def update_connection(self, packet, timestamp=None):
        """Return the live record so its decision expires with the connection."""
        now = time.monotonic() if timestamp is None else timestamp

        protocol = packet["protocol"].upper()
        flags = str(packet.get("tcp_flags", "")).upper()

        flow_key = self._get_flow(packet)

        connection = self.connections.get(flow_key)

        # Expire this tuple even between periodic cleanup passes.
        if (
            connection is None
            or now - connection["last_seen"] >= self.timeout
            or (connection["state"] == "CLOSED" and "S" in flags and "A" not in flags)
        ):
            connection = {
                "state": "NEW",
                "allowed": False,
                "initiator": (
                    packet["source_ip"],
                    packet.get("source_port")
                ),
                "fin_senders": set(),
                "last_seen": now
            }

            self.connections[flow_key] = connection

        connection["last_seen"] = now

        source = (
            packet["source_ip"],
            packet.get("source_port")
        )

        if protocol == "TCP":

            if "R" in flags:
                connection["state"] = "CLOSED"

            elif "F" in flags:
                connection["fin_senders"].add(source)

                if len(connection["fin_senders"]) >= 2:
                    connection["state"] = "CLOSED"
                else:
                    connection["state"] = "CLOSING"

            elif (
                "S" in flags
                and "A" in flags
                and source != connection["initiator"]
            ):
                if connection["state"] == "NEW":
                    connection["state"] = "SYN_ACK_RECEIVED"

            elif (
                "A" in flags
                and source == connection["initiator"]
                and connection["state"] == "SYN_ACK_RECEIVED"
            ):
                connection["state"] = "ESTABLISHED"

        elif protocol == "UDP":
            # Simplified UDP tracking:
            # a packet in the reverse direction indicates a response.
            if source != connection["initiator"]:
                connection["state"] = "ESTABLISHED"

        if connection["state"] == "CLOSED":
            connection["allowed"] = False

        return connection

    def get_state(self, packet):
        flow_key = self._get_flow(packet)
        connection = self.connections.get(flow_key)

        if connection is None:
            return "UNKNOWN"

        return connection["state"]

    def cleanup(self, timestamp=None):
        now = time.monotonic() if timestamp is None else timestamp

        expired = [
            key
            for key, connection in self.connections.items()
            if now - connection["last_seen"] >= self.timeout
        ]

        for key in expired:
            del self.connections[key]

        return len(expired)
