
import ipaddress


DEFAULT_POLICY = "BLOCK"


class FirewallRule:
    """
    Represents a firewall filtering rule.

    Supports:
    - Source and destination IP addresses
    - CIDR networks
    - Source and destination ports
    - Protocol filtering
    - Connection-state filtering
    """

    VALID_ACTIONS = ("ALLOW", "BLOCK")
    VALID_PROTOCOLS = ("TCP", "UDP", "ICMP", "ANY")
    VALID_STATES = (
        "ANY",
        "NEW",
        "SYN_ACK_RECEIVED",
        "ESTABLISHED",
        "CLOSING",
        "CLOSED"
    )

    def __init__(
        self,
        action,
        protocol="ANY",
        source_ip="ANY",
        destination_ip="ANY",
        source_port=None,
        destination_port=None,
        connection_state="ANY"
    ):

        if not isinstance(action, str):
            raise ValueError("Action must be a string")

        if not isinstance(protocol, str):
            raise ValueError("Protocol must be a string")

        if not isinstance(connection_state, str):
            raise ValueError("Connection state must be a string")

        action = action.upper()
        protocol = protocol.upper()
        connection_state = connection_state.upper()

        if action not in self.VALID_ACTIONS:
            raise ValueError("Action must be ALLOW or BLOCK")

        if protocol not in self.VALID_PROTOCOLS:
            raise ValueError("Unsupported protocol")

        if connection_state not in self.VALID_STATES:
            raise ValueError("Invalid connection state")

        if protocol == "ICMP" and (
            source_port is not None or destination_port is not None
        ):
            raise ValueError("ICMP rules cannot use TCP/UDP ports")

        self.action = action
        self.protocol = protocol

        self.source_ip = self._validate_network(source_ip)
        self.destination_ip = self._validate_network(destination_ip)

        self.source_port = self._validate_port(source_port)
        self.destination_port = self._validate_port(destination_port)

        self.connection_state = connection_state

    @staticmethod
    def _validate_network(value):

        if value == "ANY":
            return value

        try:
            return ipaddress.ip_network(value, strict=False)
        except ValueError as error:
            raise ValueError(f"Invalid IP network: {value}") from error

    @staticmethod
    def _validate_port(value):

        if value is None:
            return None

        if not isinstance(value, int) or isinstance(value, bool):
            raise ValueError("Port must be an integer")

        if not 1 <= value <= 65535:
            raise ValueError("Port must be between 1 and 65535")

        return value

    @staticmethod
    def _matches_ip(address, network):

        if network == "ANY":
            return True

        try:
            ip_address = ipaddress.ip_address(address)
        except ValueError:
            return False

        if ip_address.version != network.version:
            return False

        return ip_address in network

    def matches(self, packet):

        if not isinstance(packet, dict):
            return False

        if self.protocol != "ANY":
            if packet.get("protocol", "").upper() != self.protocol:
                return False

        if not self._matches_ip(
            packet.get("source_ip", ""),
            self.source_ip
        ):
            return False

        if not self._matches_ip(
            packet.get("destination_ip", ""),
            self.destination_ip
        ):
            return False

        if self.source_port is not None:
            if packet.get("source_port") != self.source_port:
                return False

        if self.destination_port is not None:
            if packet.get("destination_port") != self.destination_port:
                return False

        if self.connection_state != "ANY":
            if packet.get("connection_state") != self.connection_state:
                return False

        return True

    def __repr__(self):

        return (
            f"FirewallRule("
            f"action={self.action}, "
            f"protocol={self.protocol}, "
            f"source={self.source_ip}, "
            f"destination={self.destination_ip}, "
            f"state={self.connection_state})"
        )
