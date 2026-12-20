
import ipaddress


class NftablesPolicyCompiler:
    """
    Converts PyGuard FirewallRule objects into nftables rules.

    Initial scope:
    - IPv4 only
    - Incoming traffic
    - TCP, UDP, ICMP and ANY
    - Source/destination IP and CIDR
    - Source/destination ports
    - ALLOW and BLOCK actions
    - NEW and ESTABLISHED connection states

    The compiler does not execute commands.
    """

    SUPPORTED_PROTOCOLS = ("ANY", "TCP", "UDP", "ICMP")
    SUPPORTED_STATES = ("ANY", "NEW", "ESTABLISHED")

    def __init__(self):
        self.compiled_count = 0

    @staticmethod
    def _validate_network(network):
        if network == "ANY":
            return None

        try:
            parsed = ipaddress.ip_network(network, strict=False)
        except ValueError as error:
            raise ValueError(
                f"Invalid network in firewall rule: {network}"
            ) from error

        if parsed.version != 4:
            raise ValueError(
                "The current nftables compiler supports IPv4 only."
            )

        return parsed

    @staticmethod
    def _validate_port(port):
        if port is None:
            return None

        if (
            not isinstance(port, int)
            or isinstance(port, bool)
            or not 1 <= port <= 65535
        ):
            raise ValueError("Invalid port in firewall rule")

        return port

    def compile_rule(self, rule):
        """Compile one FirewallRule into an nftables expression."""

        action = rule.action.upper()
        protocol = rule.protocol.upper()
        state = rule.connection_state.upper()

        if action not in ("ALLOW", "BLOCK"):
            raise ValueError("Unsupported firewall action")

        if protocol not in self.SUPPORTED_PROTOCOLS:
            raise ValueError("Unsupported protocol")

        if state not in self.SUPPORTED_STATES:
            raise ValueError(
                f"Connection state {state} cannot yet be "
                "represented safely in nftables."
            )

        source_network = self._validate_network(rule.source_ip)
        destination_network = self._validate_network(
            rule.destination_ip
        )

        source_port = self._validate_port(rule.source_port)
        destination_port = self._validate_port(
            rule.destination_port
        )

        if protocol == "ICMP" and (
            source_port is not None or destination_port is not None
        ):
            raise ValueError("ICMP rules cannot contain ports")

        if protocol == "ANY" and (
            source_port is not None or destination_port is not None
        ):
            raise ValueError(
                "Port filtering requires TCP or UDP protocol."
            )

        expressions = []

        # Source IP/network.
        if source_network is not None:
            expressions.extend([
                "ip",
                "saddr",
                str(source_network)
            ])

        # Destination IP/network.
        if destination_network is not None:
            expressions.extend([
                "ip",
                "daddr",
                str(destination_network)
            ])

        # Protocol.
        if protocol == "TCP":
            expressions.extend(["meta", "l4proto", "tcp"])

        elif protocol == "UDP":
            expressions.extend(["meta", "l4proto", "udp"])

        elif protocol == "ICMP":
            expressions.extend(["meta", "l4proto", "icmp"])

        # Source port.
        if source_port is not None:
            expressions.extend([
                "th",
                "sport",
                str(source_port)
            ])

        # Destination port.
        if destination_port is not None:
            expressions.extend([
                "th",
                "dport",
                str(destination_port)
            ])

        # Connection state.
        if state != "ANY":
            expressions.extend([
                "ct",
                "state",
                state.lower()
            ])

        verdict = "accept" if action == "ALLOW" else "drop"

        self.compiled_count += 1

        return " ".join(expressions + [verdict])

    def compile_rules(self, rules):
        """
        Compile an ordered collection of firewall rules.

        Returns nftables rule statements.
        """

        if not isinstance(rules, (list, tuple)):
            raise TypeError("Rules must be a list or tuple")

        self.compiled_count = 0

        compiled = []

        for index, rule in enumerate(rules, start=1):

            try:
                expression = self.compile_rule(rule)

            except (ValueError, AttributeError) as error:
                raise ValueError(
                    f"Could not compile firewall rule #{index}: {error}"
                ) from error

            compiled.append(
                f"add rule inet pyguard input {expression}"
            )

        return compiled
