
import ipaddress


class PolicyAnalyzer:
    """
    Analyze firewall policies for duplicates, shadowed rules,
    and overly broad configurations.

    Analysis is conservative: findings are warnings, not proof
    that a policy is exploitable.
    """

    def __init__(self, rules):
        self.rules = rules

    @staticmethod
    def _network(value):
        if value == "ANY" or value is None:
            return None

        return ipaddress.ip_network(value, strict=False)

    @staticmethod
    def _field_covers(previous, current):
        """
        Determine whether a previous rule field covers
        the corresponding field of a later rule.
        """

        if previous == "ANY" or previous is None:
            return True

        if current == "ANY" or current is None:
            return False

        return previous == current

    @classmethod
    def _network_covers(cls, previous, current):
        previous_network = cls._network(previous)
        current_network = cls._network(current)

        if previous_network is None:
            return True

        if current_network is None:
            return False

        if previous_network.version != current_network.version:
            return False

        return current_network.subnet_of(previous_network)

    @staticmethod
    def _port_covers(previous, current):
        if previous is None:
            return True

        if current is None:
            return False

        return previous == current

    @classmethod
    def _rule_covers(cls, previous, current):
        """
        Check whether every packet matching current also
        matches previous, based on supported rule fields.
        """

        protocol_covers = (
            previous.protocol == "ANY"
            or previous.protocol == current.protocol
        )

        state_covers = (
            previous.connection_state == "ANY"
            or previous.connection_state == current.connection_state
        )

        return all([
            protocol_covers,
            state_covers,
            cls._network_covers(
                previous.source_ip,
                current.source_ip
            ),
            cls._network_covers(
                previous.destination_ip,
                current.destination_ip
            ),
            cls._port_covers(
                previous.source_port,
                current.source_port
            ),
            cls._port_covers(
                previous.destination_port,
                current.destination_port
            )
        ])

    @staticmethod
    def _normalize(rule):
        return (
            rule.action,
            rule.protocol,
            str(rule.source_ip),
            str(rule.destination_ip),
            rule.source_port,
            rule.destination_port,
            rule.connection_state
        )

    def find_duplicates(self):
        findings = []
        seen = {}

        for index, rule in enumerate(self.rules, start=1):
            signature = self._normalize(rule)

            if signature in seen:
                findings.append({
                    "type": "DUPLICATE_RULE",
                    "severity": "LOW",
                    "rule": index,
                    "duplicate_of": seen[signature],
                    "description": (
                        f"Rule #{index} duplicates "
                        f"rule #{seen[signature]}."
                    )
                })
            else:
                seen[signature] = index

        return findings

    def find_shadowed_rules(self):
        findings = []

        for current_index, current_rule in enumerate(self.rules):
            for previous_index in range(current_index):
                previous_rule = self.rules[previous_index]

                if self._rule_covers(
                    previous_rule,
                    current_rule
                ):
                    findings.append({
                        "type": "SHADOWED_RULE",
                        "severity": "HIGH",
                        "rule": current_index + 1,
                        "shadowed_by": previous_index + 1,
                        "description": (
                            f"Rule #{current_index + 1} may never "
                            f"be reached because rule "
                            f"#{previous_index + 1} matches "
                            "the same traffic first."
                        )
                    })
                    break

        return findings

    def find_broad_rules(self):
        findings = []

        for index, rule in enumerate(self.rules, start=1):
            is_broad = (
                rule.protocol == "ANY"
                and str(rule.source_ip) == "ANY"
                and str(rule.destination_ip) == "ANY"
                and rule.source_port is None
                and rule.destination_port is None
                and rule.connection_state == "ANY"
            )

            if is_broad:
                severity = (
                    "HIGH" if rule.action == "ALLOW" else "INFO"
                )

                findings.append({
                    "type": "BROAD_RULE",
                    "severity": severity,
                    "rule": index,
                    "description": (
                        f"Rule #{index} matches all traffic "
                        f"and applies action {rule.action}."
                    )
                })

        return findings

    def analyze(self):
        findings = []

        findings.extend(self.find_duplicates())
        findings.extend(self.find_shadowed_rules())
        findings.extend(self.find_broad_rules())

        severity_order = {
            "HIGH": 0,
            "MEDIUM": 1,
            "LOW": 2,
            "INFO": 3
        }

        findings.sort(
            key=lambda item: severity_order.get(
                item["severity"], 4
            )
        )

        return {
            "total_rules": len(self.rules),
            "total_findings": len(findings),
            "findings": findings
        }
