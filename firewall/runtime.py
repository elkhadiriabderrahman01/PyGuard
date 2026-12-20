
import json
from pathlib import Path
from datetime import datetime, timezone

from firewall.engine import FirewallEngine
from settings import ENGINE_OPTIONS
from firewall.rules import FirewallRule
from firewall.packet_capture import PacketCapture
from firewall.nftables_backend import NftablesBackend

from audit.event_logger import EventLogger


class PyGuardRuntime:

    def __init__(
        self,
        interface,
        capture_filter="ip",
        database_path=None,
        config_path=None,
        enforcement=False
    ):

        self.interface = interface
        self.capture_filter = capture_filter
        self.enforcement = enforcement

        project_root = Path(__file__).resolve().parent.parent

        self.config_path = (
            Path(config_path)
            if config_path
            else project_root / "config" / "rules.json"
        )

        self.database_path = (
            Path(database_path)
            if database_path
            else project_root / "data" / "pyguard.db"
        )

        self.engine = None
        self.logger = None
        self.capture = None
        self.nftables = None

        self.running = False
        self.started_at = None

        self.statistics = {
            "captured": 0,
            "processed": 0,
            "allowed": 0,
            "blocked": 0,
            "alerts": 0,
            "kernel_blocks": 0,
            "errors": 0
        }

    def load_rules(self):

        if not self.config_path.exists():
            raise FileNotFoundError(
                f"Configuration not found: {self.config_path}"
            )

        with self.config_path.open("r", encoding="utf-8") as file:
            configuration = json.load(file)

        if not isinstance(configuration, dict):
            raise ValueError("Configuration must be a JSON object")

        rules_data = configuration.get("rules")

        if not isinstance(rules_data, list):
            raise ValueError("Configuration must contain a rules list")

        rules = []

        for index, rule_data in enumerate(rules_data, start=1):

            if not isinstance(rule_data, dict):
                raise ValueError(
                    f"Rule #{index} must be a JSON object"
                )

            try:
                rule = FirewallRule(
                    action=rule_data["action"],
                    protocol=rule_data.get("protocol", "ANY"),
                    source_ip=rule_data.get("source_ip", "ANY"),
                    destination_ip=rule_data.get(
                        "destination_ip", "ANY"
                    ),
                    source_port=rule_data.get("source_port"),
                    destination_port=rule_data.get(
                        "destination_port"
                    ),
                    connection_state=rule_data.get(
                        "connection_state", "ANY"
                    )
                )

                rules.append(rule)

            except (KeyError, TypeError, ValueError) as error:
                raise ValueError(
                    f"Invalid firewall rule #{index}: {error}"
                ) from error

        return rules

    def initialize(self):

        if self.engine is not None:
            raise RuntimeError("Runtime is already initialized")

        rules = self.load_rules()

        self.engine = FirewallEngine(
            threat_detection=True,
            auto_block=True,
            **ENGINE_OPTIONS
        )

        for rule in rules:
            self.engine.add_rule(rule)

        self.logger = EventLogger(str(self.database_path))

        self.capture = PacketCapture(
            interface=self.interface,
            packet_callback=self.process_packet,
            capture_filter=self.capture_filter
        )

        if self.enforcement:

            self.nftables = NftablesBackend()

            result = self.nftables.initialize(
                rules=rules,
                interface=self.interface,
                default_policy=self.engine.default_policy
            )

            print(
                f"[INIT] nftables input on {self.interface} (IPv4), "
                f"default {self.engine.default_policy}."
            )
            print(
                f"[INIT] Kernel rules compiled: "
                f"{result['compiled_rules']}"
            )

        else:
            print("[INIT] Monitor-only mode enabled.")

        print("[INIT] Firewall engine initialized.")
        print(f"[INIT] Loaded rules: {len(rules)}")
        print("[INIT] SQLite event logger initialized.")
        print("[INIT] Packet capture initialized.")

    def process_packet(self, packet):

        self.statistics["captured"] += 1

        try:
            result = self.engine.evaluate(packet)

            self.logger.log_event(result)

            self.statistics["processed"] += 1

            if result["action"] == "ALLOW":
                self.statistics["allowed"] += 1

            elif result["action"] == "BLOCK":
                self.statistics["blocked"] += 1

            self.statistics["alerts"] += len(result["alerts"])

            source = packet["source_ip"]
            destination = packet["destination_ip"]

            source_port = packet.get("source_port") or "-"
            destination_port = packet.get("destination_port") or "-"

            print(
                f"[{result['action']}] "
                f"{source}:{source_port} -> "
                f"{destination}:{destination_port} "
                f"| {packet['protocol']} "
                f"| {result['connection_state']} "
                f"| {result['reason']}"
            )

            # Install a timed block once. Repeated packets must not renew it.
            if self.enforcement and result["blocked"] and result["alerts"]:

                try:
                    self.nftables.block_ip(
                        source,
                        duration=self.engine.block_duration
                    )

                    self.statistics["kernel_blocks"] += 1

                    print(
                        f"[KERNEL BLOCK] {source} "
                        f"for {self.engine.block_duration} seconds"
                    )

                except (ValueError, RuntimeError, OSError) as error:
                    self.statistics["errors"] += 1
                    print(f"[ENFORCEMENT ERROR] {error}")

            for alert in result["alerts"]:
                print(
                    f"[ALERT] {alert['threat_type']} "
                    f"| Source: {alert['source_ip']} "
                    f"| {alert['description']}"
                )

        except Exception as error:
            self.statistics["errors"] += 1
            print(f"[PROCESSING ERROR] {error}")

    def start(self):
        self.running = True
        try:
            self._run()
        finally:
            self.stop()

    def _run(self):

        if self.engine is None:
            self.initialize()

        self.started_at = datetime.now(timezone.utc)

        mode = "ENFORCEMENT" if self.enforcement else "MONITOR ONLY"

        print("\n========== PYGUARD RUNTIME ==========")
        print(f"Interface: {self.interface}")
        print(f"Capture filter: {self.capture_filter}")
        print(f"Mode: {mode}")
        print(f"Started at: {self.started_at.isoformat()}")
        print("Status: RUNNING")
        print("Press CTRL+C to stop.\n")

        self.capture.start()

    def stop(self):

        if not self.running:
            return

        self.running = False

        if self.engine is not None:
            self.engine.cleanup_connections()
            self.engine.cleanup_threats()
            self.engine.cleanup_blocks()

        if self.nftables is not None:

            try:
                self.nftables.close()
                print("[SHUTDOWN] PyGuard nftables table removed.")

            except (RuntimeError, OSError) as error:
                print(f"[SHUTDOWN WARNING] {error}")

        print("\n========== PYGUARD SHUTDOWN ==========")

        for name, value in self.statistics.items():
            print(f"{name.replace('_', ' ').title()}: {value}")

        if self.started_at is not None:

            duration = (
                datetime.now(timezone.utc) - self.started_at
            ).total_seconds()

            print(f"Runtime duration: {duration:.2f} seconds")

        print("[SHUTDOWN] Cleanup completed.")
