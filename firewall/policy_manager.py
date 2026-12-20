
import json
import os
import tempfile
from uuid import uuid4
from datetime import datetime, timezone
from pathlib import Path

from firewall.rules import FirewallRule
from firewall.policy_compiler import NftablesPolicyCompiler


class PolicyManager:
    """Manage and validate PyGuard firewall policies."""

    def __init__(self, config_path):
        self.config_path = Path(config_path)
        self.compiler = NftablesPolicyCompiler()

    def load_configuration(self):
        if not self.config_path.exists():
            raise FileNotFoundError(
                f"Configuration file not found: {self.config_path}"
            )

        try:
            with self.config_path.open("r", encoding="utf-8") as file:
                configuration = json.load(file)
        except json.JSONDecodeError as error:
            raise ValueError(
                f"Invalid JSON configuration: {error}"
            ) from error

        if not isinstance(configuration, dict):
            raise ValueError("Configuration must be a JSON object.")

        rules = configuration.get("rules")

        if not isinstance(rules, list):
            raise ValueError(
                "Configuration must contain a rules list."
            )

        return configuration

    @staticmethod
    def create_rule(rule_data):
        if not isinstance(rule_data, dict):
            raise ValueError("Each firewall rule must be an object.")

        try:
            return FirewallRule(
                action=rule_data["action"],
                protocol=rule_data.get("protocol", "ANY"),
                source_ip=rule_data.get("source_ip", "ANY"),
                destination_ip=rule_data.get("destination_ip", "ANY"),
                source_port=rule_data.get("source_port"),
                destination_port=rule_data.get("destination_port"),
                connection_state=rule_data.get(
                    "connection_state", "ANY"
                )
            )
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError(
                f"Invalid firewall rule: {error}"
            ) from error

    def load_rules(self):
        configuration = self.load_configuration()
        return [
            self.create_rule(rule_data)
            for rule_data in configuration["rules"]
        ]

    def validate(self):
        rules = self.load_rules()

        # Compile every rule to verify nftables compatibility.
        compiled_rules = self.compiler.compile_rules(rules)

        return {
            "valid": True,
            "rule_count": len(rules),
            "compiled_count": len(compiled_rules)
        }

    def preview(self):
        rules = self.load_rules()
        return self.compiler.compile_rules(rules)

    def status(self):
        configuration = self.load_configuration()
        rules = configuration["rules"]

        return {
            "configuration": str(self.config_path),
            "total_rules": len(rules),
            "allow_rules": sum(
                1 for rule in rules
                if str(rule.get("action", "")).upper() == "ALLOW"
            ),
            "block_rules": sum(
                1 for rule in rules
                if str(rule.get("action", "")).upper() == "BLOCK"
            )
        }

    @property
    def backup_dir(self):
        return self.config_path.parent / 'backups'

    def backup(self):
        config = self.load_configuration()
        self.backup_dir.mkdir(mode=0o700, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        target = self.backup_dir / f'{stamp}-{uuid4().hex[:8]}.json'
        self._write_atomic(target, config)
        return target

    @staticmethod
    def _write_atomic(target, config):
        with tempfile.NamedTemporaryFile(
            mode='w', encoding='utf-8', dir=target.parent, delete=False
        ) as stream:
            temp = Path(stream.name)
            try:
                json.dump(config, stream, indent=4)
                stream.flush()
                os.fsync(stream.fileno())
                stream.close()
                temp.replace(target)
            finally:
                temp.unlink(missing_ok=True)

    def save(self, config):
        rules = [self.create_rule(item) for item in config['rules']]
        self.compiler.compile_rules(rules)
        previous = self.backup() if self.config_path.exists() else None
        self._write_atomic(self.config_path, config)
        return previous

    def restore(self, name):
        source = self.backup_dir / name
        if (
            source.name != name or source.suffix != '.json'
            or source.is_symlink() or not source.is_file()
        ):
            raise ValueError('Select a JSON filename from config/backups')
        return self.save(PolicyManager(source).load_configuration())
