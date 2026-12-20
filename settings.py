"""Validated settings shared by PyGuard entry points."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATABASE = ROOT / 'data' / 'pyguard.db'
RULES = ROOT / 'config' / 'rules.json'
LIMITS = dict(dashboard_port=(1024, 65535), log_bytes=(1024, 100_000_000),
              log_archives=(1, 50), backup_slots=(1, 90),
              block_duration=(1, 86400), window_seconds=(1, 3600),
              port_scan_threshold=(1, 65535), connection_threshold=(1, 1000000))


def load(path=ROOT / 'config' / 'settings.json'):
    config = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(config, dict) or config.keys() != LIMITS.keys():
        raise ValueError('Check setting names in config/settings.json')
    for name, (low, high) in LIMITS.items():
        value = config[name]
        if type(value) is not int or not low <= value <= high:
            raise ValueError(f'{name} must be an integer between {low} and {high}')
    return config


CONFIG = load()
ENGINE_OPTIONS = {k: CONFIG[k] for k in (
    'block_duration', 'window_seconds', 'port_scan_threshold', 'connection_threshold')}
