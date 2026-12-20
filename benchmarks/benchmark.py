"""Offline PyGuard microbenchmarks. Run from the project root."""
import platform
import statistics
import tempfile
import time
from pathlib import Path

from audit.event_logger import EventLogger
from firewall.engine import FirewallEngine
from firewall.rules import FirewallRule
from tests.packets import packet

ROUNDS = 5


def trial(count, persist, path):
    engine = FirewallEngine()
    for port in (80, 443):
        engine.add_rule(FirewallRule('ALLOW', 'TCP', destination_port=port))
    logger = EventLogger(path) if persist else None
    # Interleave 256 synthetic clients, keeping each below the alert threshold.
    workload = []
    for i in range(count):
        item = packet((80, 443, 22, 8080)[i % 4], source_port=10000 + i)
        item['source_ip'] = f'198.18.0.{i % 256}'
        workload.append((item, i / 256))
    allowed = 0
    start = time.perf_counter()
    for item, stamp in workload:
        result = engine.evaluate(item, timestamp=stamp)
        allowed += result['action'] == 'ALLOW'
        if logger:
            logger.log_event(result)
    elapsed = time.perf_counter() - start
    if allowed != count // 2 or (logger and logger.get_statistics()['total_events'] != count):
        raise RuntimeError('Unexpected decision or event count')
    return count / elapsed


def main():
    print(platform.system(), platform.release(), 'Python', platform.python_version())
    with tempfile.TemporaryDirectory() as tmp:
        for persist, count in [(False, 20000), (True, 200)]:
            label = 'Engine + SQLite' if persist else 'Engine only'
            trial(40, persist, Path(tmp) / 'warmup.db')
            rates = [trial(count, persist, Path(tmp) / f'{persist}-{i}.db')
                     for i in range(ROUNDS)]
            print(label, count, 'events per trial, rates (events/s):',
                  ', '.join(f'{rate:.1f}' for rate in rates))
            print('Median', round(statistics.median(rates), 1), 'events/s')


if __name__ == '__main__':
    main()
