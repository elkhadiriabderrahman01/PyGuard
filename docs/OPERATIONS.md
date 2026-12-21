# PyGuard

## Firewall behavior

Live capture monitors only unless you explicitly pass `--enforce`.
Review the configuration first with `python main.py policy validate` and
`python main.py policy preview`. Neither command installs firewall rules.

**Enforcement changes connectivity.** PyGuard applies its nftables input
chain only to incoming IPv4 on the selected interface. Other interfaces
and IPv6 pass through PyGuard. Temporary source blocks take priority,
followed by the JSON rules in order. Unmatched established and related
traffic is accepted. Other unmatched traffic is dropped by default, just
as new unmatched traffic is blocked by the Python engine.

The supplied policy allows new TCP connections to ports 80 and 443.
Allow required services, including SSH if needed, before enabling enforcement.
The capture filter limits what Scapy observes, not what nftables enforces.
PyGuard removes its dedicated table on normal shutdown.

## Check the IP reputation of an incident

From the project directory with your virtual environment active:

```bash
python main.py incidents list
python main.py incidents enrich 1
```

Replace `1` with the incident ID. Enrichment is opt-in. It reuses a fresh SQLite cache entry or sends only the incident's public, unicast source IP (and the lookup window) to AbuseIPDB. Public lookups use the existing `ABUSEIPDB_API_KEY` configuration. Non-public and invalid addresses are skipped without using the provider. The command displays reputation scores and report counts; it does not change incident severity, incident status, or firewall rules.

Run the isolated tests without a real API key or connection:

```bash
python -B -m unittest discover -s tests -p test_incident_enrichment.py
```

## Test the project

From the project root with the virtual environment active, run
`python -B -m unittest discover -v`. These tests use temporary databases,
synthetic packets, and mocks for capture, firewall commands and AbuseIPDB.

For a separate Linux kernel check, run `python -B -m tests.nft_isolated`.
It requires `unshare`, `ip`, `nft`, and support for unprivileged user and
network namespaces. It creates a disposable network containing only loopback.
No sudo, Internet connection or live capture is needed. If isolation fails,
the test stops without applying rules to the host.

## Local recovery

Run `python main.py policy backup` to save the current JSON configuration.
Use `ls config/backups` to see snapshots. Run
`python main.py policy restore FILENAME.json` with just the filename.
Restore checks that the rules compile before replacing the configuration.
Both restore and rules add save the previous configuration first. Snapshots
stay local and are ignored by Git. Changes take effect on the next startup.
A failed live startup returns a nonzero exit code.

## Local web dashboard

Run `.venv/bin/python dashboard.py` and open http://127.0.0.1:8765.
Use Ctrl+C to stop the foreground server. Only use on a trusted single-user
computer. There is no login. Do not expose the port or forward it externally.

The dashboard reads the existing PyGuard database every five seconds.
Launch capture separately if needed. The chart groups logged decisions
by hour, including simulations. CSV export includes all events.
Review incidents to change status, severity or assignment. Rule edits
create local backups and apply at the next firewall start. Avoid concurrent
CLI writes. The dashboard never applies nftables or contacts AbuseIPDB.

## WSL deployment

Use a normal Ubuntu account with user systemd, Python 3.11+ and venv.
Keep the project in a stable Linux path without spaces. Run from the project root.

```bash
bash install.sh
systemctl --user enable --now pyguard-dashboard.service pyguard-maintenance.timer
systemctl --user status pyguard-dashboard.service pyguard-maintenance.timer
```

Stop any manually started dashboard before starting the service. The dashboard
runs on loopback while your Ubuntu user manager is running. It does not start WSL
at Windows boot. Packet capture and kernel enforcement remain manual.

Edit config/settings.json for the port, detection thresholds, blocking duration,
log size, archives and daily backup slots. Restart the affected processes after
changes. Rules stay in config/rules.json. The service rotates data/dashboard.log
at 1 MiB with five archives by default. Command transcripts are separate.

Maintenance checks SQLite and foreign keys, verifies a private online backup
before replacing the daily slot, then runs PRAGMA optimize. Seven slots by
default rotate by calendar day. No event rows are purged. These local snapshots
in data/snapshots are on the same disk and contain sensitive event data.

```bash
systemctl --user start pyguard-maintenance.service
journalctl --user -u pyguard-maintenance.service -n 20
systemctl --user restart pyguard-dashboard.service
systemctl --user disable --now pyguard-dashboard.service pyguard-maintenance.timer
```

## WAF operations

The [WAF guide](WAF.md) covers ports, policy backups and service restarts.
The dashboard and maintenance units do not start the proxy or demo.
Network policy restoration leaves the WAF policy unchanged.

## Project walkthrough

- [Operating guide and five-minute demo](GUIDE.md)
- [Benchmark method, results and limits](VERIFICATION.md)
- [Seven-slide presentation](PRESENTATION.html) runs locally in a browser.
  Keep all three SVG files beside the HTML file. Use the arrow keys to navigate.

![Observation and enforcement paths](traffic.svg)

![Incident and backup workflow](review.svg)
