# PyGuard operating guide

PyGuard is a local IPv4 firewall and incident review tool. Its Python engine
records decisions. Optional Linux nftables rules enforce input policy. The
dashboard reads those records and edits files used at the next startup.

The [HTTP proxy](WAF.md) has its own policy and log. The network commands
below apply to the IPv4 engine. See the [French classroom demo](DEMO-FR.md).

## First session

Use the Ubuntu project directory. Python 3.14.4 on Ubuntu 26.04 under WSL2
was verified. Use an ordinary user with access to a systemd user manager.
The installer expects Python with venv and pip. The isolated kernel tests
also need nftables, iproute2, util-linux and unprivileged namespaces.
Capture uses Scapy and a packet filter backend such as libpcap.

```bash
cd /path/to/PyGuard
source .venv/bin/activate
python main.py policy validate
python main.py policy preview
python main.py stats
systemctl --user is-active pyguard-dashboard.service pyguard-maintenance.timer
```

For a new checkout, run the [installation procedure](OPERATIONS.md#wsl-deployment)
before activating the environment. The installer creates the virtual environment
and checks dependencies. Keep the install path stable. Moving it requires
regenerating the units. Never launch a second server on the same port.

## Investigate an event

1. Visit [Overview](http://127.0.0.1:8765/). Compare **Updated** with **Last event**.
   The first marks a successful refresh. The second marks a recorded event.
2. Filter the most recent 250 events by decision or search for an address.
   The graph uses 24 hourly buckets. The totals include the entire database.
   **Export CSV** includes all recorded events, even with a filter selected.
3. Read the decision reason. A policy block differs from a temporary source block.
   Counts include simulations. They do not prove that Linux dropped a packet.
4. Generate a correlation report. Save findings only when you want persistent cases.

```bash
python main.py events --limit 10
python main.py correlate --window 300 --limit 1000
python main.py incidents create --window 300 --limit 1000
python main.py incidents list
```

The create command can update existing active cases. Review the source, severity
and change history under **Incidents > Review**. Assign an analyst and set
INVESTIGATING, then RESOLVED or CLOSED after review. Reopen the dialog if a
conflict is reported. For CLI details use `python main.py incidents show ID`.
Replace ID with a listed number. Optional reputation checks are described in
[the enrichment guide](OPERATIONS.md#check-the-ip-reputation-of-an-incident).
Protect the API key. An external lookup shares the selected public address.

## Change a policy

Use **Firewall rules** to add, edit, reorder or remove rules. Narrow exceptions
belong above general rules. The first match wins. Use ANY for unrestricted
addresses, IPv4 CIDR for ranges, and blank ports for all ports. Specify TCP or
UDP when using ports. The kernel compiler accepts ANY, NEW and ESTABLISHED
connection states. Preview before restarting any capture process.

```bash
python main.py policy backup
python main.py rules list
python main.py policy analyze
python main.py policy validate
python main.py policy preview
```

Check the printed result as some CLI errors are printed without a failing exit
code. A clean analysis only covers duplicate, shadowed and broad rules.
Restore a selected snapshot with `python main.py policy restore FILENAME.json`.
Do not edit from two clients concurrently. CLI and web saves can race.

## Observe and enforce

List interfaces with `ip -brief link`. Capture requires appropriate Linux
privileges and authorization for that traffic. Use a controlled lab. In an
authorized capture environment, replace INTERFACE in
`python live_capture.py --interface INTERFACE`. Ctrl+C requests shutdown.

Monitoring is the default. The optional --enforce mode requires root, nftables
and a dedicated inet pyguard table. An existing table stops startup. The default
configuration can block new remote administration sessions. Have console access
and a recovery plan. Never run a privileged service from an untrusted writable
project. The dashboard runs unprivileged and cannot enable enforcement.

The capture filter changes observation only. Scapy can see outgoing traffic,
whereas kernel policy targets incoming IPv4 on the selected Linux interface.
WSL does not control the entire Windows network. Python tracks simplified
TCP and UDP states. Linux uses kernel connection tracking. The decisions can
differ. Use the isolated test for demonstrations instead of enabling enforcement.

## Administration

| Setting in config/settings.json | Default | Purpose |
| --- | ---: | --- |
| dashboard_port | 8765 | Local HTTP port |
| log_bytes / log_archives | 1048576 / 5 | Dashboard log rotation |
| backup_slots | 7 | Daily calendar slots for SQLite snapshots |
| window_seconds | 10 | Sliding detection window |
| port_scan_threshold | 10 | Distinct destination ports per source |
| connection_threshold | 20 | Attempts per source |
| block_duration | 300 | Temporary block duration in seconds |

Restart affected processes after editing settings. The user manager runs the
dashboard and timer while Ubuntu is active. A persistent timer can catch up
after an inactive period. Inspect the current schedule and logs with

```bash
systemctl --user list-timers pyguard-maintenance.timer
systemctl --user status pyguard-dashboard.service
tail -n 30 data/dashboard.log
journalctl --user -u pyguard-maintenance.service -n 20
```

| Symptom | Check |
| --- | --- |
| Connection refused | Check service status, configured port and whether Ubuntu is running. |
| Stale chart | Check Last event, capture interface and configured database path. |
| Startup fails | Inspect the journal, settings ranges, policy validation and port conflicts. |
| Disk use grows | Check data/, config/backups/ and transcripts. Event rows are never automatically pruned. |
| Snapshot check fails | Preserve the current files and last good snapshot. Check free space and permissions. |

## Recovery drill

Policy snapshots and event backups are separate. For database recovery, stop
all writers including capture, dashboard and maintenance. Preserve the current
database and any WAL, SHM or journal sidecars together. Select a verified copy
by modification time, not by slot number. Test a copy in an isolated folder
before switching paths. Check SQLite quick_check, foreign_key_check and record
counts. Resume writers only after confirming that the right records are present.
Keep a protected copy off the WSL disk. Same-disk snapshots cannot recover a
lost Linux distribution.

## Five-minute demo

Open [the walkthrough](PRESENTATION.html) locally. Show the Overview, compare
the event and refresh times, then inspect one case without saving changes.
Show the ordered rules and CLI preview. Run
`python -B -m unittest tests.test_workflow -v` for a reversible demonstration
from synthetic traffic through the verified backup. Finish with the
[performance report](VERIFICATION.md). No real IP lookup or live capture is required.
