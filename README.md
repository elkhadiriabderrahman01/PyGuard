# PyGuard

A Python firewall and incident dashboard for Linux and WSL2. PyGuard evaluates
IPv4 packets against ordered rules, records decisions in SQLite, and lets an
investigator trace repeated blocks from the event log to a case and its history.

**[Operating guide](docs/GUIDE.md)** · **[Setup and recovery](docs/OPERATIONS.md)** · **[Test results](docs/VERIFICATION.md)** · **[Presentation](docs/PRESENTATION.html)**

## Dashboard preview

| Dark mode | Light mode |
| :---: | :---: |
| [![PyGuard network overview in dark mode](docs/screenshots/dashboard-dark.png)](docs/screenshots/dashboard-dark.png) | [![PyGuard network overview in light mode](docs/screenshots/dashboard-light.png)](docs/screenshots/dashboard-light.png) |

Select either screenshot to enlarge it. Both views show the same recorded
activity with sensitive event details hidden. Use **Customize** to rearrange,
resize or hide panels. Your browser saves the layout and theme.

## How it works

![Scapy observation and optional Linux filtering](docs/traffic.svg)

- **Observe** TCP, UDP and ICMP with Scapy. Track bidirectional flows and flag
  bursts of connection attempts or unusual numbers of destination ports.
- **Investigate** recent decisions in a FastAPI dashboard. Search events, review
  incident history, assign cases, and export the event log as CSV.
- **Manage policy** with ordered rules, conflict analysis, automatic configuration
  backups and an nftables preview. The first matching rule wins.

Monitoring is the default. A logged BLOCK is a decision by the Python engine.
Kernel filtering requires explicit enforcement. The example policy permits new
TCP connections to ports 80 and 443 and can block new SSH connections.

## Try it locally

From the repository root on Ubuntu with Python 3.11+ and venv installed, run
the offline demonstration after installing dependencies. No root privileges,
capture device or API key are needed for the demo.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python main.py policy preview
python -B -m unittest tests.test_workflow -v
```

The workflow test uses a temporary database. It checks six decisions, one case,
a status change, CSV export and a verified snapshot. It leaves no demo rows
in the dashboard.

### Launch the dashboard

On a fresh checkout, initialize the local event and incident tables first.
Skip the foreground server if the systemd dashboard is already running.

```bash
python main.py stats
python main.py incidents list
python dashboard.py
```

Open [127.0.0.1:8765](http://127.0.0.1:8765/). The dashboard refreshes every
five seconds. It has no login. Keep it on a trusted single-user computer and
do not expose the port. For a managed install, follow the
[systemd instructions](docs/OPERATIONS.md#wsl-deployment).

![How events become cases and verified backups](docs/review.svg)

## Verification

```bash
python -B -m unittest discover
python -B -m benchmarks.benchmark
```

For separate Linux kernel checks, run `python -B -m tests.nft_isolated` with
nftables, iproute2 and user namespaces available. It creates a temporary
loopback-only network. See [measurements and limitations](docs/VERIFICATION.md)
for the difference between engine throughput and persistent logging.

## Repository map

| Path | Purpose |
| --- | --- |
| `firewall/` | Rules, connection tracking, packet capture and nftables integration |
| `security/` | Detection, temporary blocks and optional AbuseIPDB lookups |
| `audit/` | Event logging, correlation and incident history |
| `config/` | Initial rules and runtime settings |
| `web/` | Dashboard HTML and JavaScript |
| `tests/` | Unit, workflow and isolated kernel checks |
| `benchmarks/` | Reproducible synthetic workloads |
| `docs/` | Guides, architecture diagrams, verification record and offline presentation |
| `data/` | Local databases, snapshots and logs excluded from Git |

The CLI starts in `main.py`. Live observation uses `live_capture.py`.
The web API lives in `dashboard.py`. The installer and service entry points
stay at the repository root. To view the presentation, open
`docs/PRESENTATION.html` locally with both SVG files in the same directory.
