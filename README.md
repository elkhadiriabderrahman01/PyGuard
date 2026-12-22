# ![PyGuard — Network and web application firewall](docs/branding/pyguard-banner.svg)

[![PyGuard tests on main](https://github.com/elkhadiriabderrahman01/PyGuard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/elkhadiriabderrahman01/PyGuard/actions/workflows/ci.yml)
[![Python 3.11 or later](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](#verification)
[![MIT license](https://img.shields.io/badge/License-MIT-16835D)](LICENSE)

**PyGuard** is a Python firewall with a stateful IPv4 engine for Linux and a
local HTTP web application firewall (WAF). Use the Windows desktop app or
the FastAPI dashboard to inspect rules, trace blocked connections and review incidents.

**[Windows quick start](#try-pyguard-desktop-on-windows)** · **[Ubuntu setup](#run-the-backend-on-ubuntu)** · **[Screenshots](#pyguard-desktop-and-web-application-firewall)** · **[Tests](#verification)** · **[Français](LISEZ_MOI.txt)**

### Desktop walkthrough

Follow the rule blocking TCP port 23, open an incident for repeated blocks,
then filter the WAF log for HTTP 403. This 18-second loop uses simulated
network events and real HTTP requests on the local machine.

[![PyGuard Desktop walkthrough from network rules to incident review and an HTTP 403 filter](docs/screenshots/pyguard-demo.gif)](docs/screenshots/pyguard-demo.gif)

## Try PyGuard Desktop on Windows

Use Python 3.11 or later. From PowerShell, clone the project and enter its folder.
If you already have a copy, start with the virtual environment commands.

```powershell
git clone https://github.com/elkhadiriabderrahman01/PyGuard.git
cd PyGuard
```

Install the desktop dependencies, check the local services and open the app.

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-demo.txt
.\.venv\Scripts\python.exe demonstration.py --check
.\.venv\Scripts\python.exe demonstration.py
```

The demo runs the IPv4 engine on eight synthetic packets and sends four real
HTTP requests through a loopback-only proxy. Expect six network blocks,
one incident and two HTTP blocks. While the app is open, visit
[the protected site](http://127.0.0.1:18888/) to see new requests in **Web firewall**.

The demo uses temporary policies and logs on local ports 18765, 18888 and
19000. Closing the app stops its servers. No WSL setup, traffic capture or
system firewall changes are required. For a persistent backend, follow the
[Windows and Ubuntu guide](docs/DESKTOP-FR.md).

## PyGuard Desktop and web application firewall

Select any screenshot to open it at full size.

| Network overview | Web application firewall |
| :---: | :---: |
| [![Network overview with eight decisions, six blocks and one incident](docs/screenshots/desktop-overview.png)](docs/screenshots/desktop-overview.png) | [![WAF policy and four requests with 200, 403 and 405 responses](docs/screenshots/desktop-waf.png)](docs/screenshots/desktop-waf.png) |
| Six of eight simulated connections were blocked. Repeated blocks triggered one incident. | The proxy allowed two requests, denied `GET /private` (403) and rejected `DELETE /` (405). |
| **Network rules** | **Incident review** |
| [![Seven ordered TCP rules with the third rule blocking port 23 selected](docs/screenshots/desktop-rules.png)](docs/screenshots/desktop-rules.png) | [![Incident 1 with six blocks from a fictitious source, history, severity and status](docs/screenshots/desktop-incident.png)](docs/screenshots/desktop-incident.png) |
| Rule 3 explicitly blocks port 23. Port 22 has no matching rule and falls back to the default block. | The incident groups six blocks from the same source. Review its history, assign an analyst or change its status. |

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

### HTTP inspection

![Local HTTP proxy and decision log](docs/waf.svg)

The WAF applies rate, method, path and size limits. It checks supported request
fields for suspicious patterns. It runs independently of packet capture.
Only HTTP requests sent through the proxy are inspected.

## Run the backend on Ubuntu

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

### Run the protected demo

After installing dependencies above, start each service in a separate terminal
at the project root. Skip any service already listening for PyGuard.

1. Start the local site with `.venv/bin/python -m waf.demo` on port 9000.
2. Start the proxy with `.venv/bin/python -m waf` on port 8888.
3. Visit [the protected site](http://127.0.0.1:8888/). Choose **Tester /private**.
   With the default policy you should see HTTP 403. Check **Web Application
   Firewall** in the dashboard for a blocked GET with reason `path_denied`.

Port 9000 reaches the demo directly. Keep all services local. See the
[WAF guide](docs/WAF.md) for saved policy changes, limits and shutdown.

## Verification

The [local verification record](docs/VERIFICATION.md) covers **64 tests** across
two suites. Run each command from the project root after installing the
dependencies for that platform.

| Suite | Tests | Command |
| --- | ---: | --- |
| [Ubuntu backend and WAF](#run-the-backend-on-ubuntu) | 55 | `.venv/bin/python -B -m unittest discover -v` |
| [Windows desktop](#try-pyguard-desktop-on-windows) | 9 | `.\.venv\Scripts\python.exe -B desktop/check_desktop.py -v` |

[GitHub Actions](https://github.com/elkhadiriabderrahman01/PyGuard/actions/workflows/ci.yml)
runs both suites and the local demo check on pushes to `main` and on pull
requests. The Ubuntu job also checks JavaScript syntax.

For the optional Linux checks, activate the Ubuntu virtual environment first.

```bash
python -B -m benchmarks.benchmark
python -B -m tests.nft_isolated
```

The kernel checks require nftables, iproute2 and user namespaces. They use a
temporary loopback-only network. The [benchmark](docs/VERIFICATION.md#benchmark)
measures Python processing with and without SQLite logging.

## Guides

- **Desktop and WSL** · [Windows app](desktop/README.md) · [Setup and recovery](docs/OPERATIONS.md)
- **Network and web** · [Operating guide](docs/GUIDE.md) · [WAF setup and policy](docs/WAF.md)
- **Project materials** · [Test results](docs/VERIFICATION.md) · [Offline presentation](docs/PRESENTATION.html)
- **En français** · [Démarrage rapide](LISEZ_MOI.txt) · [Guide Windows et WSL](docs/DESKTOP-FR.md) · [Démonstration Web](docs/DEMO-FR.md)

## Repository map

| Path | Purpose |
| --- | --- |
| `desktop/` | Native PySide6 app, policy editors, incident review and UI tests |
| `demonstration.py` | Isolated desktop demo and HTTP verification |
| `firewall/` | Rules, connection tracking, packet capture and nftables integration |
| `security/` | Detection, temporary blocks and optional AbuseIPDB lookups |
| `audit/` | Event logging, correlation and incident history |
| `config/` | Initial rules and runtime settings |
| `waf/` | HTTP proxy, policy, request checks, audit log, API and demo server |
| `web/` | Dashboard assets and the French demo under `web/demo/` |
| `tests/` | Unit, workflow and isolated kernel checks |
| `benchmarks/` | Reproducible synthetic workloads |
| `docs/` | Guides, architecture diagrams, verification record and offline presentation |
| `data/` | Local databases, snapshots and logs excluded from Git |

The CLI starts in `main.py`. Live observation uses `live_capture.py`.
The web API lives in `dashboard.py`. The installer and service entry points
stay at the repository root. To view the presentation, open
`docs/PRESENTATION.html` locally with all three SVG files in the same directory.
