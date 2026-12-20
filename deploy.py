"""Install only PyGuard-owned user units. No sudo or service activation."""
from pathlib import Path
import sys
from settings import ROOT, RULES, DATABASE
from firewall.policy_manager import PolicyManager
from audit.event_logger import EventLogger
from audit.incident_manager import IncidentManager


def units(root):
    path = str(root)
    if any(c not in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-' for c in path):
        raise ValueError('Use a simple absolute Linux project path')
    common = f"""WorkingDirectory={path}
UMask=0077
NoNewPrivileges=yes
Environment=PYTHONUNBUFFERED=1
ExecStart={path}/.venv/bin/python -B """
    return {
        'pyguard-dashboard.service': f"""[Unit]
Description=PyGuard local dashboard
[Service]
{common}{path}/serve.py
Restart=on-failure
RestartSec=5
[Install]
WantedBy=default.target
""",
        'pyguard-maintenance.service': f"""[Unit]
Description=PyGuard database checks and backup
[Service]
Type=oneshot
TimeoutStartSec=10min
{common}{path}/maintenance.py
""",
        'pyguard-maintenance.timer': """[Unit]
Description=Daily PyGuard maintenance
[Timer]
OnCalendar=daily
Persistent=true
[Install]
WantedBy=timers.target
"""}


def install(folder, preview=False):
    marker = '# Managed by PyGuard installer\n'
    files = units(ROOT)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    for name in files:
        target = folder / name
        if target.is_symlink() or (target.exists() and not target.read_text().startswith(marker)):
            raise FileExistsError(target)
    if not preview:
        PolicyManager(RULES).validate()
        if not DATABASE.exists():
            EventLogger(DATABASE)
            IncidentManager(DATABASE)
    for name, content in files.items():
        target = folder / name
        target.write_text(marker + content)
        print('Prepared', target)


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--preview':
        install(Path(sys.argv[2]), preview=True)
    elif len(sys.argv) == 1:
        install(Path.home() / '.config/systemd/user')
    else:
        raise SystemExit('Usage: deploy.py [--preview DIRECTORY]')
