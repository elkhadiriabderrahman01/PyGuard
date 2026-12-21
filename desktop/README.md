# PyGuard Desktop

Native Windows client for the PyGuard dashboard in WSL Ubuntu. The desktop
window uses PySide6 widgets and connects to http://127.0.0.1:8765. It does
not embed a browser or require Windows administrator privileges.

## Local demo

For a self-contained run, follow the [Windows quick start](../README.md#try-pyguard-desktop-on-windows).
The demo uses a separate API on port 18765. The instructions below describe
the persistent WSL backend on port 8765.

## Source layout

The desktop directory in the PyGuard repository is the source of truth.
Copy its contents, including assets, to the Windows src directory beside
the Windows virtual environment. Only copy from a trusted project folder.
Keep the WSL Python environment separate.

With the dashboard running, the Windows PowerShell commands for this setup are:

```powershell
Set-Location "$env:LOCALAPPDATA\PyGuardDesktop"
.\.venv\Scripts\pythonw.exe .\src\PyGuard.pyw
```

Use python.exe instead of pythonw.exe for diagnostic console output.
The pinned Windows dependencies are listed in requirements.txt in this folder.
To regenerate the Windows icon from the SVG artwork, run make_icon.py with
that Windows interpreter. Include the assets directory when distributing
the app.

## Working with the console

- Overview refreshes every five seconds. The 24-hour network chart uses server
  totals. The seven-day network chart uses the most recent 250 events.
- Network rules are ordered. Edits save the policy for the next load.
  The app does not change Windows Defender Firewall or enable Linux enforcement.
- Web firewall shows up to 250 logged HTTP requests. Edit policy saves
  settings for the next WAF start. The proxy and demo run separately.
- Incidents shows the recorded history and supports status, severity and
  analyst changes. The API supports replacing an existing analyst, not clearing it.
- Event log filters recent network entries. Export all CSV writes the complete
  network event log, including private addresses, to the selected file.

Connection status describes API availability only. A reachable dashboard does
not establish that packet capture, nftables or the HTTP proxy is running.
The client accepts edits only while the corresponding API is reachable.
A timeout during a save is ambiguous. Refresh before retrying. The dashboard
has no authentication. Use a trusted local Windows account and keep its port private.
