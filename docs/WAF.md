# PyGuard web application firewall

The WAF is an HTTP reverse proxy for a local teaching site. Only requests sent
to the proxy pass through its checks. The IPv4 firewall runs independently.

![HTTP request, decision and log paths](waf.svg)

## Start from a fresh checkout

Use Ubuntu or WSL2 with Python 3.11 or newer and the venv module. Run from the
project root as an ordinary user. No packet capture, root access or API key
is required. Skip installation if the project environment is already ready.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python main.py stats
.venv/bin/python main.py incidents list
```

Check existing listeners with `ss -lnt`. Start each missing component in its
own terminal from the same project root. Leave each foreground command running.

| Order | Command | Local address | Role |
| --- | --- | --- | --- |
| 1 | `.venv/bin/python -m waf.demo` | http://127.0.0.1:9000/ | Original demo site |
| 2 | `.venv/bin/python -m waf` | http://127.0.0.1:8888/ | HTTP inspection and forwarding |
| 3 | `.venv/bin/python dashboard.py` | http://127.0.0.1:8765/ | Administration and event review |

If the dashboard is already managed by systemd, skip command 3. After updating
the backend, use `systemctl --user restart pyguard-dashboard` and reload the page.
The existing installer manages the dashboard and maintenance only.

## Verify the request path

Open the [protected site](http://127.0.0.1:8888/) and choose **Tester /private**.
The default policy returns HTTP 403. Open **Web Application Firewall** in the
[dashboard](http://127.0.0.1:8765/) and look for a BLOCK with reason
`path_denied`. The dashboard refreshes every five seconds.

For a terminal comparison, use the harmless demonstration route only.

```bash
curl --noproxy '*' -i http://127.0.0.1:9000/private
curl --noproxy '*' -i http://127.0.0.1:8888/private
```

The direct request returns HTTP 200 with fictional content. The proxy refuses
the second request before forwarding. Local programs can contact port 9000
directly, so this setup is unsuitable for protecting confidential material.

## Configure the policy

The proxy loads [waf/policy.json](../waf/policy.json) once at startup.
The dashboard shows the saved values. They may differ from the running process.

| Setting | Default | Meaning |
| --- | --- | --- |
| allowed_methods | GET, HEAD, POST | Other methods receive 405 and an Allow header |
| blocked_paths | /admin, /private | Case-insensitive path and descendants. /privately remains distinct |
| request_limit | 60 | Maximum admitted to inspection per socket peer in the rolling window |
| window_seconds | 60 | Count recent requests, including rejected requests |
| block_seconds | 120 | The next excess request starts a temporary block. Retries do not extend it |
| max_body_bytes | 1048576 | Request body limit. Larger bodies receive 413 |
| max_target_bytes | 4096 | Path and query limit in bytes |
| max_header_bytes | 16384 | Header budget in bytes |
| max_response_bytes | 4194304 | Maximum buffered upstream response in bytes |
| timeout_seconds | 5 | Incoming body deadline and upstream socket timeout |
| listen_port / upstream_port | 8888 / 9000 | Distinct loopback ports. Keep both separate from the dashboard |

Use **Edit policy** for the first six settings. Separate methods with commas
and enter one literal path per line. The server validates changes and backs up
the previous file in `data/waf-backups/` before replacement. If another editor
saved first, HTTP 409 means you must refresh and reopen the editor. For other
settings, back up the JSON manually before editing. Restart the WAF after
saving. Changing upstream_port also requires restarting the demo site.

## Stop, restart and troubleshoot

Use Ctrl+C for foreground processes. For the temporary user units used in
the classroom setup, check their state first.

```bash
systemctl --user is-active pyguard-demo pyguard-waf pyguard-dashboard
```

While the temporary units exist, restart the proxy with
`systemctl --user restart pyguard-waf`. To stop both temporary units use
`systemctl --user stop pyguard-waf pyguard-demo`. They disappear after stopping
or ending the user manager. Use the foreground commands above to start again.

| Symptom | What to check |
| --- | --- |
| HTTP 502 or 504 | Verify that the demo is listening on the configured upstream port and responds in time |
| HTTP 429 | Wait for Retry-After. Local browser tabs can share one peer address |
| HTTP 415 | Use UTF-8 JSON, plain text or URL-encoded forms. Multipart file uploads are unsupported |
| Missing WAF tab | Confirm the updated dashboard backend is running and reload the browser |
| Empty chart | Check the proxy URL, recent log timestamps and the 250-event sample |

## Evidence and limits

The proxy checks client rate, method, request target, headers and supported
body fields. Heuristics flag some SQL injection, cross-site scripting, path
traversal and encoding patterns. They can miss attacks or reject legitimate
text. The demo uses plain HTTP on loopback. TLS termination, streaming,
WebSockets and production authentication are outside this implementation.

The rolling log `data/logs/waf.log` keeps five archives of about 1 MiB each
plus the current file. Entries contain time, method, decision, category,
reason and HTTP status. The WAF logger omits paths, query values, bodies and
credentials. An ALLOW can accompany an application error such as HTTP 404.
Counters cover at most 250 recent decisions. The chart groups that sample
by hour over 24 hours and the table displays up to 25 entries. Network CSV
exports and SQLite incidents remain separate. The dashboard has no login.
Keep all three listeners local and use fictional data only.
