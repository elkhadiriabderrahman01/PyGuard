"""Local web console for PyGuard. No capture or kernel privileges required."""
import csv
from settings import CONFIG as SETTINGS
import io
import sqlite3
from contextlib import closing
from pathlib import Path
from threading import Lock
from typing import Literal

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field

from audit.incident_manager import IncidentManager
from firewall.policy_manager import PolicyManager
from waf.dashboard import router as waf_router

PORT = SETTINGS['dashboard_port']
ROOT = Path(__file__).resolve().parent
DB = ROOT / 'data/pyguard.db'
CONFIG = ROOT / 'config/rules.json'
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.include_router(waf_router)
lock = Lock()


@app.middleware('http')
async def local_only(request: Request, next_handler):
    host = request.headers.get('host')
    if host not in (f'127.0.0.1:{PORT}', f'localhost:{PORT}'):
        return Response(status_code=403)
    if request.method != 'GET' and (
        request.headers.get('origin') != 'http://' + host
        or request.headers.get('x-pyguard') != 'edit'
    ):
        return Response(status_code=403)
    try:
        response = await next_handler(request)
    except (ValueError, sqlite3.IntegrityError):
        return JSONResponse({'detail': 'Invalid or conflicting change.'}, 400)
    except (OSError, sqlite3.Error):
        return JSONResponse({'detail': 'Storage unavailable. Check configuration and database.'}, 503)
    response.headers['Cache-Control'] = 'no-store'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; frame-ancestors 'none'; object-src 'none'; "
        "base-uri 'none'; style-src 'self' 'unsafe-inline'"
    )
    return response


@app.get('/')
def index():
    return FileResponse(ROOT / 'web' / 'console.html')


@app.get('/console.js')
def javascript():
    return FileResponse(ROOT / 'web' / 'console.js', media_type='text/javascript')


def read_db():
    db = sqlite3.connect(DB.as_uri() + '?mode=ro', uri=True)
    db.row_factory = sqlite3.Row
    return db


COLUMNS = 'id,timestamp,source_ip,destination_ip,destination_port,protocol,action,reason,threat_type'


@app.get('/api/state')
def state():
    with closing(read_db()) as db:
        def rows(sql):
            return [dict(row) for row in db.execute(sql)]
        stats = rows("""SELECT count(*) total, count(*) FILTER (WHERE action='BLOCK') blocked,
            count(threat_type) alerts FROM security_events""")[0]
        events = rows(f'SELECT {COLUMNS} FROM security_events ORDER BY id DESC LIMIT 250')
        hours = rows("""SELECT strftime('%Y-%m-%dT%H:00:00Z',timestamp) hour,
            count(*) total, sum(action='BLOCK') blocked FROM security_events
            WHERE timestamp >= strftime('%Y-%m-%dT%H:00:00','now','-23 hours')
            GROUP BY hour ORDER BY hour""")
        cases = rows('SELECT id,source_ip,incident_type,status,severity,assigned_to,updated_at FROM incidents ORDER BY updated_at DESC')
    return dict(waf_available=True, stats=stats, events=events, hours=hours, cases=cases,
                rules=PolicyManager(CONFIG).load_configuration()['rules'])


@app.get('/api/incidents/{number}')
def incident(number: int):
    with closing(read_db()) as db:
        row = db.execute('SELECT * FROM incidents WHERE id=?', (number,)).fetchone()
        if not row:
            raise HTTPException(404, 'Incident missing')
        history = db.execute('SELECT * FROM incident_history WHERE incident_id=? ORDER BY id DESC', (number,))
        return dict(row, history=[dict(item) for item in history])


class Change(BaseModel):
    status: Literal['OPEN','INVESTIGATING','RESOLVED','CLOSED']
    severity: Literal['LOW','MEDIUM','HIGH','CRITICAL']
    assigned_to: str | None = Field(default=None, max_length=100)
    version: str


@app.post('/api/incidents/{number}')
def update(number: int, change: Change):
    with lock:
        if incident(number)['updated_at'] != change.version:
            raise HTTPException(409, 'Incident changed. Reopen it.')
        return IncidentManager(DB).update_incident(number, change.status, change.severity,
                                                   change.assigned_to or None)


class Rule(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    action: Literal['ALLOW','BLOCK']
    protocol: Literal['TCP','UDP','ICMP','ANY'] = 'ANY'
    source_ip: str = 'ANY'
    destination_ip: str = 'ANY'
    source_port: int | None = None
    destination_port: int | None = None
    connection_state: Literal['NEW','ESTABLISHED','ANY'] = 'ANY'


class Policy(BaseModel):
    previous: list[dict]
    rules: list[Rule]


@app.post('/api/rules')
def save(policy: Policy):
    with lock:
        manager = PolicyManager(CONFIG)
        config = manager.load_configuration()
        if config['rules'] != policy.previous:
            raise HTTPException(409, 'Policy changed. Refresh and try again.')
        config['rules'] = [rule.model_dump() for rule in policy.rules]
        backup = manager.save(config)
        return {'backup': backup.name}


def safe_cell(value):
    if isinstance(value, str) and value.lstrip().startswith(('=', '+', '-', '@')):
        return "'" + value
    return value


@app.get('/report.csv')
def report():
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(COLUMNS.split(','))
    with closing(read_db()) as db:
        for row in db.execute(f'SELECT {COLUMNS} FROM security_events ORDER BY id DESC'):
            writer.writerow(map(safe_cell, row))
    return Response(output.getvalue(), media_type='text/csv',
                    headers={'Content-Disposition': 'attachment; filename=pyguard-events.csv'})


if __name__ == '__main__':
    uvicorn.run(app, host='127.0.0.1', port=PORT, access_log=False)
