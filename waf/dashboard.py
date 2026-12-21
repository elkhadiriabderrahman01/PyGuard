from collections import deque
from hashlib import sha256
import json
import math
from pathlib import Path
from tempfile import NamedTemporaryFile
from threading import Lock

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, ValidationError

from .engine import Policy
from .detection import category

router = APIRouter(prefix='/api/waf')
POLICY = Path(__file__).with_name('policy.json')
DATA = POLICY.parents[1] / 'data'
lock = Lock()


def recent():
    rows = deque(maxlen=250)
    for suffix in ('', '.1', '.2', '.3', '.4', '.5'):
        try:
            with (DATA / 'logs' / ('waf.log' + suffix)).open('rb') as stream:
                lines = deque(stream, maxlen=250)
        except FileNotFoundError:
            continue
        for line in reversed(lines):
            try:
                event = json.loads(line)
                stamp = float(event['timestamp'])
                status = int(event['response_status'])
                if not math.isfinite(stamp) or not 0 <= stamp < 253402300800:
                    continue
                if event['action'] not in ('ALLOW', 'BLOCK') or not 100 <= status <= 599:
                    continue
                reason = str(event['reason'])[:64]
                rows.append(dict(timestamp=stamp, action=event['action'],
                                 method=str(event['method'])[:20], reason=reason,
                                 category=category(reason), status=status))
            except (KeyError, TypeError, ValueError, OverflowError, RecursionError):
                continue
            if len(rows) == rows.maxlen:
                return list(rows)
    return list(rows)


class Edit(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    version: str
    allowed_methods: list[str]
    blocked_paths: list[str]
    request_limit: int
    window_seconds: int
    block_seconds: int
    max_body_bytes: int


@router.get('/state')
def state():
    raw = POLICY.read_bytes()
    return dict(version=sha256(raw).hexdigest(), policy=Policy.model_validate_json(raw),
                events=recent())


@router.post('/policy')
def save(edit: Edit):
    with lock:
        raw = POLICY.read_bytes()
        if sha256(raw).hexdigest() != edit.version:
            raise HTTPException(409, 'Policy changed. Refresh and reopen the editor.')
        values = Policy.model_validate_json(raw).model_dump()
        values.update(edit.model_dump(exclude={'version'}))
        try:
            policy = Policy.model_validate(values)
        except ValidationError as error:
            issue = error.errors()[0]
            raise HTTPException(422, ' '.join(map(str, issue['loc'])) + ' ' + issue['msg']) from error
        folder = DATA / 'waf-backups'
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        with NamedTemporaryFile(dir=folder, suffix='.json', delete=False) as backup:
            backup.write(raw)
        with NamedTemporaryFile(dir=POLICY.parent, delete=False) as temp:
            staged = Path(temp.name)
            try:
                temp.write((policy.model_dump_json(indent=2) + chr(10)).encode())
                temp.close()
                staged.replace(POLICY)
            finally:
                staged.unlink(missing_ok=True)
        return {'backup': Path(backup.name).name}
