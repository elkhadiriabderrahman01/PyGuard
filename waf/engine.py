from dataclasses import dataclass
import json
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, model_validator


from .detection import inspect_payload, inspect_target


class Policy(BaseModel):
    model_config = ConfigDict(strict=True, extra='forbid', frozen=True)
    listen_port: int = Field(ge=1024, le=65535)
    upstream_port: int = Field(ge=1024, le=65535)
    max_target_bytes: int = Field(ge=1, le=16384)
    max_header_bytes: int = Field(ge=256, le=65536)
    max_body_bytes: int = Field(ge=0, le=8388608)
    max_response_bytes: int = Field(ge=1, le=16777216)
    timeout_seconds: int = Field(ge=1, le=30)

    allowed_methods: list[str] = Field(min_length=1, max_length=7)
    blocked_paths: list[str] = Field(max_length=100)
    request_limit: int = Field(ge=1, le=10000)
    window_seconds: int = Field(ge=1, le=3600)
    block_seconds: int = Field(ge=1, le=86400)

    @model_validator(mode='after')
    def distinct_ports(self):
        supported = {'GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'}
        if not set(self.allowed_methods) <= supported:
            raise ValueError('Unsupported HTTP method')
        for path in self.blocked_paths:
            if (not path.startswith('/') or len(path) > 512 or not path.isprintable()
                    or any(c in path for c in ('?', '#', '%', ';', chr(92)))
                    or any(part in ('.', '..') for part in path.split('/'))):
                raise ValueError('Use literal absolute paths without query parameters')
        if self.listen_port == self.upstream_port:
            raise ValueError('Proxy loop: ports must differ')
        return self

    @classmethod
    def load(cls):
        path = Path(__file__).with_name('policy.json')
        return cls.model_validate(json.loads(path.read_text(encoding='utf-8')))


@dataclass(frozen=True)
class Decision:
    status: int
    reason: str

    @property
    def action(self):
        return 'BLOCK' if self.status else 'ALLOW'


ALLOW = Decision(0, 'passed')


def inspect_headers(request, target, policy):
    hosts = request.headers.getlist('host')
    valid = {f'{h}:{policy.listen_port}' for h in ('localhost', '127.0.0.1')}
    if len(hosts) != 1 or hosts[0].lower() not in valid:
        return Decision(400, 'invalid_host')
    if len(target) > policy.max_target_bytes:
        return Decision(414, 'target_limit')
    if (not target.startswith(b'/') or target.startswith(b'//')
            or any(c < 33 or c > 126 or c in (35, 92) for c in target)):
        return Decision(400, 'invalid_target')
    size = sum(len(k) + len(v) + 4 for k, v in request.scope['headers'])
    if size > policy.max_header_bytes:
        return Decision(431, 'header_limit')
    if 'upgrade' in request.headers or 'transfer-encoding' in request.headers:
        return Decision(400, 'unsupported_framing')
    if request.headers.get('content-encoding', 'identity').lower() != 'identity':
        return Decision(415, 'encoded_body')
    for key in ('content-length', 'content-type', 'authorization'):
        if len(request.headers.getlist(key)) > 1:
            return Decision(400, 'duplicate_header')
    length = request.headers.get('content-length', '0')
    if not length.isascii() or not length.isdigit() or len(length) > 12:
        return Decision(400, 'invalid_length')
    if int(length) > policy.max_body_bytes:
        return Decision(413, 'body_limit')
    reason = inspect_target(target)
    if reason:
        return Decision(403, reason)
    return ALLOW


def inspect_body(request, body, policy):
    if len(body) > policy.max_body_bytes:
        return Decision(413, 'body_limit')
    if len(body) != int(request.headers.get('content-length', '0')):
        return Decision(400, 'length_mismatch')
    reason = inspect_payload(request.headers.get('content-type', ''), body)
    if reason:
        if reason == 'unsupported_media':
            return Decision(415, reason)
        if reason in ('invalid_json', 'too_many_fields'):
            return Decision(400, reason)
        return Decision(403, reason)
    return ALLOW
