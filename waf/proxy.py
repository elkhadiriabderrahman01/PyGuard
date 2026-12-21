import asyncio
from http.client import HTTPConnection, HTTPException

from starlette.requests import ClientDisconnect, Request
from starlette.responses import PlainTextResponse, Response
from starlette.concurrency import run_in_threadpool

from .access import ClientLimits, denied_path
from .audit import create_logger, record
from .engine import Decision, Policy, inspect_body, inspect_headers

FORWARD = {'accept', 'accept-language', 'authorization', 'content-type',
           'cookie', 'origin', 'user-agent', 'if-none-match', 'if-modified-since'}
HOP = {'connection', 'proxy-connection', 'keep-alive', 'proxy-authenticate',
       'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade',
       'content-length', 'alt-svc'}


def forward(policy, method, target, headers, body):
    # A fresh local connection, no environment proxy and no redirect following.
    conn = HTTPConnection('127.0.0.1', policy.upstream_port,
                          timeout=policy.timeout_seconds)
    try:
        conn.request(method, target.decode('ascii'), body=body, headers=headers)
        upstream = conn.getresponse()
        if not 200 <= upstream.status <= 599:
            raise HTTPException('Unsupported response')
        content = upstream.read(policy.max_response_bytes + 1)
        if len(content) > policy.max_response_bytes or upstream.length:
            raise HTTPException('Oversized or incomplete upstream response')
        skip = HOP | {v.strip().lower() for v in upstream.getheader('Connection', '').split(',')}
        response = Response(content, status_code=upstream.status)
        if method == 'HEAD':
            if 'content-length' in response.headers:
                del response.headers['content-length']
        for key, value in upstream.getheaders():
            if key.lower() not in skip:
                if any(ord(c) in (10, 13, 0) for c in value):
                    raise HTTPException('Invalid upstream header')
                response.headers.append(key, value)
        return response
    finally:
        conn.close()


class Gateway:
    def __init__(self, policy, logger=None):
        self.policy = policy
        self.logger = logger or create_logger()
        self.limits = ClientLimits(policy)

    async def __call__(self, scope, receive, send):
        if scope['type'] == 'websocket':
            await send({'type': 'websocket.close', 'code': 1008})
            return
        if scope['type'] != 'http':
            raise RuntimeError('HTTP only')
        request = Request(scope, receive)
        target = scope['raw_path']
        if scope['query_string']:
            target += b'?' + scope['query_string']
        # Trust only the socket peer. Uvicorn proxy headers stay disabled.
        peer = request.client.host if request.client else 'unknown'
        reason, retry = self.limits.check(peer)
        if reason:
            decision = Decision(429, reason)
        elif request.method not in self.policy.allowed_methods:
            decision = Decision(405, 'method_denied')
        else:
            decision = inspect_headers(request, target, self.policy)
            if not decision.status and denied_path(scope['raw_path'], self.policy.blocked_paths):
                decision = Decision(403, 'path_denied')
        body = bytearray()
        if not decision.status:
            try:
                async with asyncio.timeout(self.policy.timeout_seconds):
                    async for chunk in request.stream():
                        if len(body) + len(chunk) > self.policy.max_body_bytes:
                            decision = Decision(413, 'body_limit')
                            break
                        body.extend(chunk)
                    else:
                        decision = inspect_body(request, bytes(body), self.policy)
            except TimeoutError:
                decision = Decision(408, 'request_timeout')
            except ClientDisconnect:
                record(self.logger, request, Decision(400, 'disconnect'), 400)
                return
        if decision.status:
            headers = {'Connection': 'close', 'Cache-Control': 'no-store'}
            if decision.status == 429:
                headers['Retry-After'] = str(retry)
            elif decision.status == 405:
                headers['Allow'] = ', '.join(self.policy.allowed_methods)
            response = PlainTextResponse('Request rejected by PyGuard', decision.status,
                                         headers=headers)
        else:
            headers = {k: v for k, v in request.headers.items() if k.lower() in FORWARD}
            try:
                response = await run_in_threadpool(forward, self.policy, request.method,
                                                   target, headers, bytes(body))
            except TimeoutError:
                response = PlainTextResponse('Upstream timeout', 504)
            except (HTTPException, OSError, ValueError):
                response = PlainTextResponse('Upstream unavailable', 502)
        record(self.logger, request, decision, response.status_code)
        await response(scope, receive, send)
