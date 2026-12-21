from collections import deque
from math import ceil
from posixpath import normpath
from time import monotonic
from unicodedata import normalize
from urllib.parse import unquote


def canonical(path):
    path = normalize('NFKC', path).replace(chr(92), '/')
    parts = (part.partition(';')[0] for part in path.split('/'))
    return normpath('/' + '/'.join(parts).lstrip('/')).casefold()


def denied_path(raw_path, prefixes):
    # Check each decoding level without changing what the upstream receives.
    value = raw_path.decode('ascii')
    for _ in range(3):
        path = canonical(value)
        for prefix in prefixes:
            base = canonical(prefix)
            if base == '/' or path == base or path.startswith(base + '/'):
                return True
        decoded = unquote(value)
        if decoded == value:
            break
        value = decoded
    return False


class ClientLimits:
    # One instance per gateway, called synchronously on its single event loop.
    def __init__(self, policy, clock=monotonic):
        self.policy = policy
        self.clock = clock
        self.clients = {}
        self.next_cleanup = 0

    def check(self, peer):
        now = self.clock()
        cutoff = now - self.policy.window_seconds
        if now >= self.next_cleanup:
            self.clients = {
                ip: (hits, until) for ip, (hits, until) in self.clients.items()
                if until > now or (hits and hits[-1] > cutoff)
            }
            self.next_cleanup = now + 1
        hits, until = self.clients.get(peer, (deque(), 0))
        if until > now:
            return 'temporary_block', ceil(until - now)
        while hits and hits[0] <= cutoff:
            hits.popleft()
        if len(hits) >= self.policy.request_limit:
            duration = self.policy.block_seconds
            self.clients[peer] = (deque(), now + duration)
            return 'rate_limit', duration
        hits.append(now)
        self.clients[peer] = (hits, 0)
        return None, 0
