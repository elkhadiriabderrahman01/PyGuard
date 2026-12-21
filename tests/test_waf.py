import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from urllib.parse import quote

from fastapi import HTTPException
from waf import dashboard
from waf.access import ClientLimits, denied_path
from waf.detection import inspect_payload, inspect_target
from waf.engine import Policy
from waf.proxy import Gateway
from waf.demo import app
import requests
import socket
import threading
import time
import uvicorn


class WafTests(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.policy = Policy.load()

    def test_path_policy(self):
        self.assertTrue(denied_path(b'/private/file', ['/private']))
        self.assertFalse(denied_path(b'/privately', ['/private']))

    def test_synthetic_signatures(self):
        for text, label in [('union select', 'sql_injection'),
                            ('<script>', 'xss'), ('../', 'path_traversal')]:
            with self.subTest(label=label):
                self.assertEqual(inspect_target(b'/search?q=' + quote(text).encode()), label)
                self.assertEqual(inspect_payload('application/json',
                    json.dumps(dict(message=text)).encode()), label)
        self.assertEqual(inspect_target(b'/bad%'), 'invalid_encoding')
        self.assertIsNone(inspect_target(b'/search?q=r%C3%A9seau'))

    def test_deadline_is_fixed(self):
        now = 0
        limits = ClientLimits(self.policy.model_copy(update=dict(
            request_limit=1, window_seconds=10, block_seconds=5)), lambda: now)
        self.assertEqual(limits.check('a'), (None, 0))
        self.assertEqual(limits.check('a'), ('rate_limit', 5))
        now = 4
        self.assertEqual(limits.check('b'), (None, 0))
        self.assertEqual(limits.check('a'), ('temporary_block', 1))
        now = 5
        self.assertEqual(limits.check('a'), (None, 0))

    def test_policy_backup_and_conflict(self):
        path = self.root / 'policy.json'
        raw = self.policy.model_dump_json()
        path.write_text(raw)
        with patch.object(dashboard, 'DATA', self.root), patch.object(dashboard, 'POLICY', path):
            change = dashboard.Edit(version=dashboard.state()['version'],
                allowed_methods=['GET'], blocked_paths=['/private'], request_limit=2,
                window_seconds=10, block_seconds=5, max_body_bytes=1024)
            saved = dashboard.save(change)
            self.assertEqual((self.root / 'waf-backups' / saved['backup']).read_text(), raw)
            self.assertEqual(dashboard.state()['policy'].request_limit, 2)
            with self.assertRaises(HTTPException) as exc:
                dashboard.save(change)
            self.assertEqual(exc.exception.status_code, 409)

    def test_log_rotation(self):
        logs = self.root / 'logs'
        logs.mkdir()
        entry = dict(timestamp=1, method='GET', action='BLOCK', reason='path_denied', response_status=403)
        (logs / 'waf.log.1').write_text(json.dumps(entry))
        (logs / 'waf.log').write_text('partial')
        with patch.object(dashboard, 'DATA', self.root):
            self.assertEqual(dashboard.recent()[0]['category'], 'access_control')

    def serve(self, application):
        sock = self.enterContext(socket.socket())
        sock.bind(('127.0.0.1', 0))
        server = uvicorn.Server(uvicorn.Config(application, log_config=None,
            access_log=False, proxy_headers=False, lifespan='off', ws='none'))
        thread = threading.Thread(target=server.run, kwargs=dict(sockets=[sock]), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 3)
        self.addCleanup(setattr, server, 'should_exit', True)
        for _ in range(200):
            if server.started:
                return sock.getsockname()[1]
            time.sleep(.01)
        self.fail('Loopback server did not start')

    def test_loopback_proxy(self):
        upstream = self.serve(app)
        policy = self.policy.model_copy(update=dict(upstream_port=upstream,
            allowed_methods=['GET','POST'], blocked_paths=['/private'],
            request_limit=5, window_seconds=60, block_seconds=10, max_body_bytes=1024))
        with patch('waf.proxy.create_logger') as logger:
            gateway = Gateway(policy)
        port = self.serve(gateway)
        base = f'http://127.0.0.1:{port}'
        session = self.enterContext(requests.Session())
        session.trust_env = False
        headers = {'Host': f'127.0.0.1:{policy.listen_port}'}
        def send(method, path, **kwargs):
            return session.request(method, base + path, headers=headers, timeout=3, **kwargs)
        self.assertEqual(send('GET','/').status_code, 200)
        self.assertEqual(send('GET','/private').status_code, 403)
        self.assertEqual(send('DELETE','/').status_code, 405)
        self.assertEqual(send('POST','/contact',json=dict(message='test-local')).status_code, 200)
        self.assertEqual(send('POST','/contact',json=dict(message='x'*1100)).status_code, 413)
        response = send('GET','/')
        self.assertEqual(response.status_code, 429)
        self.assertIn('Retry-After', response.headers)
        self.assertNotIn('test-local', str(logger.return_value.info.call_args_list))
