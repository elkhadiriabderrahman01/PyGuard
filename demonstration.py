"""Démonstration locale de PyGuard Desktop, sans capture ni droits administrateur."""
import argparse
from contextlib import contextmanager, ExitStack
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time

import requests
import uvicorn

from audit.event_correlator import EventCorrelator
from audit.event_logger import EventLogger
from audit.incident_manager import IncidentManager
import dashboard
from firewall.engine import FirewallEngine
from firewall.policy_manager import PolicyManager
from tests.packets import packet
from waf import dashboard as waf_dashboard, demo
from waf.audit import create_logger
from waf.engine import Policy
from waf.proxy import Gateway

ROOT = Path(__file__).resolve().parent
HOST = "127.0.0.1"
API, WAF, SITE = 18765, 18888, 19000


@contextmanager
def serve(app, port):
    """Réserver le port avant de lancer le serveur pour éviter une autre instance."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((HOST, port))
        except OSError as exc:
            raise SystemExit(f"Port {port} indisponible. Fermez les autres démonstrations.") from exc
        config = uvicorn.Config(app, host=HOST, port=port, access_log=False,
                                 proxy_headers=False, lifespan="off", ws="none",
                                 http="h11", log_config=None, limit_concurrency=32)
        server = uvicorn.Server(config)
        thread = Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 10
            while not server.started:
                if not thread.is_alive() or time.monotonic() > deadline:
                    raise RuntimeError(f"Échec du démarrage sur le port {port}")
                time.sleep(0.02)
            yield
        finally:
            server.should_exit = True
            thread.join(timeout=12)


def seed_network():
    engine = FirewallEngine()
    for rule in PolicyManager(dashboard.CONFIG).load_rules():
        engine.add_rule(rule)
    journal = EventLogger(dashboard.DB)
    for index, port in enumerate([80, 443, 22, 23, 23, 23, 23, 23]):
        metadata = packet(port, source_port=30000 + index)
        journal.log_event(engine.evaluate(metadata))
    report = EventCorrelator(journal.get_events()).correlate()
    IncidentManager(dashboard.DB).create_from_report(report)


def verify():
    with requests.Session() as session:
        session.trust_env = False

        def query(port, method, path, expected=200):
            response = session.request(method, f"http://{HOST}:{port}{path}",
                                       timeout=8, allow_redirects=False)
            print(f"{port}  {method:6} {path:20} HTTP {response.status_code}", flush=True)
            if response.status_code != expected:
                raise RuntimeError(f"Code HTTP attendu : {expected}")
            return response

        query(SITE, "GET", "/private")
        query(WAF, "GET", "/")
        query(WAF, "GET", "/search?q=guide")
        query(WAF, "GET", "/private", 403)
        query(WAF, "DELETE", "/", 405)
        network = query(API, "GET", "/api/state").json()
        web = query(API, "GET", "/api/waf/state").json()
        if (network["stats"]["total"], network["stats"]["blocked"],
                len(network["cases"]), len(network["rules"])) != (8, 6, 1, 7):
            raise RuntimeError("Résultat réseau inattendu. Vérifiez config/rules.json.")
        if [r["status"] for r in web["events"]] != [405, 403, 200, 200]:
            raise RuntimeError("Journal HTTP inattendu.")
        print("IPv4 : 2 autorisations, 6 refus, 1 incident. WAF : 2 autorisations, 2 refus.",
              flush=True)


@contextmanager
def lab():
    with TemporaryDirectory(prefix="PyGuard-") as tmp, ExitStack() as stack:
        base = Path(tmp)
        dashboard.DB, dashboard.PORT = base / "demo.db", API
        dashboard.CONFIG = base / "rules.json"
        shutil.copyfile(ROOT / "config/rules.json", dashboard.CONFIG)
        waf_dashboard.DATA = base
        waf_dashboard.POLICY = base / "policy.json"
        values = Policy.load().model_dump()
        policy = Policy(**{**values, "listen_port": WAF, "upstream_port": SITE})
        waf_dashboard.POLICY.write_text(policy.model_dump_json(indent=2), encoding="utf-8")
        seed_network()
        logger = create_logger(base / "logs")
        for handler in logger.handlers:
            stack.callback(handler.close)
        stack.enter_context(serve(demo.app, SITE))
        stack.enter_context(serve(Gateway(policy, logger=logger), WAF))
        stack.enter_context(serve(dashboard.app, API))
        verify()
        yield


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Vérifier les résultats sans ouvrir Qt")
    args = parser.parse_args()
    with lab():
        if not args.check:
            print(f"Site protégé : http://{HOST}:{WAF}/   |   Fermez PyGuard pour terminer.",
                  flush=True)
            subprocess.run([sys.executable, "-B", str(ROOT / "desktop/PyGuard.pyw")],
                           env=dict(os.environ, PYGUARD_DEMO="1"), check=True)


if __name__ == "__main__":
    main()
