from logging import Formatter, Logger
from logging.handlers import RotatingFileHandler
from pathlib import Path
import json
import time

from .detection import category


def create_logger(folder=None):
    folder = folder or Path(__file__).resolve().parents[1] / 'data' / 'logs'
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    handler = RotatingFileHandler(folder / 'waf.log', maxBytes=1048576,
                                  backupCount=5, encoding='utf-8', delay=True)
    handler.setFormatter(Formatter('%(message)s'))
    logger = Logger('pyguard.waf')
    logger.addHandler(handler)
    return logger


def record(logger, request, decision, status):
    # Never persist query values, credentials, cookies, paths or request bodies.
    logger.info(json.dumps(dict(timestamp=time.time(), method=request.method[:20],
                                action=decision.action, reason=decision.reason,
                                category=category(decision.reason),
                                response_status=status)))
