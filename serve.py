"""Dashboard service entry point with bounded local logs."""
import logging
from logging.handlers import RotatingFileHandler

import uvicorn

from settings import CONFIG, ROOT


def log_handler(path, size=CONFIG['log_bytes'], count=CONFIG['log_archives']):
    return RotatingFileHandler(path, maxBytes=size, backupCount=count, encoding='utf-8')


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO, handlers=[log_handler(ROOT / 'data/dashboard.log')],
                        format='%(asctime)s %(levelname)s %(name)s %(message)s')
    uvicorn.run('dashboard:app', host='127.0.0.1', port=CONFIG['dashboard_port'],
                access_log=False, log_config=None)
