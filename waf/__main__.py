import uvicorn

from .engine import Policy
from .proxy import Gateway


def main():
    policy = Policy.load()
    uvicorn.run(Gateway(policy), host='127.0.0.1', port=policy.listen_port,
                access_log=False, proxy_headers=False, lifespan='off', ws='none',
                http='h11', limit_concurrency=32, timeout_keep_alive=5,
                h11_max_incomplete_event_size=policy.max_header_bytes + policy.max_target_bytes)


if __name__ == '__main__':
    main()
