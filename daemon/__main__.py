"""Entry point: ``python -m daemon``."""
from __future__ import annotations

import argparse
import logging
import sys


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='System Manager privileged daemon')
    parser.add_argument('--no-jobs', action='store_true', help='Disable background job scheduler')
    parser.add_argument('-v', '--verbose', action='store_true')
    args = parser.parse_args(argv)

    try:
        from core.logging_config import setup_logging
        setup_logging()
    except Exception:
        logging.basicConfig(
            level=logging.DEBUG if args.verbose else logging.INFO,
            format='%(asctime)s %(levelname)s %(name)s: %(message)s',
        )

    from daemon.server import DaemonServer

    server = DaemonServer(enable_jobs=not args.no_jobs)
    print('System Manager daemon starting…', flush=True)
    print(f'Token file: use ~/.system_manager/daemon.token', flush=True)
    server.serve_forever()
    return 0


if __name__ == '__main__':
    sys.exit(main())
