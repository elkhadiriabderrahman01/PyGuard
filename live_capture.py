
import argparse
import sqlite3
import sys

from firewall.runtime import PyGuardRuntime


def build_parser():

    parser = argparse.ArgumentParser(
        prog="pyguard-live",
        description="PyGuard - Network Firewall Runtime"
    )

    parser.add_argument(
        "--interface",
        required=True,
        help="Network interface to monitor"
    )

    parser.add_argument(
        "--filter",
        default="ip",
        help='BPF capture filter (default: "ip")'
    )

    parser.add_argument(
        "--database",
        default=None,
        help="SQLite database path"
    )

    parser.add_argument(
        "--config",
        default=None,
        help="Firewall JSON configuration path"
    )

    parser.add_argument(
        "--enforce",
        action="store_true",
        help=(
            "Filter incoming IPv4 on this interface. Unmatched new traffic "
            "is blocked by default, including new SSH sessions unless allowed."
        )
    )

    return parser


def main():

    parser = build_parser()
    args = parser.parse_args()

    runtime = PyGuardRuntime(
        interface=args.interface,
        capture_filter=args.filter,
        database_path=args.database,
        config_path=args.config,
        enforcement=args.enforce
    )

    try:
        runtime.start()

    except KeyboardInterrupt:
        print("\n[INFO] Shutdown requested.")

    except (ValueError, OSError, RuntimeError, sqlite3.Error) as error:
        print(f"\n[ERROR] PyGuard failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
