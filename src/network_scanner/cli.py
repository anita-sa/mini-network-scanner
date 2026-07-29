from __future__ import annotations

import argparse
import logging
import sys
from typing import Optional, Sequence

from . import __version__
from .scanner import NetworkScanner, parse_ports, save_csv, save_json

logger = logging.getLogger(__name__)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="network-scanner",
        description="Lightweight ARP discovery and common TCP port scanner.",
    )
    parser.add_argument("-n", "--network", help="IPv4 network in CIDR notation.")
    parser.add_argument("-t", "--timeout", type=float, default=1.0)
    parser.add_argument("-w", "--workers", type=int, default=32)
    parser.add_argument(
        "--ports",
        type=parse_ports,
        help="Comma-separated ports, e.g. 22,80,443.",
    )
    parser.add_argument("--no-banner", action="store_true")
    parser.add_argument("-o", "--output", help="JSON output path.")
    parser.add_argument("--csv", dest="csv_output", help="CSV output path.")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--version", action="version", version=__version__)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="[%(levelname)s] %(message)s",
    )

    try:
        network = args.network or NetworkScanner.detect_network()
        scanner = NetworkScanner(
            network=network,
            timeout=args.timeout,
            workers=args.workers,
            grab_banners=not args.no_banner,
            ports=args.ports,
        )

        print("=== MINI NETWORK SCANNER ===")
        print(f"Network: {scanner.network}")
        print("Discovering hosts...")

        results = scanner.scan()

        for host in results["hosts"]:
            print(
                f"\n{host['ip']} | {host['mac']} | "
                f"{host['hostname']}"
            )
            if not host["open_ports"]:
                print("  No common TCP ports open.")
                continue

            for port in host["open_ports"]:
                banner = f" | {port['banner']}" if port["banner"] else ""
                print(
                    f"  {port['port']:>5}/tcp  "
                    f"{port['service']:<10}{banner}"
                )

        if args.output:
            save_json(results, args.output)
            print(f"\nJSON saved to {args.output}")

        if args.csv_output:
            save_csv(results, args.csv_output)
            print(f"CSV saved to {args.csv_output}")

        print(
            f"\nCompleted: {results['total_hosts']} host(s), "
            f"{results['duration_seconds']}s"
        )
        return 0

    except KeyboardInterrupt:
        print("\nScan interrupted.")
        return 130
    except (PermissionError, RuntimeError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"Unexpected error: {exc}", file=sys.stderr)
        if args.verbose:
            logger.exception("Unexpected error")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
