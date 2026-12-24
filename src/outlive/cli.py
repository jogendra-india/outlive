"""The command line."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import List, Optional

from outlive import __version__, card, demo, report, scan
from outlive.match import Catalog


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="outlive",
        description="Which of your smart gadgets would outlive the company that made them?",
    )
    parser.add_argument("--version", action="version", version=f"outlive {__version__}")
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")

    look = commands.add_parser("scan", help="look at the gadgets on your home network")
    look.add_argument("--subnet", metavar="CIDR", help="network to look at, such as 192.168.1.0/24")
    look.add_argument("--wait", type=float, default=5.0, metavar="SECONDS", help="how long to listen (default 5)")
    show = commands.add_parser("demo", help="show the result for a made-up home")
    for each in (look, show):
        each.add_argument("--json", action="store_true", help="print JSON instead of text")
        each.add_argument(
            "--card", nargs="?", const="outlive-card.png", metavar="FILE",
            help="also save a picture to share (needs Pillow)",
        )  # fmt: skip

    check = commands.add_parser("check", help="look up a brand before you buy")
    check.add_argument("name", nargs="+", help='such as "ring" or "philips hue"')
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    colour = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    if colour and os.name == "nt":
        os.system("")  # switches on colours in older Windows consoles
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    if not args.command:
        parser.print_help()
        return 0

    catalog = Catalog()
    if args.command == "check":
        return _check(catalog, " ".join(args.name), colour)

    try:
        if args.command == "demo":
            hosts = demo.home()
        else:
            types = {rule[1] for rule in catalog.data["mdns"]}
            hosts = scan.scan(types, args.subnet, min(max(args.wait, 1), 60), _say)
        results = [catalog.recognise(host) for host in hosts]
        print(report.as_json(results, catalog.data["source"]) if args.json else report.terminal(results, colour))
        if args.card:
            card.draw(results, Path(args.card))
            _say(f"Picture saved to {args.card}. It shows brands and counts only.")
    except (scan.ScanError, card.CardError, OSError) as error:
        print(f"outlive: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


def _check(catalog: Catalog, name: str, colour: bool) -> int:
    results = catalog.search(name)
    if results:
        print(report.lookup(results, colour))
        return 0
    print(f'No data for "{name}".')
    close = catalog.suggest(name)
    if close:
        print("Did you mean: " + ", ".join(close) + "?")
    return 1


def _say(text: str) -> None:
    print(text, file=sys.stderr)
