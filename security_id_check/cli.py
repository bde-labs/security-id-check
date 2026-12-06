from __future__ import annotations

import argparse
import sys
from typing import TextIO

from .schema import InputError, load_rows
from .validators import check_rows


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise InputError(message)


def build_parser() -> argparse.ArgumentParser:
    parser = Parser(description="Check security identifiers offline.", allow_abbrev=False, add_help=False)
    parser.add_argument("-h", "--help", action="store_true", help="show this help message and exit")
    parser.add_argument("--figi-prefixes", choices=("five", "seven", "report"), default="report")
    parser.add_argument("--cusip-specials", action="store_true")
    parser.add_argument("file", metavar="FILE", nargs="?")
    return parser


def main(argv: list[str] | None = None, stdout: TextIO | None = None, stderr: TextIO | None = None) -> int:
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        if args.help:
            parser.print_help(stdout)
            return 0
        if args.file is None:
            parser.error("the following arguments are required: FILE")
        findings = check_rows(load_rows(args.file), args.figi_prefixes, args.cusip_specials)
    except InputError as exc:
        print(f"error: {exc}", file=stderr)
        return 2
    for finding in findings:
        print(finding, file=stdout)
    return int(any(finding.severity == "error" for finding in findings))
