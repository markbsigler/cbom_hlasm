"""Command-line interface for cbom-hlasm."""

import argparse
import json
import logging
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .cbom_builder import build_cyclonedx_cbom
from .models import CryptoFinding
from .scanner import iter_hlasm_files, scan_hlasm_file


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser for the cbom-hlasm CLI."""
    parser = argparse.ArgumentParser(
        prog="cbom-hlasm",
        description="Scan HLASM source files and generate a CycloneDX 1.6 CBOM.",
    )
    parser.add_argument(
        "targets",
        nargs="+",
        type=Path,
        help="HLASM source files or directories to scan",
    )
    parser.add_argument(
        "--app-name",
        default="zOS-HLASM-Application",
        help="Application name in CBOM metadata",
    )
    parser.add_argument(
        "--app-version",
        default="1.0.0",
        help="Application version in CBOM metadata",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        help="Output CBOM JSON file path (default: stdout)",
    )
    parser.add_argument(
        "--encoding",
        default="utf-8",
        help="Source file text encoding (default: utf-8; e.g. cp037, cp1047)",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable debug logging for parse diagnostics",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the cbom-hlasm CLI and return an exit status code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s: %(message)s",
    )

    all_findings: list[CryptoFinding] = []
    try:
        for file_path in iter_hlasm_files(args.targets):
            all_findings.extend(scan_hlasm_file(file_path, encoding=args.encoding))
    except OSError as exc:
        print(f"cbom-hlasm: error: {exc}", file=sys.stderr)
        return 2

    cbom = build_cyclonedx_cbom(
        all_findings, app_name=args.app_name, app_version=args.app_version
    )
    rendered = json.dumps(cbom, indent=2)

    if args.output is not None:
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    return 0


__all__ = ["build_parser", "main", "scan_hlasm_file"]


if __name__ == "__main__":
    raise SystemExit(main())
