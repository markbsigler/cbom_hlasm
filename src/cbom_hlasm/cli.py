import argparse
import json
from pathlib import Path
from typing import List

from antlr4 import CommonTokenStream, InputStream, ParseTreeWalker

from .cbom_builder import build_cyclonedx_cbom
from .generated.HLASMCryptoLexer import HLASMCryptoLexer
from .generated.HLASMCryptoParser import HLASMCryptoParser
from .listener import CryptoFinding, HLASMCBOMListener
from .normalizer import normalize_hlasm


def scan_hlasm_file(path: Path) -> List[CryptoFinding]:
    raw_source = path.read_text(encoding="utf-8", errors="replace")
    normalized_text, line_map = normalize_hlasm(raw_source)

    input_stream = InputStream(normalized_text)
    lexer = HLASMCryptoLexer(input_stream)
    token_stream = CommonTokenStream(lexer)
    parser = HLASMCryptoParser(token_stream)
    tree = parser.program()

    listener = HLASMCBOMListener(file_path=str(path), line_map=line_map)
    ParseTreeWalker().walk(listener, tree)
    return listener.findings


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Scan HLASM source files and generate a CycloneDX 1.6 CBOM."
    )
    ap.add_argument(
        "targets",
        nargs="+",
        help="HLASM source files or directories to scan",
    )
    ap.add_argument("--app-name", default="zOS-HLASM-Application", help="Application name")
    ap.add_argument("--app-version", default="1.0.0", help="Application version")
    ap.add_argument("-o", "--output", help="Output CBOM JSON file path (default: stdout)")
    args = ap.parse_args()

    all_findings: List[CryptoFinding] = []
    for target_str in args.targets:
        target = Path(target_str)
        if target.is_dir():
            for file_path in sorted(target.rglob("*")):
                if file_path.suffix.lower() in {".asm", ".hlasm", ".s", ".mac"}:
                    all_findings.extend(scan_hlasm_file(file_path))
        elif target.is_file():
            all_findings.extend(scan_hlasm_file(target))

    cbom = build_cyclonedx_cbom(
        all_findings, app_name=args.app_name, app_version=args.app_version
    )
    rendered = json.dumps(cbom, indent=2)

    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)


if __name__ == "__main__":
    main()
