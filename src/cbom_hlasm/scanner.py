"""High-level HLASM file and source scanning orchestration."""

import logging
import re
from collections.abc import Iterator, Mapping, Sequence
from collections.abc import Set as AbstractSet
from pathlib import Path
from typing import Final

from antlr4 import CommonTokenStream, InputStream, ParseTreeWalker
from antlr4.error.ErrorListener import ErrorListener

from .generated.HLASMCryptoLexer import HLASMCryptoLexer
from .generated.HLASMCryptoParser import HLASMCryptoParser
from .listener import HLASMCBOMListener, SymbolContext
from .models import CryptoFinding, LogicalLine
from .normalizer import SourceFormat, normalize_hlasm

logger = logging.getLogger(__name__)

HLASM_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {".asm", ".hlasm", ".s", ".mac", ".cpy"}
)
_COPYBOOK_SUFFIXES: Final[tuple[str, ...]] = (
    "",
    ".mac",
    ".cpy",
    ".asm",
    ".hlasm",
    ".s",
)
_COPY_DIRECTIVE_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s+COPY\s+([A-Za-z@#$_.][A-Za-z0-9@#$_.]*)\b", re.IGNORECASE
)
_BINARY_SNIFF_BYTES: Final = 1024


class _LoggingErrorListener(ErrorListener):
    """Routes ANTLR4 syntax diagnostics to Python logging instead of raw stderr."""

    def __init__(self, file_path: str) -> None:
        self._file_path = file_path

    def syntaxError(  # noqa: N802, PLR0913, PLR0917
        self,
        recognizer: object,  # noqa: ARG002
        offendingSymbol: object,  # noqa: ARG002, N803
        line: int,
        column: int,
        msg: str,
        e: object,  # noqa: ARG002
    ) -> None:
        logger.debug("%s:%d:%d: %s", self._file_path, line, column, msg)


def _resolve_copybook_path(
    member_name: str, copybook_paths: Sequence[Path]
) -> Path | None:
    """Resolve an HLASM COPY member name across search directories."""
    member_upper = member_name.upper()
    for base in copybook_paths:
        if not base.is_dir():
            continue
        for suffix in _COPYBOOK_SUFFIXES:
            for candidate_name in (
                f"{member_name}{suffix}",
                f"{member_name.lower()}{suffix}",
                f"{member_upper}{suffix}",
            ):
                candidate = base / candidate_name
                if candidate.is_file():
                    return candidate
        # Case-insensitive fallback scan for mixed-case filenames
        for entry in sorted(base.iterdir()):
            if entry.is_file() and entry.stem.upper() == member_upper:
                return entry
    return None


def _run_listener(
    normalized_text: str,
    line_map: Mapping[int, LogicalLine],
    *,
    file_path: str,
    initial_symbols: SymbolContext | None = None,
) -> HLASMCBOMListener:
    input_stream = InputStream(normalized_text)
    error_listener = _LoggingErrorListener(file_path)

    lexer = HLASMCryptoLexer(input_stream)
    lexer.removeErrorListeners()
    lexer.addErrorListener(error_listener)

    token_stream = CommonTokenStream(lexer)
    parser = HLASMCryptoParser(token_stream)
    parser.removeErrorListeners()
    parser.addErrorListener(error_listener)

    tree = parser.program()
    listener = HLASMCBOMListener(
        file_path=file_path,
        line_map=line_map,
        initial_symbols=initial_symbols,
    )
    ParseTreeWalker().walk(listener, tree)
    return listener


def _load_copybook_symbols(
    normalized_text: str,
    *,
    copybook_paths: Sequence[Path],
    encoding: str,
    source_format: SourceFormat,
    seen: set[Path],
) -> tuple[SymbolContext, list[CryptoFinding]]:
    """Pre-scan COPY members referenced by *normalized_text* and collect symbols."""
    merged = SymbolContext()
    copy_findings: list[CryptoFinding] = []
    if not copybook_paths:
        return merged, copy_findings

    for line in normalized_text.splitlines():
        match = _COPY_DIRECTIVE_RE.match(line)
        if match is None:
            continue
        member = match.group(1)
        resolved = _resolve_copybook_path(member, copybook_paths)
        if resolved is None:
            logger.debug("COPY member not found in copybook paths: %s", member)
            continue
        canonical = resolved.resolve()
        if canonical in seen:
            continue
        seen.add(canonical)
        raw_copy = resolved.read_text(encoding=encoding, errors="replace")
        norm_copy, copy_line_map = normalize_hlasm(
            raw_copy, source_format=source_format
        )
        nested_syms, nested_findings = _load_copybook_symbols(
            norm_copy,
            copybook_paths=copybook_paths,
            encoding=encoding,
            source_format=source_format,
            seen=seen,
        )
        copy_findings.extend(nested_findings)
        copy_listener = _run_listener(
            norm_copy,
            copy_line_map,
            file_path=str(resolved),
            initial_symbols=nested_syms,
        )

        exported = copy_listener.export_symbols()
        merged.equ_symbols.update(exported.equ_symbols)
        merged.dc_rule_tokens.update(exported.dc_rule_tokens)
        merged.dc_ints.update(exported.dc_ints)
        merged.vcon_map.update(exported.vcon_map)
        copy_findings.extend(copy_listener.findings)

    return merged, copy_findings


def scan_hlasm_source(
    raw_source: str,
    *,
    file_path: str = "<memory>",
    source_format: SourceFormat = SourceFormat.AUTO,
    copybook_paths: Sequence[Path] = (),
    encoding: str = "utf-8",
) -> list[CryptoFinding]:
    """Scan raw HLASM source text and return extracted cryptographic findings."""
    normalized_text, line_map = normalize_hlasm(raw_source, source_format=source_format)

    seen_copybooks: set[Path] = set()
    if file_path != "<memory>":
        candidate = Path(file_path)
        if candidate.exists():
            seen_copybooks.add(candidate.resolve())

    copy_symbols, copy_findings = _load_copybook_symbols(
        normalized_text,
        copybook_paths=copybook_paths,
        encoding=encoding,
        source_format=source_format,
        seen=seen_copybooks,
    )
    listener = _run_listener(
        normalized_text,
        line_map,
        file_path=file_path,
        initial_symbols=copy_symbols,
    )
    return [*copy_findings, *listener.findings]


def scan_hlasm_file(
    path: Path,
    *,
    encoding: str = "utf-8",
    source_format: SourceFormat = SourceFormat.AUTO,
    copybook_paths: Sequence[Path] = (),
) -> list[CryptoFinding]:
    """Read and scan a single HLASM source file."""
    raw_source = path.read_text(encoding=encoding, errors="replace")
    return scan_hlasm_source(
        raw_source,
        file_path=str(path),
        source_format=source_format,
        copybook_paths=copybook_paths,
        encoding=encoding,
    )


def _is_likely_text_file(path: Path) -> bool:
    """Return False if a file appears binary (contains NUL bytes in prefix)."""
    try:
        with path.open("rb") as fh:
            sample = fh.read(_BINARY_SNIFF_BYTES)
    except OSError:
        return False
    return b"\x00" not in sample


def iter_hlasm_files(
    targets: Sequence[Path],
    *,
    extensions: AbstractSet[str] = HLASM_EXTENSIONS,
    include_extensionless: bool = False,
) -> Iterator[Path]:
    """Yield HLASM source files from file and directory targets.

    Raises FileNotFoundError if any target does not exist.
    """
    normalized_exts = frozenset(
        ext.lower() if ext.startswith(".") else f".{ext.lower()}" for ext in extensions
    )
    for target in targets:
        if not target.exists():
            msg = f"Target path does not exist: {target}"
            raise FileNotFoundError(msg)
        if target.is_dir():
            for file_path in sorted(target.rglob("*")):
                if not file_path.is_file() or file_path.name.startswith("."):
                    continue
                suffix = file_path.suffix.lower()
                if suffix in normalized_exts or (
                    include_extensionless
                    and suffix == ""
                    and _is_likely_text_file(file_path)
                ):
                    yield file_path
        elif target.is_file():
            yield target


__all__ = [
    "HLASM_EXTENSIONS",
    "SourceFormat",
    "iter_hlasm_files",
    "scan_hlasm_file",
    "scan_hlasm_source",
]
