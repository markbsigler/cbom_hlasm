"""High-level HLASM file and source scanning orchestration."""

import logging
from collections.abc import Iterator, Sequence
from collections.abc import Set as AbstractSet
from pathlib import Path
from typing import Final

from antlr4 import CommonTokenStream, InputStream, ParseTreeWalker
from antlr4.error.ErrorListener import ErrorListener

from .generated.HLASMCryptoLexer import HLASMCryptoLexer
from .generated.HLASMCryptoParser import HLASMCryptoParser
from .listener import HLASMCBOMListener
from .models import CryptoFinding
from .normalizer import normalize_hlasm

logger = logging.getLogger(__name__)

HLASM_EXTENSIONS: Final[frozenset[str]] = frozenset({".asm", ".hlasm", ".s", ".mac"})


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


def scan_hlasm_source(
    raw_source: str,
    *,
    file_path: str = "<memory>",
) -> list[CryptoFinding]:
    """Scan raw HLASM source text and return extracted cryptographic findings."""
    normalized_text, line_map = normalize_hlasm(raw_source)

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
    listener = HLASMCBOMListener(file_path=file_path, line_map=line_map)
    ParseTreeWalker().walk(listener, tree)
    return listener.findings


def scan_hlasm_file(path: Path, *, encoding: str = "utf-8") -> list[CryptoFinding]:
    """Read and scan a single HLASM source file."""
    raw_source = path.read_text(encoding=encoding, errors="replace")
    return scan_hlasm_source(raw_source, file_path=str(path))


def iter_hlasm_files(
    targets: Sequence[Path],
    *,
    extensions: AbstractSet[str] = HLASM_EXTENSIONS,
) -> Iterator[Path]:
    """Yield HLASM source files from file and directory targets.

    Raises FileNotFoundError if any target does not exist.
    """
    normalized_exts = frozenset(ext.lower() for ext in extensions)
    for target in targets:
        if not target.exists():
            msg = f"Target path does not exist: {target}"
            raise FileNotFoundError(msg)
        if target.is_dir():
            for file_path in sorted(target.rglob("*")):
                if file_path.is_file() and file_path.suffix.lower() in normalized_exts:
                    yield file_path
        elif target.is_file():
            yield target


__all__ = [
    "HLASM_EXTENSIONS",
    "iter_hlasm_files",
    "scan_hlasm_file",
    "scan_hlasm_source",
]
