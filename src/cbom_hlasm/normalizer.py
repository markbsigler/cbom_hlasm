"""IBM HLASM source pre-lexer normalizer (fixed-80, free-format, and auto)."""

from enum import StrEnum
from typing import Final

from .models import LogicalLine

CARD_WIDTH: Final = 80
CODE_END_COL: Final = 71
CONTINUATION_COL_IDX: Final = 71
CONTINUATION_START_COL: Final = 15


class SourceFormat(StrEnum):
    """HLASM source layout mode."""

    AUTO = "auto"
    FIXED = "fixed"
    FREE = "free"


def _has_unclosed_quote(text: str) -> bool:
    """Return True if *text* ends inside an unclosed HLASM single-quoted literal."""
    in_quote = False
    idx = 0
    length = len(text)
    while idx < length:
        if text[idx] == "'":
            if in_quote and idx + 1 < length and text[idx + 1] == "'":
                idx += 2
                continue
            in_quote = not in_quote
        idx += 1
    return in_quote


def detect_source_format(raw_source: str) -> SourceFormat:
    """Heuristically choose FIXED (80-byte card) vs FREE format."""
    for raw_line in raw_source.splitlines():
        if raw_line.startswith("*") or raw_line.lstrip().startswith(".*"):
            continue
        if len(raw_line.rstrip()) > CARD_WIDTH:
            return SourceFormat.FREE
    return SourceFormat.FIXED


def _normalize_free(raw_lines: list[str]) -> list[LogicalLine]:
    logical_lines: list[LogicalLine] = []
    for idx, raw_line in enumerate(raw_lines, start=1):
        stripped_lead = raw_line.lstrip()
        if raw_line.startswith("*") or stripped_lead.startswith(".*"):
            continue
        logical_lines.append(
            LogicalLine(text=raw_line.rstrip(), start_line=idx, end_line=idx)
        )
    return logical_lines


def _normalize_fixed(raw_lines: list[str]) -> list[LogicalLine]:
    logical_lines: list[LogicalLine] = []
    chunks: list[str] = []
    start_line = 1
    in_continuation = False

    for idx, raw_line in enumerate(raw_lines, start=1):
        padded = raw_line.ljust(CARD_WIDTH)

        if not in_continuation:
            stripped_lead = raw_line.lstrip()
            if raw_line.startswith("*") or stripped_lead.startswith(".*"):
                continue

        code_area = padded[:CODE_END_COL]
        has_cont = padded[CONTINUATION_COL_IDX] != " "

        if not in_continuation:
            start_line = idx
            segment = (
                code_area
                if (has_cont and _has_unclosed_quote(code_area))
                else code_area.rstrip()
            )
            chunks = [segment]
        else:
            cont_slice = code_area[CONTINUATION_START_COL:]
            joined_so_far = "".join(chunks) + cont_slice
            segment = (
                cont_slice
                if (has_cont and _has_unclosed_quote(joined_so_far))
                else cont_slice.rstrip()
            )
            chunks.append(segment)

        if has_cont:
            in_continuation = True
        else:
            in_continuation = False
            logical_lines.append(
                LogicalLine(text="".join(chunks), start_line=start_line, end_line=idx)
            )
            chunks = []

    if in_continuation:
        logical_lines.append(
            LogicalLine(
                text="".join(chunks),
                start_line=start_line,
                end_line=len(raw_lines),
            )
        )

    return logical_lines


def normalize_hlasm(
    raw_source: str,
    *,
    source_format: SourceFormat = SourceFormat.AUTO,
) -> tuple[str, dict[int, LogicalLine]]:
    """Normalize HLASM source in fixed (80-byte), free, or auto-detected mode.

    - In fixed mode: strips cols 73-80 sequence numbers and folds col 72 continuations
      (preserving trailing spaces inside continued quoted literals)
    - Filters full-line comments ('*' in col 1, '.*' macro comments)
    - Maps logical normalized line numbers back to original source line ranges
    """
    effective_format = (
        detect_source_format(raw_source)
        if source_format is SourceFormat.AUTO
        else source_format
    )
    raw_lines = raw_source.splitlines()
    logical_lines = (
        _normalize_free(raw_lines)
        if effective_format is SourceFormat.FREE
        else _normalize_fixed(raw_lines)
    )

    line_map = dict(enumerate(logical_lines, start=1))
    normalized_text = "\n".join(ll.text for ll in logical_lines) + "\n"
    return normalized_text, line_map


__all__ = [
    "CARD_WIDTH",
    "CODE_END_COL",
    "CONTINUATION_COL_IDX",
    "CONTINUATION_START_COL",
    "LogicalLine",
    "SourceFormat",
    "detect_source_format",
    "normalize_hlasm",
]
