"""Fixed-column IBM HLASM source pre-lexer normalizer."""

from typing import Final

from .models import LogicalLine

CARD_WIDTH: Final = 80
CODE_END_COL: Final = 71
CONTINUATION_COL_IDX: Final = 71
CONTINUATION_START_COL: Final = 15


def normalize_hlasm(raw_source: str) -> tuple[str, dict[int, LogicalLine]]:
    """Normalize fixed-record (80-byte) HLASM source.

    - Strips sequence numbers (columns 73-80)
    - Filters full-line comments ('*' in col 1, '.*' macro comments)
    - Folds continuation lines (non-blank col 72 -> continues at col 16)
    - Maps logical normalized line numbers back to original source line ranges
    """
    raw_lines = raw_source.splitlines()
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
            chunks = [code_area.rstrip()]
        else:
            chunks.append(code_area[CONTINUATION_START_COL:].rstrip())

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

    line_map = dict(enumerate(logical_lines, start=1))
    normalized_text = "\n".join(ll.text for ll in logical_lines) + "\n"
    return normalized_text, line_map


__all__ = [
    "CARD_WIDTH",
    "CODE_END_COL",
    "CONTINUATION_COL_IDX",
    "CONTINUATION_START_COL",
    "LogicalLine",
    "normalize_hlasm",
]
