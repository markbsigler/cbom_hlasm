from dataclasses import dataclass
from typing import Dict, List, Tuple


@dataclass
class LogicalLine:
    text: str
    start_line: int
    end_line: int


def normalize_hlasm(raw_source: str) -> Tuple[str, Dict[int, LogicalLine]]:
    """
    Normalizes fixed-record (80-byte) HLASM source:
      - Strips sequence numbers (cols 73-80)
      - Filters full-line comments ('*' in col 1, '.*' macro comments)
      - Folds continuation lines (non-blank col 72 -> continues at col 16)
      - Maps logical normalized line numbers back to original source line ranges
    """
    raw_lines = raw_source.splitlines()
    logical_lines: List[LogicalLine] = []

    buf = ""
    start_line = 1
    in_continuation = False

    for idx, raw_line in enumerate(raw_lines, start=1):
        padded = raw_line.ljust(80)

        if not in_continuation:
            stripped_lead = raw_line.lstrip()
            if raw_line.startswith("*") or stripped_lead.startswith(".*"):
                continue

        code_area = padded[:71]       # Columns 1-71
        cont_flag = padded[71]        # Column 72 (0-indexed 71)
        has_cont = cont_flag != " "

        if not in_continuation:
            start_line = idx
            buf = code_area.rstrip()
        else:
            cont_text = code_area[15:].rstrip()
            buf += cont_text

        if has_cont:
            in_continuation = True
        else:
            in_continuation = False
            logical_lines.append(
                LogicalLine(text=buf, start_line=start_line, end_line=idx)
            )
            buf = ""

    if buf:
        logical_lines.append(
            LogicalLine(text=buf, start_line=start_line, end_line=len(raw_lines))
        )

    line_map = {i + 1: ll for i, ll in enumerate(logical_lines)}
    normalized_text = "\n".join(ll.text for ll in logical_lines) + "\n"
    return normalized_text, line_map
