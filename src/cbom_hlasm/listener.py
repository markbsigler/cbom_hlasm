import re
from collections import deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .generated.HLASMCryptoListener import HLASMCryptoListener
from .generated.HLASMCryptoParser import HLASMCryptoParser
from .knowledge_base import (
    CPACF_DEFAULTS,
    CPACF_FUNCTION_CODES,
    ICSF_SERVICES,
    KEY_MATERIAL_LABEL_RE,
    RACF_SERVICES,
)
from .normalizer import LogicalLine


@dataclass
class CryptoFinding:
    asset_type: str  # "algorithm" | "related-crypto-material" | "protocol"
    name: str
    primitive: Optional[str] = None
    variant: Optional[str] = None
    mode: Optional[str] = None
    crypto_functions: List[str] = field(default_factory=list)
    material_type: Optional[str] = None
    file_path: str = ""
    line_numbers: List[int] = field(default_factory=list)
    symbols: List[str] = field(default_factory=list)
    context_snippet: str = ""


class HLASMCBOMListener(HLASMCryptoListener):
    def __init__(self, file_path: str, line_map: Dict[int, LogicalLine]):
        self.file_path = file_path
        self.line_map = line_map
        self.findings: List[CryptoFinding] = []
        self.recent_ops: deque[Tuple[str, List[str]]] = deque(maxlen=10)
        self.equ_symbols: Dict[str, int] = {}

    def _parse_immediate(self, token: str) -> Optional[int]:
        token = token.strip().upper()
        if token in self.equ_symbols:
            return self.equ_symbols[token]
        if token.isdigit():
            return int(token)
        if token.startswith("X'") and token.endswith("'"):
            return int(token[2:-1], 16)
        if token.startswith("B'") and token.endswith("'"):
            return int(token[2:-1], 2)
        return None

    def _resolve_r0_function_code(self) -> Optional[int]:
        r0_names = {"0", "R0"}
        for op, operands in reversed(self.recent_ops):
            if not operands:
                continue
            target = operands[0].upper()

            if op in {"LA", "LAY", "LHI", "LGHI", "LLILL", "LFI", "LGFI"} and target in r0_names:
                if len(operands) >= 2:
                    imm_part = operands[1].split("(")[0]
                    val = self._parse_immediate(imm_part)
                    if val is not None:
                        return val & 0x7F

            if op in {"XR", "SR", "SLR", "XGR", "SGR"} and len(operands) == 2:
                if operands[0].upper() in r0_names and operands[1].upper() in r0_names:
                    return 0

            if target in r0_names or op in {"BAL", "BALR", "BAS", "BASR", "BRAS", "BRASL", "SVC"}:
                break

        return None

    def enterStatement(self, ctx: HLASMCryptoParser.StatementContext):
        if not ctx.operation():
            return

        norm_line = ctx.start.line
        orig_info = self.line_map.get(norm_line)
        orig_lines = (
            list(range(orig_info.start_line, orig_info.end_line + 1))
            if orig_info
            else [norm_line]
        )
        snippet = orig_info.text.strip() if orig_info else ctx.getText().strip()

        label = ctx.label().getText().upper() if ctx.label() else ""
        op = ctx.operation().getText().upper()
        operands = (
            [o.getText().upper() for o in ctx.operandList().operand()]
            if ctx.operandList()
            else []
        )
        joined_operands = ",".join(operands)

        # Track EQU symbolic constants (e.g., AES128 EQU 18)
        if op == "EQU" and label and operands:
            val = self._parse_immediate(operands[0])
            if val is not None:
                self.equ_symbols[label] = val
            return

        # 1. CPACF Hardware Instructions
        if op in CPACF_DEFAULTS:
            func_code = self._resolve_r0_function_code()
            code_table = CPACF_FUNCTION_CODES.get(op, {})

            if func_code == 0:
                self.findings.append(
                    CryptoFinding(
                        asset_type="algorithm",
                        name=f"CPACF-{op}-Query",
                        primitive="other",
                        variant=f"{op}-Query",
                        crypto_functions=["other"],
                        file_path=self.file_path,
                        line_numbers=orig_lines,
                        symbols=[op],
                        context_snippet=snippet,
                    )
                )
            elif func_code in code_table:
                variant, primitive, mode, funcs = code_table[func_code]
                self.findings.append(
                    CryptoFinding(
                        asset_type="algorithm",
                        name=variant,
                        primitive=primitive,
                        variant=variant,
                        mode=mode,
                        crypto_functions=funcs,
                        file_path=self.file_path,
                        line_numbers=orig_lines,
                        symbols=[op, f"R0={func_code}"],
                        context_snippet=snippet,
                    )
                )
            else:
                name, primitive, mode, funcs = CPACF_DEFAULTS[op]
                self.findings.append(
                    CryptoFinding(
                        asset_type="algorithm",
                        name=name,
                        primitive=primitive,
                        variant=name,
                        mode=mode,
                        crypto_functions=funcs,
                        file_path=self.file_path,
                        line_numbers=orig_lines,
                        symbols=[op],
                        context_snippet=snippet,
                    )
                )

        # 2. ICSF Callable Services
        for svc_name, (desc, primitive, funcs) in ICSF_SERVICES.items():
            if svc_name in joined_operands:
                self.findings.append(
                    CryptoFinding(
                        asset_type="algorithm",
                        name=desc,
                        primitive=primitive,
                        variant=svc_name,
                        crypto_functions=funcs,
                        file_path=self.file_path,
                        line_numbers=orig_lines,
                        symbols=[op, svc_name],
                        context_snippet=snippet,
                    )
                )

        # 3. RACF / SAF Services (IRRSEQ00)
        for racf_svc, (desc, mat_type) in RACF_SERVICES.items():
            if racf_svc in joined_operands:
                self.findings.append(
                    CryptoFinding(
                        asset_type="related-crypto-material",
                        name=desc,
                        material_type=mat_type,
                        file_path=self.file_path,
                        line_numbers=orig_lines,
                        symbols=[op, racf_svc],
                        context_snippet=snippet,
                    )
                )

        # 4. System SSL (GSK*)
        if "GSK" in joined_operands and op in {
            "CALL", "LINK", "LOAD", "ATTACH", "DC", "L", "BASR", "BRASL"
        }:
            gsk_match = re.search(r"\bGSK[A-Z0-9_]+\b", joined_operands)
            if gsk_match:
                sym = gsk_match.group(0)
                self.findings.append(
                    CryptoFinding(
                        asset_type="protocol",
                        name=f"System-SSL ({sym})",
                        file_path=self.file_path,
                        line_numbers=orig_lines,
                        symbols=[op, sym],
                        context_snippet=snippet,
                    )
                )

        # 5. Hardcoded Keys / IVs in DC Statements
        if op == "DC" and label and KEY_MATERIAL_LABEL_RE.search(label):
            if any(prefix in joined_operands for prefix in ("X'", "XL", "C'", "CL")):
                mat_type = "iv" if "IV" in label or "NONCE" in label else "secret-key"
                self.findings.append(
                    CryptoFinding(
                        asset_type="related-crypto-material",
                        name=label,
                        material_type=mat_type,
                        file_path=self.file_path,
                        line_numbers=orig_lines,
                        symbols=[label, op],
                        context_snippet=snippet,
                    )
                )

        if op not in {"DC", "DS", "EQU", "CSECT", "DSECT", "USING", "DROP"}:
            self.recent_ops.append((op, operands))
