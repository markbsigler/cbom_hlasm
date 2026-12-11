"""ANTLR4 parse-tree listener extracting cryptographic findings from HLASM."""

import re
from collections import deque
from collections.abc import Mapping, Sequence
from typing import Final

from .generated.HLASMCryptoListener import HLASMCryptoListener
from .generated.HLASMCryptoParser import HLASMCryptoParser
from .knowledge_base import (
    CPACF_DEFAULTS,
    CPACF_FUNCTION_CODES,
    DC_VALUE_OPERAND_RE,
    GSK_SYMBOL_RE,
    ICSF_SERVICES,
    KEY_MATERIAL_LABEL_RE,
    RACF_SERVICES,
    CpacfSpec,
    classify_gsk_symbol,
)
from .models import (
    AssetType,
    CryptoFinding,
    CryptoPrimitive,
    ExecutionEnvironment,
    LogicalLine,
    MaterialType,
)

_R0_NAMES: Final = frozenset({"0", "R0"})
_R0_LOAD_OPS: Final = frozenset({"LA", "LAY", "LHI", "LGHI", "LLILL", "LFI", "LGFI"})
_R0_ZERO_OPS: Final = frozenset({"XR", "SR", "SLR", "XGR", "SGR"})
_R0_CLOBBER_OPS: Final = frozenset(
    {"BAL", "BALR", "BAS", "BASR", "BRAS", "BRASL", "SVC"}
)
_SYSTEM_SSL_OPS: Final = frozenset(
    {"CALL", "LINK", "LOAD", "ATTACH", "DC", "L", "BASR", "BRASL"}
)
_NON_EXEC_DIRECTIVES: Final = frozenset(
    {"DC", "DS", "EQU", "CSECT", "DSECT", "USING", "DROP"}
)
_MIN_BINARY_OPERANDS: Final = 2
_CPACF_FUNC_CODE_MASK: Final = 0x7F
_CPACF_DECRYPT_MODIFIER_BIT: Final = 0x80
_CPACF_BYTE_MASK: Final = 0xFF
_IDENTIFIER_RE: Final[re.Pattern[str]] = re.compile(r"\b[A-Z@#$_.][A-Z0-9@#$_.]*\b")


def _resolve_cpacf_functions(spec: CpacfSpec, *, is_decrypt: bool) -> tuple[str, ...]:
    if not spec.supports_decrypt_modifier:
        return spec.functions
    if spec.primitive is CryptoPrimitive.AE:
        return ("decrypt", "verify") if is_decrypt else ("encrypt", "tag")
    return ("decrypt",) if is_decrypt else ("encrypt",)


def _classify_material_type(label: str) -> MaterialType:
    if "NONCE" in label:
        return MaterialType.NONCE
    if "IV" in label:
        return MaterialType.INITIALIZATION_VECTOR
    if "SALT" in label:
        return MaterialType.SALT
    if "SEED" in label:
        return MaterialType.SEED
    return MaterialType.SECRET_KEY


class HLASMCBOMListener(HLASMCryptoListener):
    """Walks parsed HLASM statements and collects cryptographic asset findings."""

    def __init__(self, file_path: str, line_map: Mapping[int, LogicalLine]) -> None:
        self.file_path = file_path
        self.line_map = line_map
        self.findings: list[CryptoFinding] = []
        self.recent_ops: deque[tuple[str, tuple[str, ...]]] = deque(maxlen=10)
        self.equ_symbols: dict[str, int] = {}

    def _parse_immediate(self, token: str) -> int | None:
        normalized = token.strip().upper()
        if normalized in self.equ_symbols:
            return self.equ_symbols[normalized]
        try:
            if normalized.isdigit():
                return int(normalized)
            if normalized.startswith("X'") and normalized.endswith("'"):
                return int(normalized[2:-1], 16)
            if normalized.startswith("B'") and normalized.endswith("'"):
                return int(normalized[2:-1], 2)
        except ValueError:
            return None
        return None

    def _resolve_r0_raw_byte(self) -> int | None:
        for op, operands in reversed(self.recent_ops):
            if not operands:
                continue
            target = operands[0]

            if (
                op in _R0_LOAD_OPS
                and target in _R0_NAMES
                and len(operands) >= _MIN_BINARY_OPERANDS
            ):
                imm_part = operands[1].split("(")[0]
                val = self._parse_immediate(imm_part)
                if val is not None:
                    return val & _CPACF_BYTE_MASK

            if (
                op in _R0_ZERO_OPS
                and len(operands) == _MIN_BINARY_OPERANDS
                and target in _R0_NAMES
                and operands[1] in _R0_NAMES
            ):
                return 0

            if target in _R0_NAMES or op in _R0_CLOBBER_OPS:
                break

        return None

    def _resolve_source_location(
        self, ctx: HLASMCryptoParser.StatementContext
    ) -> tuple[tuple[int, ...], str]:
        norm_line: int = ctx.start.line
        orig_info = self.line_map.get(norm_line)
        if orig_info is not None:
            orig_lines = tuple(range(orig_info.start_line, orig_info.end_line + 1))
            snippet = orig_info.text.strip()
        else:
            orig_lines = (norm_line,)
            snippet = str(ctx.getText()).strip()
        return orig_lines, snippet

    def _check_cpacf(self, op: str, orig_lines: tuple[int, ...], snippet: str) -> None:
        if op not in CPACF_DEFAULTS:
            return

        raw_byte = self._resolve_r0_raw_byte()
        code_table = CPACF_FUNCTION_CODES.get(op, {})

        if raw_byte is not None and (raw_byte & _CPACF_FUNC_CODE_MASK) == 0:
            self.findings.append(
                CryptoFinding(
                    asset_type=AssetType.ALGORITHM,
                    name=f"CPACF-{op}-Query",
                    primitive=CryptoPrimitive.OTHER,
                    execution_environment=ExecutionEnvironment.HARDWARE,
                    crypto_functions=("other",),
                    properties=(("cbom:hlasm:cpacf-opcode", op),),
                    file_path=self.file_path,
                    line_numbers=orig_lines,
                    symbols=(op, "R0=0"),
                    context_snippet=snippet,
                )
            )
            return

        if raw_byte is not None and raw_byte in code_table:
            spec = code_table[raw_byte]
            symbols: tuple[str, ...] = (op, f"R0={raw_byte}")
            functions = _resolve_cpacf_functions(spec, is_decrypt=False)
            unresolved = False
        elif raw_byte is not None and (raw_byte & _CPACF_FUNC_CODE_MASK) in code_table:
            func_code = raw_byte & _CPACF_FUNC_CODE_MASK
            is_decrypt = bool(raw_byte & _CPACF_DECRYPT_MODIFIER_BIT)
            spec = code_table[func_code]
            symbols = (op, f"R0={raw_byte}")
            functions = _resolve_cpacf_functions(spec, is_decrypt=is_decrypt)
            unresolved = False
        else:
            spec = CPACF_DEFAULTS[op]
            symbols = (op,)
            functions = spec.functions
            unresolved = True

        props = (("cbom:hlasm:cpacf-opcode", op), *spec.extra_properties)
        self.findings.append(
            CryptoFinding(
                asset_type=AssetType.ALGORITHM,
                name=spec.variant,
                primitive=spec.primitive,
                parameter_set_id=spec.parameter_set_id,
                mode=spec.mode,
                curve=spec.curve,
                execution_environment=ExecutionEnvironment.HARDWARE,
                classical_security_level=spec.classical_security_level,
                nist_quantum_security_level=spec.nist_quantum_security_level,
                oid=spec.oid,
                crypto_functions=functions,
                unresolved=unresolved,
                properties=props,
                file_path=self.file_path,
                line_numbers=orig_lines,
                symbols=symbols,
                context_snippet=snippet,
            )
        )

    def _check_icsf(
        self,
        op: str,
        tokens: Sequence[str],
        orig_lines: tuple[int, ...],
        snippet: str,
    ) -> None:
        for token in tokens:
            spec = ICSF_SERVICES.get(token)
            if spec is None:
                continue
            self.findings.append(
                CryptoFinding(
                    asset_type=AssetType.ALGORITHM,
                    name=spec.name,
                    primitive=spec.primitive,
                    execution_environment=spec.execution_environment,
                    crypto_functions=spec.functions,
                    properties=(
                        ("cbom:hlasm:icsf-service", token),
                        ("cbom:hlasm:icsf-api", spec.api_family),
                        ("cbom:hlasm:addressing-mode", spec.addressing_mode),
                    ),
                    file_path=self.file_path,
                    line_numbers=orig_lines,
                    symbols=(op, token),
                    context_snippet=snippet,
                )
            )

    def _check_racf(
        self,
        op: str,
        tokens: Sequence[str],
        orig_lines: tuple[int, ...],
        snippet: str,
    ) -> None:
        for token in tokens:
            spec = RACF_SERVICES.get(token)
            if spec is None:
                continue
            self.findings.append(
                CryptoFinding(
                    asset_type=AssetType.RELATED_CRYPTO_MATERIAL,
                    name=spec.name,
                    material_type=spec.material_type,
                    properties=(
                        ("cbom:hlasm:racf-service", token),
                        ("cbom:hlasm:material-kind", spec.service_kind),
                    ),
                    file_path=self.file_path,
                    line_numbers=orig_lines,
                    symbols=(op, token),
                    context_snippet=snippet,
                )
            )

    def _check_system_ssl(
        self,
        op: str,
        joined_operands: str,
        orig_lines: tuple[int, ...],
        snippet: str,
    ) -> None:
        if op not in _SYSTEM_SSL_OPS or "GSK" not in joined_operands:
            return
        for sym in dict.fromkeys(GSK_SYMBOL_RE.findall(joined_operands)):
            gsk_spec = classify_gsk_symbol(sym)
            self.findings.append(
                CryptoFinding(
                    asset_type=gsk_spec.asset_type,
                    name=gsk_spec.name,
                    primitive=gsk_spec.primitive,
                    crypto_functions=gsk_spec.functions,
                    protocol_version=gsk_spec.protocol_version,
                    properties=(
                        ("cbom:hlasm:gsk-symbol", sym),
                        ("cbom:hlasm:gsk-category", gsk_spec.category),
                    ),
                    file_path=self.file_path,
                    line_numbers=orig_lines,
                    symbols=(op, sym),
                    context_snippet=snippet,
                )
            )

    def _check_hardcoded_material(
        self,
        label: str,
        op: str,
        operands: tuple[str, ...],
        orig_lines: tuple[int, ...],
        snippet: str,
    ) -> None:
        if op != "DC" or not label or not KEY_MATERIAL_LABEL_RE.search(label):
            return
        if not any(DC_VALUE_OPERAND_RE.match(operand) for operand in operands):
            return
        self.findings.append(
            CryptoFinding(
                asset_type=AssetType.RELATED_CRYPTO_MATERIAL,
                name=label,
                material_type=_classify_material_type(label),
                properties=(("cbom:hlasm:hardcoded", "true"),),
                file_path=self.file_path,
                line_numbers=orig_lines,
                symbols=(label, op),
                context_snippet=snippet,
            )
        )

    def enterStatement(self, ctx: HLASMCryptoParser.StatementContext) -> None:
        if not ctx.operation():
            return

        orig_lines, snippet = self._resolve_source_location(ctx)
        label = str(ctx.label().getText()).upper() if ctx.label() else ""
        op = str(ctx.operation().getText()).upper()
        operands = (
            tuple(str(o.getText()).upper() for o in ctx.operandList().operand())
            if ctx.operandList()
            else ()
        )

        # Track EQU symbolic constants (e.g., AES128 EQU 18)
        if op == "EQU" and label and operands:
            val = self._parse_immediate(operands[0])
            if val is not None:
                self.equ_symbols[label] = val
            return

        joined_operands = ",".join(operands)
        # Preserve token order while deduplicating within a single statement
        operand_tokens = tuple(dict.fromkeys(_IDENTIFIER_RE.findall(joined_operands)))

        self._check_cpacf(op, orig_lines, snippet)
        self._check_icsf(op, operand_tokens, orig_lines, snippet)
        self._check_racf(op, operand_tokens, orig_lines, snippet)
        self._check_system_ssl(op, joined_operands, orig_lines, snippet)
        self._check_hardcoded_material(label, op, operands, orig_lines, snippet)

        if op not in _NON_EXEC_DIRECTIVES:
            self.recent_ops.append((op, operands))


__all__ = ["CryptoFinding", "HLASMCBOMListener"]
