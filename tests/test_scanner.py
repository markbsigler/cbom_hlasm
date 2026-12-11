"""Tests for HLASM normalization, crypto scanning, CBOM serialization, and CLI."""

import json
from datetime import UTC, datetime
from itertools import count
from pathlib import Path

import pytest

from cbom_hlasm import __version__
from cbom_hlasm.cbom_builder import build_cyclonedx_cbom
from cbom_hlasm.cli import main, scan_hlasm_file
from cbom_hlasm.models import (
    AssetType,
    CipherMode,
    CryptoFinding,
    CryptoPrimitive,
    MaterialType,
)
from cbom_hlasm.normalizer import normalize_hlasm
from cbom_hlasm.scanner import scan_hlasm_source


def test_sample_paycrypt() -> None:
    sample = Path(__file__).resolve().parents[1] / "samples" / "paycrypt.hlasm"
    findings = scan_hlasm_file(sample)
    cbom = build_cyclonedx_cbom(findings, app_name="PAYROLL-CRYPTO")

    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert cbom["metadata"]["component"]["name"] == "PAYROLL-CRYPTO"
    assert cbom["metadata"]["tools"]["components"][0]["version"] == __version__

    names = {c["name"] for c in cbom["components"]}
    assert "AES-128-CBC" in names
    assert "SHA-512" in names
    assert "ICSF-HMAC" in names
    assert "RACF-R_datalib (IRRSEQ00)" in names
    assert "AESKEY" in names

    # Root application component must not be duplicated inside top-level components
    app_ref = cbom["metadata"]["component"]["bom-ref"]
    comp_refs = [c["bom-ref"] for c in cbom["components"]]
    assert app_ref not in comp_refs
    assert len(comp_refs) == len(set(comp_refs))
    assert cbom["dependencies"] == [{"ref": app_ref, "dependsOn": comp_refs}]


def test_normalize_hlasm_comments_continuations_and_eof() -> None:
    line1 = "* FULL-LINE COMMENT".ljust(72) + "00010000"
    line2 = "  .* MACRO COMMENT".ljust(72) + "00020000"
    line3 = "         CALL  CSNBHMAC,(A,".ljust(71) + "X00030000"
    line4 = "               B),VL".ljust(72) + "00040000"
    line5 = "         END   MOD".ljust(71) + "X00050000"
    raw = "\n".join([line1, line2, line3, line4, line5])

    normalized, line_map = normalize_hlasm(raw)

    assert "COMMENT" not in normalized
    assert "00030000" not in normalized
    assert line_map[1].text == "         CALL  CSNBHMAC,(A,B),VL"
    assert (line_map[1].start_line, line_map[1].end_line) == (3, 4)
    assert line_map[2].text == "         END   MOD"
    assert (line_map[2].start_line, line_map[2].end_line) == (5, 5)


@pytest.mark.parametrize(
    ("setup_insn", "expected_name"),
    [
        ("         LHI   R0,X'12'", "AES-128-CBC"),
        ("         LHI   R0,B'10100'", "AES-256-CBC"),
        ("         XR    R0,R0", "CPACF-KMC-Query"),
        ("         LHI   R0,X'ZZ'", "CPACF-KMC-BlockCipher"),
        ("         LHI   R0,B'2'", "CPACF-KMC-BlockCipher"),
    ],
)
def test_cpacf_r0_immediate_parsing_and_malformed_fallback(
    setup_insn: str, expected_name: str
) -> None:
    source = f"{setup_insn}\n         KMC   R2,R4\n"
    findings = scan_hlasm_source(source)

    assert len(findings) == 1
    assert findings[0].name == expected_name


def test_cpacf_r0_clobbered_by_branch_falls_back_to_default() -> None:
    source = "\n".join(
        [
            "         LHI   R0,18",
            "         BASR  R14,R15",
            "         KMC   R2,R4",
        ]
    )
    findings = scan_hlasm_source(source)

    assert len(findings) == 1
    assert findings[0].name == "CPACF-KMC-BlockCipher"


def test_lowercase_hlasm_is_parsed() -> None:
    source = "         la    r0,18\n         kmc   r2,r4\n"
    findings = scan_hlasm_source(source)

    assert len(findings) == 1
    assert findings[0].name == "AES-128-CBC"
    assert findings[0].mode is CipherMode.CBC


def test_icsf_racf_and_dc_avoid_substring_false_positives() -> None:
    source = "\n".join(
        [
            "         L     R1,MY_CSNBHMAC_LEN",
            "         L     R2,NOT_IRRSEQ00",
            "AES_PTR  DC    A(MAXLEN)",
            "KEY_PTR  DC    A(CALCLEN)",
            "AES_IV   DC    XL16'00112233445566778899AABBCCDDEEFF'",
            "         CALL  GSK_ENVIRONMENT_OPEN,(ENVHDL)",
        ]
    )
    findings = scan_hlasm_source(source)

    assert {(f.asset_type, f.name, f.material_type) for f in findings} == {
        (AssetType.RELATED_CRYPTO_MATERIAL, "AES_IV", MaterialType.IV),
        (AssetType.PROTOCOL, "System-SSL (GSK_ENVIRONMENT_OPEN)", None),
    }


def test_cbom_deduplicates_findings_and_supports_deterministic_hooks() -> None:
    f1 = CryptoFinding(
        asset_type=AssetType.ALGORITHM,
        name="AES-256-GCM",
        primitive=CryptoPrimitive.AE,
        variant="AES-256-GCM",
        mode=CipherMode.GCM,
        crypto_functions=("encrypt", "decrypt", "tag"),
        file_path="a.hlasm",
        line_numbers=(10,),
        symbols=("KMA", "R0=20"),
        context_snippet="KMA R2,R4,R6",
    )
    f2 = CryptoFinding(
        asset_type=AssetType.ALGORITHM,
        name="AES-256-GCM",
        primitive=CryptoPrimitive.AE,
        variant="AES-256-GCM",
        mode=CipherMode.GCM,
        crypto_functions=("encrypt", "decrypt", "tag"),
        file_path="b.hlasm",
        line_numbers=(42,),
        symbols=("KMA", "R0=20"),
        context_snippet="KMA R2,R4,R6",
    )
    counter = count(1)
    fixed_ts = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)

    cbom = build_cyclonedx_cbom(
        [f1, f2],
        app_name="TEST-APP",
        app_version="9.9.9",
        timestamp=fixed_ts,
        id_factory=lambda: f"id-{next(counter)}",
    )

    assert cbom["metadata"]["timestamp"] == "2026-01-02T03:04:05+00:00"
    assert cbom["metadata"]["component"]["bom-ref"] == "app-id-1"
    assert len(cbom["components"]) == 1
    comp = cbom["components"][0]
    assert comp["bom-ref"] == "crypto-id-2"
    assert len(comp["cryptoProperties"]["detectionContext"]) == 2
    assert cbom["dependencies"] == [{"ref": "app-id-1", "dependsOn": ["crypto-id-2"]}]


def test_cli_directory_scan_and_output_file(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "mod.hlasm").write_text(
        "         LHI   R0,2\n         KIMD  R2,R4\n", encoding="utf-8"
    )
    (src_dir / "ignore.txt").write_text("         CALL  CSNBHMAC\n", encoding="utf-8")
    out_file = tmp_path / "out.cbom.json"

    exit_code = main([str(src_dir), "--app-name", "DIR-APP", "-o", str(out_file)])

    assert exit_code == 0
    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert data["metadata"]["component"]["name"] == "DIR-APP"
    assert [c["name"] for c in data["components"]] == ["SHA-256"]


def test_cli_nonexistent_target_returns_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "does_not_exist.hlasm"

    exit_code = main([str(missing)])

    assert exit_code == 2
    assert "does not exist" in capsys.readouterr().err
