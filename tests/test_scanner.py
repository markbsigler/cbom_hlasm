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
from cbom_hlasm.validation import validate_cyclonedx_cbom


def test_sample_paycrypt() -> None:
    sample = Path(__file__).resolve().parents[1] / "samples" / "paycrypt.hlasm"
    findings = scan_hlasm_file(sample)
    cbom = build_cyclonedx_cbom(findings, app_name="PAYROLL-CRYPTO")

    assert validate_cyclonedx_cbom(cbom) == []
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert cbom["metadata"]["component"]["name"] == "PAYROLL-CRYPTO"
    assert cbom["metadata"]["tools"]["components"][0]["version"] == __version__

    assert all(c["type"] == "cryptographic-asset" for c in cbom["components"])
    names = {c["name"] for c in cbom["components"]}
    assert "AES-128-CBC" in names
    assert "SHA-512" in names
    assert "ICSF-HMAC" in names
    assert "RACF-R_datalib (IRRSDL00)" in names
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
            "         L     R2,NOT_IRRSDL00",
            "AES_PTR  DC    A(MAXLEN)",
            "KEY_PTR  DC    A(CALCLEN)",
            "AES_IV   DC    XL16'00112233445566778899AABBCCDDEEFF'",
            "         CALL  GSK_ENVIRONMENT_OPEN,(ENVHDL)",
        ]
    )
    findings = scan_hlasm_source(source)

    assert {(f.asset_type, f.name, f.material_type) for f in findings} == {
        (
            AssetType.RELATED_CRYPTO_MATERIAL,
            "AES_IV",
            MaterialType.INITIALIZATION_VECTOR,
        ),
        (AssetType.PROTOCOL, "System-SSL (GSK_ENVIRONMENT_OPEN)", None),
    }


def test_cpacf_decrypt_modifier_bit_and_xts_schema_compliance() -> None:
    source = "\n".join(
        [
            "         LHI   R0,X'12'",
            "         KMC   R2,R4",
            "         LHI   R0,X'92'",
            "         KMC   R2,R4",
            "         LHI   R0,X'94'",
            "         KMA   R2,R4,R6",
            "         LHI   R0,50",
            "         KM    R2,R4",
        ]
    )
    findings = scan_hlasm_source(source)

    assert findings[0].name == "AES-128-CBC"
    assert findings[0].crypto_functions == ("encrypt",)
    assert findings[1].name == "AES-128-CBC"
    assert findings[1].crypto_functions == ("decrypt",)
    assert findings[2].name == "AES-256-GCM"
    assert findings[2].crypto_functions == ("decrypt", "verify")
    assert findings[3].name == "AES-128-XTS"
    assert findings[3].mode is CipherMode.OTHER

    cbom = build_cyclonedx_cbom(findings)
    assert validate_cyclonedx_cbom(cbom) == []
    # Merged AES-128-CBC component aggregates both encrypt and decrypt functions
    aes_cbc = next(c for c in cbom["components"] if c["name"] == "AES-128-CBC")
    assert aes_cbc["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"] == [
        "encrypt",
        "decrypt",
    ]


def test_racf_datalib_admin_and_pkiserv_services() -> None:
    source = "\n".join(
        [
            "         CALL  IRRSDL00,(PARM)",
            "         CALL  IRRSDL64,(PARM)",
            "         CALL  IRRSEQ00,(PARM)",
            "         CALL  IRRSPX00,(PARM)",
        ]
    )
    findings = scan_hlasm_source(source)
    names = {f.name for f in findings}
    assert names == {
        "RACF-R_datalib (IRRSDL00)",
        "RACF-R_datalib (IRRSDL64)",
        "RACF-R_admin (IRRSEQ00)",
        "RACF-R_PKIServ (IRRSPX00)",
    }
    cbom = build_cyclonedx_cbom(findings)
    assert validate_cyclonedx_cbom(cbom) == []


def test_phase2_extended_cpacf_instructions_and_pqc_metadata() -> None:
    source = "\n".join(
        [
            "         LHI   R0,X'1A'",
            "         KMF   R2,R4",
            "         LHI   R0,X'94'",
            "         KMO   R2,R4",
            "         LHI   R0,X'03'",
            "         PRNO  R2,R4",
            "         LHI   R0,X'83'",
            "         PRNO  R2,R4",
            "         LHI   R0,X'72'",
            "         PRNO  R2,R4",
            "         LHI   R0,X'09'",
            "         KDSA  R0,R2",
            "         LHI   R0,X'28'",
            "         KDSA  R0,R2",
            "         LHI   R0,X'24'",
            "         KLMD  R0,R2",
            "         LHI   R0,X'71'",
            "         KMAC  R0,R2",
            "         LHI   R0,X'50'",
            "         PCC",
            "         LHI   R0,X'14'",
            "         PCKMO",
        ]
    )
    findings = scan_hlasm_source(source)
    by_name = {f.name: f for f in findings}

    assert "AES-128-CFB" in by_name
    assert ("cbom:hlasm:key-protection", "protected") in by_name[
        "AES-128-CFB"
    ].properties
    assert by_name["AES-256-OFB"].crypto_functions == ("decrypt",)
    assert by_name["SHA-512-DRNG"].primitive is CryptoPrimitive.DRBG
    assert by_name["CPACF-TRNG"].primitive is CryptoPrimitive.DRBG
    assert by_name["ECDSA-P256"].curve == "secp256r1"
    assert by_name["ECDSA-P256"].nist_quantum_security_level == 0
    assert by_name["Ed25519"].curve == "edwards25519"
    assert by_name["Ed25519"].oid == "1.3.101.112"
    assert by_name["SHAKE-128"].primitive is CryptoPrimitive.XOF
    assert by_name["HMAC-SHA-256"].oid == "1.2.840.113549.2.9"
    assert by_name["X25519"].primitive is CryptoPrimitive.KEY_AGREE
    assert by_name["PCKMO-AES-256-KeyWrap"].nist_quantum_security_level == 5

    cbom = build_cyclonedx_cbom(findings)
    assert validate_cyclonedx_cbom(cbom) == []


def test_phase2_icsf_64bit_pkcs11_and_system_ssl_enrichment() -> None:
    source = "\n".join(
        [
            "         CALL  CSNESAE,(PARMS)",
            "         CALL  CSNFDSG,(PARMS)",
            "         CALL  CSFPSKE,(PARMS)",
            "         CALL  CSFPPKS6,(PARMS)",
            "         CALL  GSK_ATTRIBUTE_SET_ENUM,(HDL,GSK_PROTOCOL_TLSV1_3)",
            "         CALL  GSK_OPEN_KEYRING,(RING)",
            "         CALL  GSK_SIGN_DATA,(PARMS)",
        ]
    )
    findings = scan_hlasm_source(source)
    by_name = {f.name: f for f in findings}

    assert "ICSF-Symmetric-Alg-Encipher" in by_name
    assert ("cbom:hlasm:addressing-mode", "64-bit") in by_name[
        "ICSF-Symmetric-Alg-Encipher"
    ].properties
    assert "ICSF-Digital-Sig-Gen" in by_name
    assert "ICSF-PKCS11-Secret-Key-Encrypt" in by_name
    assert ("cbom:hlasm:icsf-api", "pkcs11") in by_name[
        "ICSF-PKCS11-Private-Key-Sign"
    ].properties
    assert (
        by_name["System-SSL TLS 1.3 (GSK_PROTOCOL_TLSV1_3)"].protocol_version == "1.3"
    )
    assert (
        by_name["System-SSL PKI (GSK_OPEN_KEYRING)"].asset_type is AssetType.CERTIFICATE
    )
    assert (
        by_name["System-SSL Signature (GSK_SIGN_DATA)"].primitive
        is CryptoPrimitive.SIGNATURE
    )

    cbom = build_cyclonedx_cbom(findings)
    assert validate_cyclonedx_cbom(cbom) == []


def test_cbom_deduplicates_findings_and_supports_deterministic_hooks() -> None:
    f1 = CryptoFinding(
        asset_type=AssetType.ALGORITHM,
        name="AES-256-GCM",
        primitive=CryptoPrimitive.AE,
        parameter_set_id="256",
        mode=CipherMode.GCM,
        crypto_functions=("encrypt", "tag"),
        file_path="a.hlasm",
        line_numbers=(10,),
        symbols=("KMA", "R0=20"),
        context_snippet="KMA R2,R4,R6",
    )
    f2 = CryptoFinding(
        asset_type=AssetType.ALGORITHM,
        name="AES-256-GCM",
        primitive=CryptoPrimitive.AE,
        parameter_set_id="256",
        mode=CipherMode.GCM,
        crypto_functions=("decrypt", "verify"),
        file_path="b.hlasm",
        line_numbers=(42,),
        symbols=("KMA", "R0=148"),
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
    assert len(comp["evidence"]["occurrences"]) == 2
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
