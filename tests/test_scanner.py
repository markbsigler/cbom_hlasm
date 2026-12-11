from pathlib import Path
from cbom_hlasm.cli import scan_hlasm_file
from cbom_hlasm.cbom_builder import build_cyclonedx_cbom


def test_sample_paycrypt():
    sample = Path(__file__).resolve().parents[1] / "samples" / "paycrypt.hlasm"
    findings = scan_hlasm_file(sample)
    cbom = build_cyclonedx_cbom(findings, app_name="PAYROLL-CRYPTO")

    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"

    names = {c["name"] for c in cbom["components"]}
    assert "AES-128-CBC" in names
    assert "SHA-512" in names
    assert "ICSF-HMAC" in names
    assert "RACF-R_datalib (IRRSEQ00)" in names
    assert "AESKEY" in names
