"""CycloneDX 1.6 Cryptography Bill of Materials (CBOM) serializer."""

import uuid
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from typing import NotRequired, TypeAlias, TypedDict

from . import __version__
from .models import (
    AssetType,
    CipherMode,
    CryptoFinding,
    CryptoPrimitive,
    MaterialType,
)


class PropertyDict(TypedDict):
    name: str
    value: str


class OccurrenceDict(TypedDict):
    location: str
    line: NotRequired[int]
    symbol: NotRequired[str]
    additionalContext: NotRequired[str]


class EvidenceDict(TypedDict):
    occurrences: list[OccurrenceDict]


class AlgorithmPropertiesDict(TypedDict):
    primitive: str
    parameterSetIdentifier: NotRequired[str]
    curve: NotRequired[str]
    executionEnvironment: NotRequired[str]
    implementationPlatform: str
    mode: NotRequired[str]
    padding: NotRequired[str]
    cryptoFunctions: list[str]
    classicalSecurityLevel: NotRequired[int]
    nistQuantumSecurityLevel: NotRequired[int]


class RelatedCryptoMaterialPropertiesDict(TypedDict):
    type: str
    size: NotRequired[int]


class ProtocolPropertiesDict(TypedDict):
    type: str
    version: NotRequired[str]


class CryptoPropertiesDict(TypedDict):
    assetType: str
    algorithmProperties: NotRequired[AlgorithmPropertiesDict]
    relatedCryptoMaterialProperties: NotRequired[RelatedCryptoMaterialPropertiesDict]
    protocolProperties: NotRequired[ProtocolPropertiesDict]
    oid: NotRequired[str]


ApplicationComponentDict = TypedDict(
    "ApplicationComponentDict",
    {
        "bom-ref": str,
        "type": str,
        "name": str,
        "version": str,
    },
)

CryptoAssetComponentDict = TypedDict(
    "CryptoAssetComponentDict",
    {
        "bom-ref": str,
        "type": str,
        "name": str,
        "cryptoProperties": CryptoPropertiesDict,
        "evidence": EvidenceDict,
        "properties": NotRequired[list[PropertyDict]],
    },
)


class ToolComponentDict(TypedDict):
    type: str
    name: str
    version: str


class ToolsDict(TypedDict):
    components: list[ToolComponentDict]


class MetadataDict(TypedDict):
    timestamp: str
    tools: ToolsDict
    component: ApplicationComponentDict
    properties: NotRequired[list[PropertyDict]]


class DependencyDict(TypedDict):
    ref: str
    dependsOn: list[str]


class CycloneDXCBOMDict(TypedDict):
    bomFormat: str
    specVersion: str
    serialNumber: str
    version: int
    metadata: MetadataDict
    components: list[CryptoAssetComponentDict]
    dependencies: list[DependencyDict]


FindingKey: TypeAlias = tuple[
    AssetType,
    str,
    CryptoPrimitive | None,
    str | None,
    CipherMode | None,
    str | None,
    str | None,
    MaterialType | None,
    int | None,
    str | None,
]


def _default_id_factory() -> str:
    return str(uuid.uuid4())


def _build_occurrence(finding: CryptoFinding) -> OccurrenceDict:
    occurrence: OccurrenceDict = {"location": finding.file_path or "<memory>"}
    if finding.line_numbers:
        occurrence["line"] = finding.line_numbers[0]
    if finding.symbols:
        occurrence["symbol"] = ", ".join(finding.symbols)

    context_parts: list[str] = []
    if finding.csect:
        context_parts.append(f"CSECT={finding.csect}")
    if len(finding.line_numbers) > 1:
        context_parts.append(
            f"lines={finding.line_numbers[0]}-{finding.line_numbers[-1]}"
        )
    if finding.context_snippet:
        context_parts.append(finding.context_snippet)
    if context_parts:
        occurrence["additionalContext"] = " | ".join(context_parts)
    return occurrence


def _build_algorithm_properties(finding: CryptoFinding) -> AlgorithmPropertiesDict:
    algo_props: AlgorithmPropertiesDict = {
        "primitive": (finding.primitive or CryptoPrimitive.OTHER).value,
        "implementationPlatform": "s390x",
        "cryptoFunctions": list(finding.crypto_functions) or ["other"],
    }
    if finding.parameter_set_id is not None:
        algo_props["parameterSetIdentifier"] = finding.parameter_set_id
    if finding.curve is not None:
        algo_props["curve"] = finding.curve
    if finding.execution_environment is not None:
        algo_props["executionEnvironment"] = finding.execution_environment.value
    if finding.mode is not None:
        algo_props["mode"] = finding.mode.value
    if finding.padding is not None:
        algo_props["padding"] = finding.padding
    if finding.classical_security_level is not None:
        algo_props["classicalSecurityLevel"] = finding.classical_security_level
    if finding.nist_quantum_security_level is not None:
        algo_props["nistQuantumSecurityLevel"] = finding.nist_quantum_security_level
    return algo_props


def _build_crypto_properties(finding: CryptoFinding) -> CryptoPropertiesDict:
    crypto_props: CryptoPropertiesDict = {"assetType": finding.asset_type.value}

    if finding.asset_type is AssetType.ALGORITHM:
        crypto_props["algorithmProperties"] = _build_algorithm_properties(finding)
    elif finding.asset_type is AssetType.RELATED_CRYPTO_MATERIAL:
        mat_props: RelatedCryptoMaterialPropertiesDict = {
            "type": (finding.material_type or MaterialType.OTHER).value
        }
        if finding.material_size_bits is not None:
            mat_props["size"] = finding.material_size_bits
        crypto_props["relatedCryptoMaterialProperties"] = mat_props
    elif finding.asset_type is AssetType.PROTOCOL:
        proto_props: ProtocolPropertiesDict = {"type": "tls"}
        if finding.protocol_version is not None:
            proto_props["version"] = finding.protocol_version
        crypto_props["protocolProperties"] = proto_props

    if finding.oid is not None:
        crypto_props["oid"] = finding.oid
    return crypto_props


def _merge_component(
    existing: CryptoAssetComponentDict,
    finding: CryptoFinding,
    occurrence: OccurrenceDict,
) -> None:
    occurrences = existing["evidence"]["occurrences"]
    occ_sig = (
        occurrence.get("location"),
        occurrence.get("line"),
        occurrence.get("symbol"),
        occurrence.get("additionalContext"),
    )
    existing_sigs = {
        (
            o.get("location"),
            o.get("line"),
            o.get("symbol"),
            o.get("additionalContext"),
        )
        for o in occurrences
    }
    if occ_sig not in existing_sigs:
        occurrences.append(occurrence)

    if finding.asset_type is AssetType.ALGORITHM and finding.crypto_functions:
        algo = existing["cryptoProperties"].get("algorithmProperties")
        if algo is not None:
            merged_funcs = list(
                dict.fromkeys([*algo["cryptoFunctions"], *finding.crypto_functions])
            )
            algo["cryptoFunctions"] = merged_funcs

    if finding.properties:
        existing_props = existing.setdefault("properties", [])
        seen = {(p["name"], p["value"]) for p in existing_props}
        for name, value in finding.properties:
            if (name, value) not in seen:
                existing_props.append({"name": name, "value": value})
                seen.add((name, value))


def build_cyclonedx_cbom(  # noqa: PLR0913
    findings: Iterable[CryptoFinding],
    app_name: str = "zOS-HLASM-Application",
    app_version: str = "1.0.0",
    *,
    timestamp: datetime | None = None,
    id_factory: Callable[[], str] = _default_id_factory,
    metadata_properties: Iterable[tuple[str, str]] = (),
) -> CycloneDXCBOMDict:
    """Build a CycloneDX 1.6-compliant CBOM document from crypto findings."""
    app_ref = f"app-{id_factory()}"
    app_component: ApplicationComponentDict = {
        "bom-ref": app_ref,
        "type": "application",
        "name": app_name,
        "version": app_version,
    }
    depends_on: list[str] = []
    grouped: dict[FindingKey, CryptoAssetComponentDict] = {}

    for finding in findings:
        key: FindingKey = (
            finding.asset_type,
            finding.name,
            finding.primitive,
            finding.parameter_set_id,
            finding.mode,
            finding.curve,
            finding.padding,
            finding.material_type,
            finding.material_size_bits,
            finding.protocol_version,
        )
        occurrence = _build_occurrence(finding)

        if key in grouped:
            _merge_component(grouped[key], finding, occurrence)
            continue

        comp_ref = f"crypto-{id_factory()}"
        comp: CryptoAssetComponentDict = {
            "bom-ref": comp_ref,
            "type": "cryptographic-asset",
            "name": finding.name,
            "cryptoProperties": _build_crypto_properties(finding),
            "evidence": {"occurrences": [occurrence]},
        }
        if finding.properties:
            comp["properties"] = [
                {"name": k, "value": v} for k, v in dict.fromkeys(finding.properties)
            ]

        grouped[key] = comp
        depends_on.append(comp_ref)

    bom_timestamp = (timestamp or datetime.now(UTC)).isoformat()
    metadata: MetadataDict = {
        "timestamp": bom_timestamp,
        "tools": {
            "components": [
                {
                    "type": "application",
                    "name": "cbom-hlasm",
                    "version": __version__,
                }
            ]
        },
        "component": app_component,
    }
    meta_props_list: list[PropertyDict] = [
        {"name": k, "value": v} for k, v in metadata_properties
    ]
    if meta_props_list:
        metadata["properties"] = meta_props_list

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{id_factory()}",
        "version": 1,
        "metadata": metadata,
        "components": list(grouped.values()),
        "dependencies": [{"ref": app_ref, "dependsOn": depends_on}],
    }


__all__ = ["CycloneDXCBOMDict", "build_cyclonedx_cbom"]
