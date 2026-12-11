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


class DetectionContextDict(TypedDict):
    filePath: str
    lineNumbers: list[int]
    symbols: list[str]
    additionalContext: str


class AlgorithmPropertiesDict(TypedDict):
    primitive: str
    variant: str
    implementationPlatform: str
    cryptoFunctions: list[str]
    mode: NotRequired[str]


class RelatedCryptoMaterialPropertiesDict(TypedDict):
    type: str


class ProtocolPropertiesDict(TypedDict):
    type: str


class CryptoPropertiesDict(TypedDict):
    assetType: str
    detectionContext: list[DetectionContextDict]
    algorithmProperties: NotRequired[AlgorithmPropertiesDict]
    relatedCryptoMaterialProperties: NotRequired[RelatedCryptoMaterialPropertiesDict]
    protocolProperties: NotRequired[ProtocolPropertiesDict]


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
    MaterialType | None,
]


def _default_id_factory() -> str:
    return str(uuid.uuid4())


def build_cyclonedx_cbom(
    findings: Iterable[CryptoFinding],
    app_name: str = "zOS-HLASM-Application",
    app_version: str = "1.0.0",
    *,
    timestamp: datetime | None = None,
    id_factory: Callable[[], str] = _default_id_factory,
) -> CycloneDXCBOMDict:
    """Build a CycloneDX 1.6 CBOM document from extracted crypto findings."""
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
            finding.variant,
            finding.mode,
            finding.material_type,
        )
        det_ctx: DetectionContextDict = {
            "filePath": finding.file_path,
            "lineNumbers": list(finding.line_numbers),
            "symbols": list(finding.symbols),
            "additionalContext": finding.context_snippet,
        }

        if key in grouped:
            grouped[key]["cryptoProperties"]["detectionContext"].append(det_ctx)
            continue

        comp_ref = f"crypto-{id_factory()}"
        crypto_props: CryptoPropertiesDict = {
            "assetType": finding.asset_type.value,
            "detectionContext": [det_ctx],
        }

        if finding.asset_type is AssetType.ALGORITHM:
            algo_props: AlgorithmPropertiesDict = {
                "primitive": (finding.primitive or CryptoPrimitive.OTHER).value,
                "variant": finding.variant or finding.name,
                "implementationPlatform": "s390x",
                "cryptoFunctions": list(finding.crypto_functions) or ["other"],
            }
            if finding.mode is not None:
                algo_props["mode"] = finding.mode.value
            crypto_props["algorithmProperties"] = algo_props

        elif finding.asset_type is AssetType.RELATED_CRYPTO_MATERIAL:
            crypto_props["relatedCryptoMaterialProperties"] = {
                "type": (finding.material_type or MaterialType.OTHER).value
            }

        elif finding.asset_type is AssetType.PROTOCOL:
            crypto_props["protocolProperties"] = {"type": "tls"}

        comp: CryptoAssetComponentDict = {
            "bom-ref": comp_ref,
            "type": "crypto-asset",
            "name": finding.name,
            "cryptoProperties": crypto_props,
        }
        grouped[key] = comp
        depends_on.append(comp_ref)

    bom_timestamp = (timestamp or datetime.now(UTC)).isoformat()

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{id_factory()}",
        "version": 1,
        "metadata": {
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
        },
        "components": list(grouped.values()),
        "dependencies": [{"ref": app_ref, "dependsOn": depends_on}],
    }


__all__ = ["CycloneDXCBOMDict", "build_cyclonedx_cbom"]
