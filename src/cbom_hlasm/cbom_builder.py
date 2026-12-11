import uuid
from datetime import datetime, timezone
from typing import Dict, List, Tuple

from .listener import CryptoFinding


def build_cyclonedx_cbom(
    findings: List[CryptoFinding],
    app_name: str = "zOS-HLASM-Application",
    app_version: str = "1.0.0",
) -> dict:
    app_ref = f"app-{uuid.uuid4()}"
    components = [
        {
            "bom-ref": app_ref,
            "type": "application",
            "name": app_name,
            "version": app_version,
        }
    ]
    dependencies = [{"ref": app_ref, "dependsOn": []}]
    grouped: Dict[Tuple, dict] = {}

    for f in findings:
        key = (f.asset_type, f.name, f.primitive, f.variant, f.mode, f.material_type)
        det_ctx = {
            "filePath": f.file_path,
            "lineNumbers": f.line_numbers,
            "symbols": f.symbols,
            "additionalContext": f.context_snippet,
        }

        if key in grouped:
            grouped[key]["cryptoProperties"]["detectionContext"].append(det_ctx)
            continue

        comp_ref = f"crypto-{uuid.uuid4()}"
        crypto_props: dict = {
            "assetType": f.asset_type,
            "detectionContext": [det_ctx],
        }

        if f.asset_type == "algorithm":
            algo_props: dict = {
                "primitive": f.primitive or "other",
                "variant": f.variant or f.name,
                "implementationPlatform": "s390x",
                "cryptoFunctions": f.crypto_functions or ["other"],
            }
            if f.mode:
                algo_props["mode"] = f.mode
            crypto_props["algorithmProperties"] = algo_props

        elif f.asset_type == "related-crypto-material":
            crypto_props["relatedCryptoMaterialProperties"] = {
                "type": f.material_type or "other"
            }

        elif f.asset_type == "protocol":
            crypto_props["protocolProperties"] = {
                "type": "tls"
            }

        comp = {
            "bom-ref": comp_ref,
            "type": "crypto-asset",
            "name": f.name,
            "cryptoProperties": crypto_props,
        }
        grouped[key] = comp
        dependencies[0]["dependsOn"].append(comp_ref)

    components.extend(grouped.values())

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "cbom-hlasm",
                        "version": "0.1.0",
                    }
                ]
            },
            "component": components[0],
        },
        "components": components,
        "dependencies": dependencies,
    }
