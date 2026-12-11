"""ANTLR4-based HLASM CycloneDX 1.6 CBOM scanner."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("cbom-hlasm")
except PackageNotFoundError:
    __version__ = "0.0.0.dev0"

from .cbom_builder import build_cyclonedx_cbom
from .models import ParseDiagnostic
from .normalizer import SourceFormat
from .policy import (
    PolicyAssessment,
    PolicyRuleId,
    RiskLevel,
    evaluate_finding,
    evaluate_findings,
    exceeds_threshold,
)
from .reporters import (
    build_markdown_report,
    build_sarif_report,
    merge_cyclonedx_cboms,
)
from .scanner import (
    ScanReport,
    iter_hlasm_files,
    scan_hlasm_file,
    scan_hlasm_source,
    scan_paths,
)
from .validation import validate_cyclonedx_cbom

__all__ = [
    "ParseDiagnostic",
    "PolicyAssessment",
    "PolicyRuleId",
    "RiskLevel",
    "ScanReport",
    "SourceFormat",
    "__version__",
    "build_cyclonedx_cbom",
    "build_markdown_report",
    "build_sarif_report",
    "evaluate_finding",
    "evaluate_findings",
    "exceeds_threshold",
    "iter_hlasm_files",
    "merge_cyclonedx_cboms",
    "scan_hlasm_file",
    "scan_hlasm_source",
    "scan_paths",
    "validate_cyclonedx_cbom",
]
