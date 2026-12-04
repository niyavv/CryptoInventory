"""CBOM-inspired JSON report.

The structure borrows names from the CycloneDX 1.6 Cryptography Bill of Materials
(``components``, ``bom-ref``, ``cryptoProperties.assetType``,
``algorithmProperties.primitive``, ``evidence.occurrences``) but it is **not** a
CycloneDX document and must not be presented as one. The differences are listed
in :data:`STANDARD_DEVIATIONS` and embedded in every report.
"""

from __future__ import annotations

import json
import uuid
from collections import Counter
from typing import Any

from cryptoinventory import __version__
from cryptoinventory.models import (
    CryptoAsset,
    Finding,
    FindingCategory,
    LibraryComponent,
    Occurrence,
    RiskLevel,
    ScanResult,
)

REPORT_FORMAT = "cryptoinventory-cbom"
REPORT_FORMAT_VERSION = "1.0"

STANDARD_DEVIATIONS: tuple[str, ...] = (
    "Not a CycloneDX document: 'bomFormat'/'specVersion' are intentionally absent and the "
    "report is not validated against the CycloneDX schema.",
    "'findings' (risk assessments) has no CycloneDX CBOM equivalent; CycloneDX would model "
    "these as 'vulnerabilities' with a different structure.",
    "Algorithm parameters are reported in a free-form 'parameters' map instead of the typed "
    "CycloneDX fields (parameterSetIdentifier, curve, mode, padding, ...).",
    "'quantumVulnerable' is a boolean simplification; CycloneDX uses "
    "'nistQuantumSecurityLevel' and 'classicalSecurityLevel', which are not computed.",
    "Only algorithm assets and libraries are inventoried; certificates, keys, protocols and "
    "related-crypto-material assets are not discovered.",
    "Some primitives are approximate: 'unknown' is used for EC key generation whose "
    "purpose (signature vs. key agreement) cannot be determined statically.",
    "Occurrence locations are paths relative to the scan root; no purl, version or "
    "dependency information is resolved for libraries.",
)


def _occurrence(occurrence: Occurrence) -> dict[str, Any]:
    return {
        "location": occurrence.file,
        "line": occurrence.line,
        "column": occurrence.column,
        "detectionMethod": occurrence.method.value,
        "api": occurrence.api,
        "confidence": occurrence.confidence.value,
    }


def _asset(asset: CryptoAsset) -> dict[str, Any]:
    return {
        "type": "cryptographic-asset",
        "bom-ref": asset.bom_ref,
        "name": asset.name,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": asset.primitive,
                "parameters": asset.parameters,
                "quantumVulnerable": asset.quantum_vulnerable,
            },
        },
        "libraries": asset.libraries,
        "evidence": {"occurrences": [_occurrence(o) for o in asset.occurrences]},
    }


def _library(library: LibraryComponent) -> dict[str, Any]:
    return {
        "type": "library",
        "bom-ref": library.bom_ref,
        "name": library.name,
        "modules": library.modules,
        "evidence": {"occurrences": [_occurrence(o) for o in library.occurrences]},
    }


def _finding(finding: Finding) -> dict[str, Any]:
    return {
        "id": finding.finding_id,
        "ruleId": finding.rule_id,
        "title": finding.title,
        "algorithm": finding.algorithm,
        "library": finding.library,
        "api": finding.api,
        "location": {"file": finding.file, "line": finding.line, "column": finding.column},
        "detectionMethod": finding.method.value,
        "risk": finding.risk.value,
        "category": finding.category.value,
        "confidence": finding.confidence.value,
        "explanation": finding.explanation,
        "remediation": finding.remediation,
        "cwe": list(finding.cwe),
        "references": list(finding.references),
        "assetRef": finding.asset_ref,
        "contextEvidence": list(finding.context_evidence),
        "snippet": finding.snippet,
    }


def filter_findings(findings: list[Finding], min_risk: RiskLevel) -> list[Finding]:
    """Keep findings at or above ``min_risk``."""
    return [f for f in findings if f.risk.rank >= min_risk.rank]


def summarize(findings: list[Finding], result: ScanResult) -> dict[str, Any]:
    """Compute the risk summary block."""
    by_risk = Counter(f.risk.value for f in findings)
    by_category = Counter(f.category.value for f in findings)
    highest = max(findings, key=lambda f: f.risk.rank).risk.value if findings else None
    return {
        "totalFindings": len(findings),
        "byRisk": {level.value: by_risk.get(level.value, 0) for level in RiskLevel},
        "byCategory": {c.value: by_category.get(c.value, 0) for c in FindingCategory},
        "highestRisk": highest,
        "totalAssets": len(result.assets),
        "totalLibraries": len(result.libraries),
        "quantumVulnerableAssets": sum(1 for a in result.assets if a.quantum_vulnerable),
    }


def build_report(result: ScanResult, min_risk: RiskLevel = RiskLevel.INFO) -> dict[str, Any]:
    """Build the report as a JSON-serialisable dictionary."""
    findings = filter_findings(result.findings, min_risk)
    return {
        "reportFormat": REPORT_FORMAT,
        "reportFormatVersion": REPORT_FORMAT_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "metadata": {
            "timestamp": result.started_at.isoformat().replace("+00:00", "Z"),
            "tool": {"name": "CryptoInventory", "version": __version__},
            "project": {"name": result.project_name, "bom-ref": "project"},
            "scan": {
                "filesScanned": result.files_scanned,
                "filesSkipped": len(result.skipped),
                "filesWithErrors": len(result.errors),
                "durationSeconds": result.duration_seconds,
                "ignoredNonSecurityRandomCalls": result.ignored_random_calls,
                "minimumReportedRisk": min_risk.value,
                "configuration": result.configuration,
            },
            "standard": {
                "inspiredBy": "CycloneDX 1.6 Cryptography Bill of Materials (CBOM)",
                "compliant": False,
                "deviations": list(STANDARD_DEVIATIONS),
            },
        },
        "components": [_asset(a) for a in result.assets] + [_library(lib) for lib in result.libraries],
        "findings": [_finding(f) for f in findings],
        "summary": summarize(findings, result),
        "errors": [{"file": e.file, "kind": e.kind, "message": e.message} for e in result.errors],
        "skipped": [{"file": s.file, "reason": s.reason} for s in result.skipped],
    }


def render_json(result: ScanResult, min_risk: RiskLevel = RiskLevel.INFO) -> str:
    """Render the report as pretty-printed JSON text."""
    return json.dumps(build_report(result, min_risk), indent=2, ensure_ascii=False) + "\n"
