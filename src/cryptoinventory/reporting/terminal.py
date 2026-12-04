"""Human-readable terminal report."""

from __future__ import annotations

from cryptoinventory import __version__
from cryptoinventory.models import RiskLevel, ScanResult
from cryptoinventory.reporting.json_report import filter_findings, summarize

_COLORS = {
    RiskLevel.CRITICAL: "\033[1;37;41m",
    RiskLevel.HIGH: "\033[1;31m",
    RiskLevel.MEDIUM: "\033[33m",
    RiskLevel.LOW: "\033[36m",
    RiskLevel.INFO: "\033[2m",
}
_RESET = "\033[0m"
_BOLD = "\033[1m"


def _sanitize(text: str) -> str:
    """Strip control characters so scanned content cannot inject terminal escapes."""
    return "".join(ch if ch.isprintable() or ch == " " else "?" for ch in text)


def render_terminal(
    result: ScanResult,
    min_risk: RiskLevel = RiskLevel.INFO,
    color: bool = False,
    show_assets: bool = True,
) -> str:
    """Render a concise, colour-optional text report."""

    def paint(text: str, code: str) -> str:
        return f"{code}{text}{_RESET}" if color else text

    findings = filter_findings(result.findings, min_risk)
    summary = summarize(findings, result)
    lines: list[str] = []
    lines.append(paint(f"CryptoInventory {__version__} - scan of '{_sanitize(result.project_name)}'", _BOLD))
    lines.append(
        f"Files scanned: {result.files_scanned}   skipped: {len(result.skipped)}   "
        f"errors: {len(result.errors)}   duration: {result.duration_seconds:.2f}s"
    )
    counts = "  ".join(
        paint(f"{level.value.upper()} {summary['byRisk'][level.value]}", _COLORS[level])
        for level in RiskLevel
    )
    lines.append(f"Risk summary: {counts}")
    lines.append("")

    if findings:
        lines.append(paint(f"Findings ({len(findings)})", _BOLD))
        for finding in findings:
            tag = paint(f"[{finding.risk.value.upper():8}]", _COLORS[finding.risk])
            lines.append(f"{tag} {finding.rule_id}  {_sanitize(finding.title)}")
            lines.append(
                f"           {_sanitize(finding.file)}:{finding.line}  "
                f"({finding.method.value}, confidence: {finding.confidence.value}, "
                f"{finding.category.value})"
            )
            if finding.snippet:
                lines.append(f"           | {_sanitize(finding.snippet)}")
            lines.append(f"           -> {_sanitize(finding.remediation)}")
        lines.append("")
    else:
        lines.append(f"No findings at or above '{min_risk.value}'.")
        lines.append("")

    if show_assets and result.assets:
        lines.append(paint(f"Cryptographic assets ({len(result.assets)})", _BOLD))
        for asset in result.assets:
            params = ", ".join(
                f"{name}={'/'.join(str(v) for v in values)}"
                for name, values in asset.parameters.items()
                if name not in {"hardcoded_key", "hardcoded_salt"}
            )
            quantum = "  [quantum-vulnerable]" if asset.quantum_vulnerable else ""
            lines.append(
                f"  {_sanitize(asset.name):28} {asset.primitive:13} "
                f"{len(asset.occurrences):3} occurrence(s){quantum}"
                + (f"\n  {'':28} {_sanitize(params)}" if params else "")
            )
        lines.append("")
    if result.libraries:
        lines.append("Libraries: " + ", ".join(_sanitize(lib.name) for lib in result.libraries))
    if result.ignored_random_calls:
        lines.append(f"Ignored {result.ignored_random_calls} 'random' call(s) with no security context.")
    if result.errors:
        lines.append(paint(f"Files with errors ({len(result.errors)})", _BOLD))
        for error in result.errors:
            lines.append(f"  {_sanitize(error.file)}: {error.kind} ({_sanitize(error.message)})")
    return "\n".join(lines).rstrip() + "\n"
