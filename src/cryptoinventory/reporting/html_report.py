"""Self-contained static HTML report.

The page has no external resources and no JavaScript; a restrictive
Content-Security-Policy is embedded. Every value derived from scanned code is
HTML-escaped, because file names, identifiers and snippets are untrusted input.
"""

from __future__ import annotations

from html import escape

from cryptoinventory import __version__
from cryptoinventory.models import RiskLevel, ScanResult
from cryptoinventory.reporting.json_report import STANDARD_DEVIATIONS, filter_findings, summarize

_CSS = """
:root{--bg:#f7f7f5;--card:#fff;--ink:#1d1d1f;--muted:#6b6b70;--line:#e3e3e0;
--critical:#7a0019;--high:#c62828;--medium:#b26a00;--low:#1565c0;--info:#5f6368}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
background:var(--bg);color:var(--ink)}main{max-width:1180px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:17px;margin:32px 0 12px}
.muted{color:var(--muted)}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;margin-top:20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px}
.card b{display:block;font-size:26px;line-height:1.1}.card span{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;vertical-align:top;padding:9px 11px;border-bottom:1px solid var(--line)}
th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);background:#fafaf8}
tr:last-child td{border-bottom:none}code{font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all}
.badge{display:inline-block;padding:1px 8px;border-radius:999px;color:#fff;font-size:11px;font-weight:600;text-transform:uppercase}
.critical{background:var(--critical)}.high{background:var(--high)}.medium{background:var(--medium)}
.low{background:var(--low)}.info{background:var(--info)}
details{margin-top:6px}summary{cursor:pointer;color:var(--muted)}.note{background:#fff8e1;border:1px solid #f0d98c;
border-radius:10px;padding:12px 14px;margin-top:20px}ul{margin:6px 0 0 18px;padding:0}
"""


def _e(value: object) -> str:
    return escape(str(value), quote=True)


def render_html(result: ScanResult, min_risk: RiskLevel = RiskLevel.INFO) -> str:
    """Render the report as a standalone HTML document."""
    findings = filter_findings(result.findings, min_risk)
    summary = summarize(findings, result)
    timestamp = result.started_at.strftime("%Y-%m-%d %H:%M:%S UTC")
    parts: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; base-uri 'none'; form-action 'none'\">",
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>CryptoInventory report - {_e(result.project_name)}</title>",
        f"<style>{_CSS}</style></head><body><main>",
        f"<h1>CryptoInventory report: {_e(result.project_name)}</h1>",
        f'<div class="muted">Scanned {timestamp} &middot; CryptoInventory {_e(__version__)} &middot; '
        f"{result.files_scanned} files &middot; {result.duration_seconds:.2f}s &middot; "
        f"showing findings &ge; {_e(min_risk.value)}</div>",
        '<div class="cards">',
    ]
    for level in RiskLevel:
        parts.append(
            f'<div class="card"><span>{level.value}</span><b>{summary["byRisk"][level.value]}</b></div>'
        )
    parts.append(f'<div class="card"><span>assets</span><b>{summary["totalAssets"]}</b></div>')
    parts.append(f'<div class="card"><span>libraries</span><b>{summary["totalLibraries"]}</b></div>')
    parts.append(
        f'<div class="card"><span>quantum-vulnerable</span><b>{summary["quantumVulnerableAssets"]}</b></div>'
    )
    parts.append("</div>")

    parts.append(f"<h2>Findings ({len(findings)})</h2>")
    if findings:
        parts.append(
            "<table><thead><tr><th>Risk</th><th>Rule</th><th>Location</th><th>Details</th>"
            "<th>Confidence</th></tr></thead><tbody>"
        )
        for f in findings:
            refs = ", ".join([*f.cwe, *f.references])
            evidence = "; ".join(f.context_evidence)
            parts.append(
                "<tr>"
                f'<td><span class="badge {_e(f.risk.value)}">{_e(f.risk.value)}</span></td>'
                f'<td><code>{_e(f.rule_id)}</code><br><span class="muted">{_e(f.category.value)}</span></td>'
                f'<td><code>{_e(f.file)}:{f.line}</code><br><span class="muted">{_e(f.api)}</span></td>'
                f"<td><b>{_e(f.title)}</b><br>{_e(f.explanation)}"
                f"<details><summary>Remediation &amp; evidence</summary>{_e(f.remediation)}"
                + (f"<br><code>{_e(f.snippet)}</code>" if f.snippet else "")
                + (f'<br><span class="muted">Context: {_e(evidence)}</span>' if evidence else "")
                + (f'<br><span class="muted">References: {_e(refs)}</span>' if refs else "")
                + "</details></td>"
                f'<td>{_e(f.confidence.value)}<br><span class="muted">{_e(f.method.value)}</span></td>'
                "</tr>"
            )
        parts.append("</tbody></table>")
    else:
        parts.append('<p class="muted">No findings at or above the selected risk level.</p>')

    parts.append(f"<h2>Cryptographic assets ({len(result.assets)})</h2>")
    if result.assets:
        parts.append(
            "<table><thead><tr><th>Algorithm</th><th>Primitive</th><th>Parameters</th>"
            "<th>Libraries</th><th>Occurrences</th></tr></thead><tbody>"
        )
        for a in result.assets:
            params = "<br>".join(
                f"<code>{_e(name)}</code>: {_e(', '.join(str(v) for v in values))}"
                for name, values in a.parameters.items()
            )
            locations = "<br>".join(f"<code>{_e(o.file)}:{o.line}</code>" for o in a.occurrences[:8])
            if len(a.occurrences) > 8:
                locations += f'<br><span class="muted">+{len(a.occurrences) - 8} more</span>'
            quantum = ' <span class="badge info">quantum-vulnerable</span>' if a.quantum_vulnerable else ""
            parts.append(
                f"<tr><td><b>{_e(a.name)}</b>{quantum}</td><td>{_e(a.primitive)}</td><td>{params or '&ndash;'}</td>"
                f"<td>{_e(', '.join(a.libraries))}</td><td>{locations}</td></tr>"
            )
        parts.append("</tbody></table>")

    if result.libraries:
        parts.append(f"<h2>Libraries ({len(result.libraries)})</h2>")
        parts.append(
            "<table><thead><tr><th>Library</th><th>Modules</th><th>Occurrences</th></tr></thead><tbody>"
        )
        for lib in result.libraries:
            modules = ", ".join(lib.modules[:12]) + (" ..." if len(lib.modules) > 12 else "")
            parts.append(
                f"<tr><td><b>{_e(lib.name)}</b></td><td><code>{_e(modules)}</code></td>"
                f"<td>{len(lib.occurrences)}</td></tr>"
            )
        parts.append("</tbody></table>")

    if result.errors or result.skipped:
        parts.append(
            "<h2>Errors and skipped files</h2><table><thead><tr><th>File</th><th>Kind</th>"
            "<th>Detail</th></tr></thead><tbody>"
        )
        for error in result.errors:
            parts.append(
                f"<tr><td><code>{_e(error.file)}</code></td><td>{_e(error.kind)}</td><td>{_e(error.message)}</td></tr>"
            )
        for skipped in result.skipped:
            parts.append(
                f"<tr><td><code>{_e(skipped.file)}</code></td><td>skipped</td><td>{_e(skipped.reason)}</td></tr>"
            )
        parts.append("</tbody></table>")

    parts.append(
        '<div class="note"><b>About this report.</b> Findings come from static analysis and '
        "heuristics; they indicate where to look, not proof of exploitability. The format is "
        "inspired by the CycloneDX CBOM but is not CycloneDX-compliant:<ul>"
        + "".join(f"<li>{_e(d)}</li>" for d in STANDARD_DEVIATIONS)
        + "</ul></div>"
    )
    parts.append("</main></body></html>")
    return "\n".join(parts) + "\n"
