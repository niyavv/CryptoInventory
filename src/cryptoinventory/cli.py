"""Command-line interface.

Examples::

    python -m cryptoinventory scan ./target
    python -m cryptoinventory scan ./target --format json
    python -m cryptoinventory scan ./target --format html --output report.html
    python -m cryptoinventory scan ./target --output results/
    python -m cryptoinventory rules

Exit codes: ``0`` success, ``1`` findings at or above ``--fail-on``,
``2`` usage, configuration or I/O error.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from cryptoinventory import __version__
from cryptoinventory.config import ConfigError, ScanConfig, load_config
from cryptoinventory.models import RiskLevel, ScanResult
from cryptoinventory.reporting import render_html, render_json, render_terminal
from cryptoinventory.risk import DEFAULT_RULES
from cryptoinventory.scanner import Scanner, ScanTargetError

logger = logging.getLogger("cryptoinventory")

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

REPORT_BASENAME = "cryptoinventory-report"
_RISK_CHOICES = [level.value for level in RiskLevel]


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cryptoinventory",
        description="Discover and inventory cryptographic assets in Python source code.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a directory or Python file")
    scan.add_argument("target", help="directory or .py file to scan (never executed)")
    scan.add_argument(
        "--format",
        "-f",
        choices=["terminal", "json", "html", "all"],
        default=None,
        help="report format (default: terminal; 'all' writes JSON and HTML to --output)",
    )
    scan.add_argument(
        "--output",
        "-o",
        help="output directory, or a file path ending in .json/.html",
    )
    scan.add_argument("--config", "-c", type=Path, help="TOML configuration file")
    scan.add_argument("--include", action="append", default=[], metavar="GLOB", help="extra include pattern")
    scan.add_argument(
        "--exclude", action="append", default=[], metavar="GLOB", help="exclude pattern (path or name)"
    )
    scan.add_argument(
        "--exclude-dir", action="append", default=[], metavar="NAME", help="extra directory to skip"
    )
    scan.add_argument("--min-risk", choices=_RISK_CHOICES, default="info", help="lowest risk level to report")
    scan.add_argument(
        "--fail-on",
        choices=_RISK_CHOICES,
        default=None,
        help="exit with code 1 if any finding is at or above this level",
    )
    scan.add_argument("--no-snippets", action="store_true", help="omit (redacted) code snippets")
    scan.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    verbosity = scan.add_mutually_exclusive_group()
    verbosity.add_argument("--verbose", "-v", action="store_true", help="debug logging")
    verbosity.add_argument("--quiet", "-q", action="store_true", help="only print errors")

    sub.add_parser("rules", help="list the built-in risk rules")
    return parser


def _configure_logging(verbose: bool, quiet: bool) -> None:
    level = logging.DEBUG if verbose else logging.ERROR if quiet else logging.WARNING
    logging.basicConfig(level=level, format="%(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    logging.getLogger("cryptoinventory").setLevel(level)


def _build_config(args: argparse.Namespace) -> ScanConfig:
    config = load_config(args.config) if args.config else ScanConfig()
    changes: dict[str, object] = {}
    if args.include:
        changes["include"] = config.include + tuple(args.include)
    if args.exclude:
        changes["exclude"] = config.exclude + tuple(args.exclude)
    if args.exclude_dir:
        changes["exclude_dirs"] = config.exclude_dirs + tuple(args.exclude_dir)
    if args.no_snippets:
        changes["include_snippets"] = False
    return config.with_overrides(**changes) if changes else config


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _emit(args: argparse.Namespace, result: ScanResult, min_risk: RiskLevel) -> list[Path]:
    """Write or print reports according to --format/--output. Returns written paths."""
    fmt = args.format
    output = args.output
    written: list[Path] = []
    color = not args.no_color and sys.stdout.isatty() and "NO_COLOR" not in os.environ

    if output is None:
        if fmt == "all":
            raise ConfigError("--format all requires --output DIRECTORY")
        if fmt == "json":
            sys.stdout.write(render_json(result, min_risk))
        elif fmt == "html":
            sys.stdout.write(render_html(result, min_risk))
        elif not args.quiet:
            sys.stdout.write(render_terminal(result, min_risk, color=color))
        return written

    out = Path(output)
    suffix = out.suffix.lower()
    is_file = suffix in {".json", ".html", ".htm"} and not output.endswith(("/", os.sep))
    if is_file:
        inferred = "json" if suffix == ".json" else "html"
        if fmt not in (None, "terminal", inferred):
            raise ConfigError(f"--format {fmt} conflicts with output file {out.name}")
        renderer = render_json if inferred == "json" else render_html
        _write(out, renderer(result, min_risk))
        written.append(out)
    else:
        if out.exists() and not out.is_dir():
            raise ConfigError(f"--output {out} exists and is not a directory")
        formats = {"json": ["json"], "html": ["html"]}.get(fmt or "all", ["json", "html"])
        for kind in formats:
            path = out / f"{REPORT_BASENAME}.{kind}"
            _write(path, render_json(result, min_risk) if kind == "json" else render_html(result, min_risk))
            written.append(path)

    if not args.quiet:
        sys.stdout.write(render_terminal(result, min_risk, color=color, show_assets=False))
        for path in written:
            sys.stdout.write(f"Report written: {path}\n")
    return written


def _cmd_scan(args: argparse.Namespace) -> int:
    _configure_logging(args.verbose, args.quiet)
    try:
        config = _build_config(args)
        scanner = Scanner(config)
        result = scanner.scan(args.target)
        min_risk = RiskLevel.parse(args.min_risk)
        _emit(args, result, min_risk)
    except (ConfigError, ScanTargetError) as exc:
        logger.error("%s", exc)
        return EXIT_ERROR
    except OSError as exc:
        logger.error("cannot write report: %s", exc)
        return EXIT_ERROR

    if args.fail_on:
        threshold = RiskLevel.parse(args.fail_on)
        if any(f.risk.rank >= threshold.rank for f in result.findings):
            return EXIT_FINDINGS
    return EXIT_OK


def _cmd_rules() -> int:
    for rule in DEFAULT_RULES:
        algorithms = ", ".join(sorted(rule.algorithms)) if rule.algorithms else "any"
        title = rule.title.replace("{algorithm}", "<alg>").replace("{digest}", "<digest>")
        sys.stdout.write(
            f"{rule.rule_id:12} {rule.risk.value:8} {rule.category.value:22} {title}  [{algorithms}]\n"
        )
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point; returns the process exit code."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "rules":
        return _cmd_rules()
    return _cmd_scan(args)
