"""Scan orchestration: discovery -> analysis -> risk evaluation -> inventory."""

from __future__ import annotations

import io
import logging
import time
import tokenize
from datetime import UTC, datetime
from pathlib import Path

from cryptoinventory.analyzer import FileAnalysis, analyze_source, regex_fallback
from cryptoinventory.config import ScanConfig
from cryptoinventory.context import ContextClassifier
from cryptoinventory.discovery import DiscoveredFile, discover_files
from cryptoinventory.inventory import build_inventory
from cryptoinventory.models import ImportRecord, ScanError, ScanResult, SkippedFile, Usage
from cryptoinventory.risk import RiskEngine

logger = logging.getLogger(__name__)


class ScanTargetError(ValueError):
    """Raised when the scan target does not exist or is not readable."""


def decode_source(data: bytes) -> str:
    """Decode Python source honouring PEP 263 encoding declarations and BOMs."""
    encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
    return data.decode(encoding)


class Scanner:
    """Run a complete scan with a given configuration."""

    def __init__(self, config: ScanConfig | None = None) -> None:
        self.config = config or ScanConfig()
        self.classifier = ContextClassifier(
            self.config.extra_sensitive_keywords, self.config.extra_non_security_keywords
        )
        self.engine = RiskEngine(self.config.thresholds, self.config.rule_overrides)

    def analyze_file(self, discovered: DiscoveredFile) -> FileAnalysis:
        """Read, decode and analyse one file without ever executing it."""
        relative = discovered.relative
        try:
            with discovered.path.open("rb") as handle:
                # Read at most one byte past the limit to detect files that grew after discovery.
                data = handle.read(self.config.max_file_size_bytes + 1)
        except OSError as exc:
            return FileAnalysis(error=ScanError(relative, "io-error", exc.strerror or str(exc)))
        if len(data) > self.config.max_file_size_bytes:
            return FileAnalysis(error=ScanError(relative, "too-large", "file exceeds size limit"))
        try:
            source = decode_source(data)
        except (SyntaxError, UnicodeDecodeError, LookupError) as exc:
            text = data.decode("utf-8", errors="replace")
            message = type(exc).__name__
            return FileAnalysis(
                imports=regex_fallback(text, relative),
                error=ScanError(relative, "decode-error", message),
            )
        return analyze_source(source, relative, self.classifier, self.config.include_snippets)

    def scan(self, target: str | Path) -> ScanResult:
        """Scan a directory or a single Python file."""
        root = Path(target)
        if not root.exists():
            raise ScanTargetError(f"scan target does not exist: {target}")
        if not (root.is_dir() or root.is_file()):
            raise ScanTargetError(f"scan target is neither a file nor a directory: {target}")

        started = datetime.now(UTC)
        clock = time.perf_counter()
        discovery = discover_files(root, self.config)
        logger.info("discovered %d Python file(s) under %s", len(discovery.files), root.name or root)

        usages: list[Usage] = []
        imports: list[ImportRecord] = []
        errors: list[ScanError] = list(discovery.errors)
        skipped: list[SkippedFile] = list(discovery.skipped)
        ignored_random = 0
        scanned = 0

        for discovered in discovery.files:
            logger.debug("analysing %s", discovered.relative)
            analysis = self.analyze_file(discovered)
            if analysis.error is not None:
                logger.warning(
                    "%s: %s (%s)", analysis.error.file, analysis.error.kind, analysis.error.message
                )
                errors.append(analysis.error)
            if analysis.error is None or analysis.error.kind != "too-large":
                scanned += 1
            usages.extend(analysis.usages)
            imports.extend(analysis.imports)
            ignored_random += analysis.ignored_random_calls

        findings = self.engine.evaluate(usages)
        assets, libraries = build_inventory(usages, imports)
        resolved = root.resolve()
        project_name = resolved.name if resolved.is_dir() else resolved.stem

        return ScanResult(
            project_name=project_name or "project",
            started_at=started,
            duration_seconds=round(time.perf_counter() - clock, 4),
            files_scanned=scanned,
            usages=usages,
            imports=imports,
            findings=findings,
            assets=assets,
            libraries=libraries,
            errors=sorted(errors, key=lambda e: e.file),
            skipped=sorted(skipped, key=lambda s: s.file),
            ignored_random_calls=ignored_random,
            configuration=self.config.describe(),
        )
