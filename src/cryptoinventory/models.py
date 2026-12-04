"""Core data model shared by the analyzer, the risk engine and the reporters."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import datetime
from typing import TypeAlias

#: Values that may be recorded as algorithm parameters. Only scalars derived from
#: literals the analyzer understands (key sizes, iteration counts, mode names, ...)
#: are ever stored; raw string/bytes arguments are never copied into a report.
ParamValue: TypeAlias = int | str | bool | None


class RiskLevel(enum.StrEnum):
    """Ordered risk levels, from most to least severe."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Numeric rank; higher means more severe."""
        return _RISK_RANK[self.value]

    @classmethod
    def parse(cls, value: str) -> RiskLevel:
        """Parse a case-insensitive risk level name."""
        try:
            return cls(value.strip().lower())
        except ValueError as exc:
            valid = ", ".join(level.value for level in cls)
            raise ValueError(f"invalid risk level {value!r}; expected one of: {valid}") from exc


_RISK_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


class Confidence(enum.StrEnum):
    """How confident the scanner is that a finding is accurate as stated."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        """Numeric rank; higher means more confident."""
        return _CONFIDENCE_RANK[self.value]

    @staticmethod
    def weakest(*values: Confidence) -> Confidence:
        """Return the least confident of ``values``."""
        return min(values, key=lambda c: c.rank)


_CONFIDENCE_RANK = {"high": 2, "medium": 1, "low": 0}


class DetectionMethod(enum.StrEnum):
    """How a cryptographic usage was detected."""

    AST_IMPORT = "ast-import"
    AST_CALL = "ast-call"
    AST_REFERENCE = "ast-reference"
    REGEX_FALLBACK = "regex-fallback"


class FindingCategory(enum.StrEnum):
    """High-level classification of a finding."""

    DEPRECATED_ALGORITHM = "deprecated-algorithm"
    WEAK_CONFIGURATION = "weak-configuration"
    CONTEXT_DEPENDENT = "context-dependent"
    INSECURE_RANDOMNESS = "insecure-randomness"
    HARDCODED_SECRET = "hardcoded-secret"


@dataclass(frozen=True)
class SecurityContext:
    """Identifier-based evidence about whether a usage is security relevant.

    ``sensitive_terms`` contains every matched security keyword (strong or weak),
    ``strong_terms`` the unambiguous ones (``password``, ``secret``, ...),
    ``password_terms`` the password-like subset and ``non_security_terms`` words
    suggesting a non-security purpose (``checksum``, ``etag``, ``cache`` ...).
    """

    sensitive_terms: tuple[str, ...] = ()
    strong_terms: tuple[str, ...] = ()
    password_terms: tuple[str, ...] = ()
    non_security_terms: tuple[str, ...] = ()
    evidence: tuple[str, ...] = ()
    confidence: Confidence = Confidence.LOW

    @property
    def security_relevant(self) -> bool:
        """True when the identifiers suggest a security purpose."""
        return bool(self.strong_terms) or (bool(self.sensitive_terms) and not self.non_security_terms)

    @property
    def likely_non_security(self) -> bool:
        """True when identifiers suggest a non-security purpose and nothing strong contradicts it."""
        return bool(self.non_security_terms) and not self.strong_terms


@dataclass
class Usage:
    """A single detected use of a cryptographic API or algorithm."""

    algorithm: str
    primitive: str
    library: str
    api: str
    file: str
    line: int
    column: int
    method: DetectionMethod
    confidence: Confidence
    params: dict[str, ParamValue] = field(default_factory=dict)
    context: SecurityContext = field(default_factory=SecurityContext)
    snippet: str | None = None


@dataclass(frozen=True)
class ImportRecord:
    """An import statement that pulls in a cryptographic library or algorithm module."""

    module: str
    library: str
    file: str
    line: int
    column: int
    method: DetectionMethod
    confidence: Confidence
    algorithm: str | None = None
    primitive: str | None = None


@dataclass
class Finding:
    """A risk finding produced by the rule engine for one usage."""

    finding_id: str
    rule_id: str
    title: str
    algorithm: str
    library: str
    api: str
    file: str
    line: int
    column: int
    method: DetectionMethod
    risk: RiskLevel
    category: FindingCategory
    confidence: Confidence
    explanation: str
    remediation: str
    asset_ref: str
    cwe: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    context_evidence: tuple[str, ...] = ()
    snippet: str | None = None


@dataclass(frozen=True)
class Occurrence:
    """One location where an asset or library was observed."""

    file: str
    line: int
    column: int
    method: DetectionMethod
    api: str
    confidence: Confidence


@dataclass
class CryptoAsset:
    """An aggregated cryptographic algorithm observed across the project."""

    bom_ref: str
    name: str
    primitive: str
    libraries: list[str]
    parameters: dict[str, list[ParamValue]]
    occurrences: list[Occurrence]
    quantum_vulnerable: bool


@dataclass
class LibraryComponent:
    """A cryptographic library observed in imports or API calls."""

    bom_ref: str
    name: str
    modules: list[str]
    occurrences: list[Occurrence]


@dataclass(frozen=True)
class ScanError:
    """A non-fatal problem encountered while processing one file."""

    file: str
    kind: str
    message: str


@dataclass(frozen=True)
class SkippedFile:
    """A file deliberately not analysed (too large, symlink, ...)."""

    file: str
    reason: str


@dataclass
class ScanResult:
    """Everything produced by one scan, consumed by the reporters."""

    project_name: str
    started_at: datetime
    duration_seconds: float
    files_scanned: int
    usages: list[Usage]
    imports: list[ImportRecord]
    findings: list[Finding]
    assets: list[CryptoAsset]
    libraries: list[LibraryComponent]
    errors: list[ScanError]
    skipped: list[SkippedFile]
    ignored_random_calls: int = 0
    configuration: dict[str, object] = field(default_factory=dict)
