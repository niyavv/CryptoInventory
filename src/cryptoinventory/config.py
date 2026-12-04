"""Scan configuration: defaults, TOML loading and validation.

Configuration is only ever read from a file the user passes explicitly with
``--config``. The scanner never auto-loads configuration from the scanned
repository, because that repository is untrusted and could otherwise disable
rules or exclude its own files from analysis.
"""

from __future__ import annotations

import dataclasses
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptoinventory.models import RiskLevel

DEFAULT_EXCLUDED_DIRS: tuple[str, ...] = (
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    "env",
    ".env",
    ".tox",
    ".nox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "site-packages",
    ".eggs",
    "*.egg-info",
    "build",
    "dist",
)

DEFAULT_MAX_FILE_SIZE_BYTES = 2 * 1024 * 1024


class ConfigError(ValueError):
    """Raised for invalid configuration files or values."""


@dataclass(frozen=True)
class Thresholds:
    """Numeric thresholds used by the risk rules.

    Defaults follow NIST SP 800-131A Rev. 2 / SP 800-57 for key sizes and the
    OWASP Password Storage Cheat Sheet for password-hashing work factors.
    """

    min_rsa_key_bits: int = 2048
    min_ec_curve_bits: int = 224
    min_pbkdf2_iterations: int = 600_000
    pbkdf2_high_risk_iterations: int = 10_000
    min_bcrypt_rounds: int = 10
    min_argon2_memory_kib: int = 19_456
    min_argon2_time_cost: int = 2
    min_token_bytes: int = 16


@dataclass(frozen=True)
class RuleOverride:
    """Per-rule override: disable a rule or change its risk level."""

    enabled: bool | None = None
    risk: RiskLevel | None = None


@dataclass(frozen=True)
class ScanConfig:
    """Complete configuration for one scan."""

    include: tuple[str, ...] = ("*.py",)
    exclude: tuple[str, ...] = ()
    exclude_dirs: tuple[str, ...] = DEFAULT_EXCLUDED_DIRS
    max_file_size_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES
    include_snippets: bool = True
    thresholds: Thresholds = field(default_factory=Thresholds)
    extra_sensitive_keywords: tuple[str, ...] = ()
    extra_non_security_keywords: tuple[str, ...] = ()
    rule_overrides: Mapping[str, RuleOverride] = field(default_factory=dict)

    def with_overrides(self, **changes: Any) -> ScanConfig:
        """Return a copy with the given fields replaced."""
        return dataclasses.replace(self, **changes)

    def describe(self) -> dict[str, object]:
        """Return a JSON-serialisable summary for inclusion in reports."""
        return {
            "include": list(self.include),
            "exclude": list(self.exclude),
            "excludeDirs": list(self.exclude_dirs),
            "maxFileSizeBytes": self.max_file_size_bytes,
            "snippetsIncluded": self.include_snippets,
            "thresholds": dataclasses.asdict(self.thresholds),
            "ruleOverrides": {
                rule_id: {
                    "enabled": override.enabled,
                    "risk": override.risk.value if override.risk else None,
                }
                for rule_id, override in sorted(self.rule_overrides.items())
            },
        }


_ALLOWED_SECTIONS = {"scan", "thresholds", "context", "rules"}
_SCAN_KEYS = {
    "include",
    "exclude",
    "exclude_dirs",
    "use_default_excludes",
    "max_file_size_kb",
    "include_snippets",
}
_CONTEXT_KEYS = {"extra_sensitive_keywords", "extra_non_security_keywords"}
_RULE_KEYS = {"enabled", "risk"}


def _string_list(value: object, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise ConfigError(f"{where} must be a list of non-empty strings")
    return tuple(value)


def _check_keys(table: Mapping[str, object], allowed: set[str], where: str) -> None:
    unknown = sorted(set(table) - allowed)
    if unknown:
        raise ConfigError(f"unknown key(s) in {where}: {', '.join(unknown)}")


def parse_config(data: Mapping[str, Any]) -> ScanConfig:
    """Build a :class:`ScanConfig` from an already-parsed TOML mapping."""
    _check_keys(data, _ALLOWED_SECTIONS, "configuration")
    config = ScanConfig()
    changes: dict[str, Any] = {}

    scan = data.get("scan", {})
    if not isinstance(scan, dict):
        raise ConfigError("[scan] must be a table")
    _check_keys(scan, _SCAN_KEYS, "[scan]")
    if "include" in scan:
        changes["include"] = _string_list(scan["include"], "scan.include")
    if "exclude" in scan:
        changes["exclude"] = _string_list(scan["exclude"], "scan.exclude")
    use_defaults = scan.get("use_default_excludes", True)
    if not isinstance(use_defaults, bool):
        raise ConfigError("scan.use_default_excludes must be a boolean")
    extra_dirs = _string_list(scan.get("exclude_dirs", []), "scan.exclude_dirs")
    changes["exclude_dirs"] = (DEFAULT_EXCLUDED_DIRS if use_defaults else ()) + extra_dirs
    if "max_file_size_kb" in scan:
        size = scan["max_file_size_kb"]
        if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
            raise ConfigError("scan.max_file_size_kb must be a positive integer")
        changes["max_file_size_bytes"] = size * 1024
    if "include_snippets" in scan:
        if not isinstance(scan["include_snippets"], bool):
            raise ConfigError("scan.include_snippets must be a boolean")
        changes["include_snippets"] = scan["include_snippets"]

    thresholds = data.get("thresholds", {})
    if not isinstance(thresholds, dict):
        raise ConfigError("[thresholds] must be a table")
    known = {f.name for f in dataclasses.fields(Thresholds)}
    _check_keys(thresholds, known, "[thresholds]")
    for key, value in thresholds.items():
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ConfigError(f"thresholds.{key} must be a non-negative integer")
    changes["thresholds"] = dataclasses.replace(Thresholds(), **thresholds)

    context = data.get("context", {})
    if not isinstance(context, dict):
        raise ConfigError("[context] must be a table")
    _check_keys(context, _CONTEXT_KEYS, "[context]")
    changes["extra_sensitive_keywords"] = tuple(
        k.lower()
        for k in _string_list(context.get("extra_sensitive_keywords", []), "context.extra_sensitive_keywords")
    )
    changes["extra_non_security_keywords"] = tuple(
        k.lower()
        for k in _string_list(
            context.get("extra_non_security_keywords", []), "context.extra_non_security_keywords"
        )
    )

    rules = data.get("rules", {})
    if not isinstance(rules, dict):
        raise ConfigError("[rules] must be a table of rule-id tables")
    overrides: dict[str, RuleOverride] = {}
    for rule_id, table in rules.items():
        if not isinstance(table, dict):
            raise ConfigError(f"[rules.{rule_id}] must be a table")
        _check_keys(table, _RULE_KEYS, f"[rules.{rule_id}]")
        enabled = table.get("enabled")
        if enabled is not None and not isinstance(enabled, bool):
            raise ConfigError(f"rules.{rule_id}.enabled must be a boolean")
        risk = None
        if "risk" in table:
            if not isinstance(table["risk"], str):
                raise ConfigError(f"rules.{rule_id}.risk must be a string")
            try:
                risk = RiskLevel.parse(table["risk"])
            except ValueError as exc:
                raise ConfigError(f"rules.{rule_id}.risk: {exc}") from exc
        overrides[rule_id] = RuleOverride(enabled=enabled, risk=risk)
    changes["rule_overrides"] = overrides

    return config.with_overrides(**changes)


def load_config(path: Path) -> ScanConfig:
    """Load and validate a TOML configuration file."""
    try:
        with path.open("rb") as handle:
            data = tomllib.load(handle)
    except FileNotFoundError as exc:
        raise ConfigError(f"configuration file not found: {path}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML in {path}: {exc}") from exc
    except OSError as exc:
        raise ConfigError(f"cannot read configuration file {path}: {exc}") from exc
    return parse_config(data)
