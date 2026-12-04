"""Safe discovery of Python source files to analyse.

The scanned tree is treated as untrusted input:

* symbolic links (files and directories) are never followed, so a repository
  cannot point the scanner at files outside the scan root or create loops;
* virtual environments are pruned both by name and by the presence of a
  ``pyvenv.cfg`` marker file;
* files larger than the configured limit are skipped rather than read.
"""

from __future__ import annotations

import fnmatch
import logging
import os
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from cryptoinventory.config import ScanConfig
from cryptoinventory.models import ScanError, SkippedFile

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class DiscoveredFile:
    """A file selected for analysis."""

    path: Path
    relative: str
    size: int


@dataclass
class DiscoveryResult:
    """Outcome of walking the scan target."""

    files: list[DiscoveredFile] = field(default_factory=list)
    skipped: list[SkippedFile] = field(default_factory=list)
    errors: list[ScanError] = field(default_factory=list)


def _matches(relative: str, name: str, patterns: Iterable[str]) -> bool:
    return any(
        fnmatch.fnmatchcase(relative, pattern) or fnmatch.fnmatchcase(name, pattern) for pattern in patterns
    )


def _is_excluded_dir(name: str, relative: str, full: Path, config: ScanConfig) -> bool:
    if _matches(relative, name, config.exclude_dirs):
        return True
    if _matches(relative + "/", name, config.exclude):
        return True
    try:
        # A pyvenv.cfg marker identifies a virtual environment regardless of its name.
        return (full / "pyvenv.cfg").is_file()
    except OSError:
        return False


def discover_files(target: Path, config: ScanConfig) -> DiscoveryResult:
    """Return the Python files under ``target`` that should be analysed.

    ``target`` may be a directory or a single file. Results are sorted to make
    reports deterministic.
    """
    result = DiscoveryResult()

    if target.is_file():
        try:
            size = target.stat().st_size
        except OSError as exc:
            result.errors.append(ScanError(target.name, "io-error", str(exc)))
            return result
        if size > config.max_file_size_bytes:
            result.skipped.append(SkippedFile(target.name, "too-large"))
        else:
            result.files.append(DiscoveredFile(target, target.name, size))
        return result

    def on_error(exc: OSError) -> None:
        location = os.path.relpath(exc.filename, target) if exc.filename else "."
        logger.warning("cannot read directory %s: %s", location, exc.strerror)
        result.errors.append(ScanError(Path(location).as_posix(), "io-error", exc.strerror or str(exc)))

    for dirpath, dirnames, filenames in os.walk(target, followlinks=False, onerror=on_error):
        current = Path(dirpath)
        rel_dir = current.relative_to(target).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir

        kept: list[str] = []
        for name in sorted(dirnames):
            full = current / name
            relative = f"{rel_dir}/{name}" if rel_dir else name
            if full.is_symlink():
                result.skipped.append(SkippedFile(relative, "symlink"))
                continue
            if _is_excluded_dir(name, relative, full, config):
                logger.debug("excluding directory %s", relative)
                continue
            kept.append(name)
        dirnames[:] = kept

        for name in sorted(filenames):
            relative = f"{rel_dir}/{name}" if rel_dir else name
            if not _matches(relative, name, config.include):
                continue
            if _matches(relative, name, config.exclude):
                logger.debug("excluding file %s", relative)
                continue
            full = current / name
            if full.is_symlink():
                result.skipped.append(SkippedFile(relative, "symlink"))
                continue
            try:
                size = full.stat().st_size
            except OSError as exc:
                result.errors.append(ScanError(relative, "io-error", exc.strerror or str(exc)))
                continue
            if size > config.max_file_size_bytes:
                result.skipped.append(SkippedFile(relative, "too-large"))
                continue
            result.files.append(DiscoveredFile(full, relative, size))

    return result
