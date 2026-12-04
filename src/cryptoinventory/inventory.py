"""Aggregation of individual usages and imports into an asset inventory."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable

from cryptoinventory.catalog import QUANTUM_VULNERABLE
from cryptoinventory.models import (
    CryptoAsset,
    ImportRecord,
    LibraryComponent,
    Occurrence,
    ParamValue,
    Usage,
)

#: Parameters that describe *how* something was inferred rather than the asset.
_INTERNAL_PARAMS = frozenset({"iterations_source", "rounds_source", "nbytes_source"})


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-") or "unknown"


def asset_ref(algorithm: str, primitive: str) -> str:
    """Deterministic ``bom-ref`` for an algorithm asset."""
    return f"crypto:{primitive}:{_slug(algorithm)}"


def library_ref(name: str) -> str:
    """Deterministic ``bom-ref`` for a library component."""
    return f"library:{_slug(name)}"


def _sort_key(value: ParamValue) -> tuple[int, str]:
    return (0 if isinstance(value, int) else 1, str(value))


def build_inventory(
    usages: Iterable[Usage], imports: Iterable[ImportRecord]
) -> tuple[list[CryptoAsset], list[LibraryComponent]]:
    """Group usages/imports into algorithm assets and library components."""
    assets: dict[tuple[str, str], CryptoAsset] = {}
    params: dict[tuple[str, str], dict[str, set[ParamValue]]] = defaultdict(lambda: defaultdict(set))
    libraries: dict[str, LibraryComponent] = {}

    def library(name: str) -> LibraryComponent:
        if name not in libraries:
            libraries[name] = LibraryComponent(library_ref(name), name, [], [])
        return libraries[name]

    def asset(algorithm: str, primitive: str) -> CryptoAsset:
        key = (algorithm, primitive)
        if key not in assets:
            assets[key] = CryptoAsset(
                bom_ref=asset_ref(algorithm, primitive),
                name=algorithm,
                primitive=primitive,
                libraries=[],
                parameters={},
                occurrences=[],
                quantum_vulnerable=algorithm in QUANTUM_VULNERABLE,
            )
        return assets[key]

    for usage in usages:
        occurrence = Occurrence(
            usage.file, usage.line, usage.column, usage.method, usage.api, usage.confidence
        )
        item = asset(usage.algorithm, usage.primitive)
        item.occurrences.append(occurrence)
        if usage.library not in item.libraries:
            item.libraries.append(usage.library)
        for name, value in usage.params.items():
            if name not in _INTERNAL_PARAMS:
                params[(usage.algorithm, usage.primitive)][name].add(value)
        lib = library(usage.library)
        lib.occurrences.append(occurrence)
        module = usage.api.rsplit(".", 1)[0]
        if module not in lib.modules:
            lib.modules.append(module)

    for record in imports:
        occurrence = Occurrence(
            record.file, record.line, record.column, record.method, record.module, record.confidence
        )
        lib = library(record.library)
        lib.occurrences.append(occurrence)
        if record.module not in lib.modules:
            lib.modules.append(record.module)
        if record.algorithm and record.primitive:
            item = asset(record.algorithm, record.primitive)
            item.occurrences.append(occurrence)
            if record.library not in item.libraries:
                item.libraries.append(record.library)

    for key, item in assets.items():
        item.parameters = {
            name: sorted(values, key=_sort_key) for name, values in sorted(params[key].items())
        }
        item.libraries.sort()
        item.occurrences.sort(key=lambda o: (o.file, o.line, o.column))
    for lib in libraries.values():
        lib.modules.sort()
        lib.occurrences.sort(key=lambda o: (o.file, o.line, o.column))

    return (
        sorted(assets.values(), key=lambda a: (a.name.lower(), a.primitive)),
        sorted(libraries.values(), key=lambda lib: lib.name.lower()),
    )
