"""AST-based detection of cryptographic usage in one Python source file.

The analyzer never imports or executes the scanned code: it only calls
:func:`ast.parse`, which builds a syntax tree without running anything.

Detection works in three passes over the tree:

1. **Imports** - every ``import``/``from ... import`` is recorded and an alias
   table is built (``import hashlib as h`` maps ``h`` -> ``hashlib``;
   ``from Crypto.Cipher import AES`` maps ``AES`` -> ``Crypto.Cipher.AES``).
2. **Parent links** - a child -> parent map used to recover the context of a call
   (assignment targets, enclosing keyword arguments, dict keys).
3. **Visitor** - calls and bare references are resolved through the alias table
   to fully-qualified names and looked up in :mod:`cryptoinventory.catalog`.

If a file cannot be parsed (syntax error, Python 2 code, null bytes ...), a
conservative regex scan of import statements is used instead and every result
is marked ``regex-fallback`` with low confidence.
"""

from __future__ import annotations

import ast
import logging
import re
import warnings
from dataclasses import dataclass, field

from cryptoinventory.catalog import (
    KNOWN_QUALNAMES,
    RELEVANT_TOP_LEVEL_MODULES,
    SPECS,
    ApiSpec,
    CallSite,
    Extraction,
    import_algorithm,
    import_library,
    normalize_qualname,
)
from cryptoinventory.context import ContextClassifier
from cryptoinventory.models import (
    Confidence,
    DetectionMethod,
    ImportRecord,
    ScanError,
    Usage,
)
from cryptoinventory.redaction import redact_line

logger = logging.getLogger(__name__)

_SORT_FUNCTIONS = frozenset({"sorted", "sort", "min", "max", "nlargest", "nsmallest", "groupby"})
_IDENTIFIER_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_\-]{0,40}")
_MAX_CONTEXT_DEPTH = 25
_MAX_ARGUMENT_HINTS = 50


@dataclass
class FileAnalysis:
    """Result of analysing one file."""

    usages: list[Usage] = field(default_factory=list)
    imports: list[ImportRecord] = field(default_factory=list)
    error: ScanError | None = None
    ignored_random_calls: int = 0


class ImportTable:
    """Flow-insensitive mapping from local names to fully-qualified names."""

    def __init__(self) -> None:
        self.aliases: dict[str, str] = {}
        self.star_modules: list[str] = []

    def resolve(self, node: ast.AST) -> tuple[str | None, bool]:
        """Resolve a ``Name``/``Attribute`` chain; return ``(qualname, via_star_import)``."""
        parts: list[str] = []
        current = node
        while isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        if not isinstance(current, ast.Name):
            return None, False
        parts.reverse()
        base = self.aliases.get(current.id)
        if base is not None:
            return ".".join([base, *parts]), False
        for module in self.star_modules:
            candidate = ".".join([module, current.id, *parts])
            if normalize_qualname(candidate) in KNOWN_QUALNAMES:
                return candidate, True
        return None, False

    def can_resolve_crypto(self) -> bool:
        """True if any imported name could resolve to a catalogued API."""
        modules = [*self.aliases.values(), *self.star_modules]
        return any(m.split(".")[0] in RELEVANT_TOP_LEVEL_MODULES for m in modules)

    def resolve_plain(self, node: ast.AST) -> str | None:
        """Resolve without reporting how the name was found."""
        return self.resolve(node)[0]


def collect_imports(tree: ast.AST, rel_path: str) -> tuple[ImportTable, list[ImportRecord]]:
    """Build the alias table and the list of cryptographic import records."""
    table = ImportTable()
    records: list[ImportRecord] = []

    def record(module: str, node: ast.stmt) -> None:
        library = import_library(module)
        if library is None:
            return
        algorithm = import_algorithm(module)
        records.append(
            ImportRecord(
                module=module,
                library=library,
                file=rel_path,
                line=node.lineno,
                column=node.col_offset,
                method=DetectionMethod.AST_IMPORT,
                confidence=Confidence.HIGH,
                algorithm=algorithm[0] if algorithm else None,
                primitive=algorithm[1] if algorithm else None,
            )
        )

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    table.aliases[alias.asname] = alias.name
                else:
                    top = alias.name.split(".")[0]
                    table.aliases.setdefault(top, top)
                record(alias.name, node)
        elif isinstance(node, ast.ImportFrom):
            if node.level or not node.module:
                continue  # relative imports refer to the project's own modules
            for alias in node.names:
                if alias.name == "*":
                    table.star_modules.append(node.module)
                    record(node.module, node)
                    continue
                table.aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
                record(f"{node.module}.{alias.name}", node)
    return table, records


def _target_names(target: ast.AST) -> list[str]:
    names: list[str] = []
    for node in ast.walk(target):
        if isinstance(node, ast.Name):
            names.append(node.id)
        elif isinstance(node, ast.Attribute):
            names.append(node.attr)
        elif (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and _IDENTIFIER_KEY.fullmatch(node.value)
        ):
            names.append(node.value)  # d["token"] = ...
    return names


class _Visitor(ast.NodeVisitor):
    def __init__(
        self,
        rel_path: str,
        lines: list[str],
        imports: ImportTable,
        tree: ast.AST,
        classifier: ContextClassifier,
        include_snippets: bool,
    ) -> None:
        self.rel_path = rel_path
        self.lines = lines
        self.imports = imports
        self._tree = tree
        self._parents: dict[int, ast.AST] | None = None
        self.classifier = classifier
        self.include_snippets = include_snippets
        self.usages: list[Usage] = []
        self.ignored_random_calls = 0
        self._scope: list[tuple[str, str]] = []
        self._skip: set[int] = set()

    # -- scope tracking -------------------------------------------------------------

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._scope.append(("function", node.name))
        self.generic_visit(node)
        self._scope.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._scope.append(("function", node.name))
        self.generic_visit(node)
        self._scope.pop()

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._scope.append(("class", node.name))
        self.generic_visit(node)
        self._scope.pop()

    # -- detection --------------------------------------------------------------------

    def visit_Call(self, node: ast.Call) -> None:
        self._skip.add(id(node.func))
        if id(node) not in self._skip:
            qualname, via_star = self.imports.resolve(node.func)
            if qualname:
                spec = SPECS.get(normalize_qualname(qualname))
                if spec is not None:
                    self._record_call(node, spec, qualname, via_star)
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if id(node) not in self._skip and isinstance(node.ctx, ast.Load):
            self._maybe_reference(node)
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if (
            id(node) not in self._skip
            and isinstance(node.ctx, ast.Load)
            and "." in self.imports.aliases.get(node.id, "")
        ):
            self._maybe_reference(node)

    def _maybe_reference(self, node: ast.Attribute | ast.Name) -> None:
        qualname, _ = self.imports.resolve(node)
        if not qualname:
            return
        spec = SPECS.get(normalize_qualname(qualname))
        if spec is None or not spec.allow_reference:
            return
        extraction = Extraction(params=dict(spec.reference_params))
        self._add_usage(node, spec, qualname, extraction, DetectionMethod.AST_REFERENCE, Confidence.MEDIUM)

    def _record_call(self, node: ast.Call, spec: ApiSpec, qualname: str, via_star: bool) -> None:
        site = CallSite(node, self.imports.resolve_plain, self._parent_of)
        extraction = Extraction()
        if spec.extractor is not None:
            try:
                extraction = spec.extractor(site)
            except (ValueError, TypeError, AttributeError, IndexError, KeyError) as exc:
                # Hostile or unusual code must never abort the scan; keep the usage
                # without parameters and note the problem in debug logs.
                logger.debug("parameter extraction failed at %s:%s: %s", self.rel_path, node.lineno, exc)
        for consumed in site.consumed:
            self._skip.add(id(consumed))
        confidence = Confidence.MEDIUM if via_star else Confidence.HIGH
        self._add_usage(node, spec, qualname, extraction, DetectionMethod.AST_CALL, confidence)

    def _add_usage(
        self,
        node: ast.expr,
        spec: ApiSpec,
        qualname: str,
        extraction: Extraction,
        method: DetectionMethod,
        confidence: Confidence,
    ) -> None:
        context = self.classifier.classify(self._hints(node))
        if spec.security_context_required and not context.security_relevant:
            self.ignored_random_calls += 1
            return
        library = spec.library
        if qualname.startswith("Cryptodome"):
            library = "pycryptodomex"
        line = getattr(node, "lineno", 0)
        self.usages.append(
            Usage(
                algorithm=extraction.algorithm or spec.algorithm,
                primitive=extraction.primitive or spec.primitive,
                library=library,
                api=normalize_qualname(qualname),
                file=self.rel_path,
                line=line,
                column=getattr(node, "col_offset", 0),
                method=method,
                confidence=confidence,
                params=extraction.params,
                context=context,
                snippet=self._snippet(line),
            )
        )

    # -- context ----------------------------------------------------------------------

    def _parent_of(self, node: ast.AST) -> ast.AST | None:
        if self._parents is None:
            # Built lazily: many files import crypto modules but make few calls.
            self._parents = {
                id(child): parent for parent in ast.walk(self._tree) for child in ast.iter_child_nodes(parent)
            }
        return self._parents.get(id(node))

    def _hints(self, node: ast.expr) -> list[tuple[str, str]]:
        hints: list[tuple[str, str]] = []

        if isinstance(node, ast.Call):
            argument_hints: list[tuple[str, str]] = []
            values = [*node.args, *(keyword.value for keyword in node.keywords)]
            for value in values:
                call_funcs = {id(sub.func) for sub in ast.walk(value) if isinstance(sub, ast.Call)}
                for sub in ast.walk(value):
                    if id(sub) in call_funcs:
                        continue  # d.keys() names a method, not data
                    if isinstance(sub, ast.Name):
                        argument_hints.append(("argument", sub.id))
                    elif isinstance(sub, ast.Attribute):
                        argument_hints.append(("argument", sub.attr))
                    if len(argument_hints) >= _MAX_ARGUMENT_HINTS:
                        break
            hints.extend(argument_hints[:_MAX_ARGUMENT_HINTS])

        child: ast.AST = node
        parent = self._parent_of(node)
        depth = 0
        while parent is not None and depth < _MAX_CONTEXT_DEPTH:
            if isinstance(parent, ast.keyword) and parent.arg:
                owner = self._parent_of(parent)
                owner_name = None
                if isinstance(owner, ast.Call):
                    func = owner.func
                    owner_name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
                if not (parent.arg == "key" and owner_name in _SORT_FUNCTIONS):
                    hints.append(("keyword argument", parent.arg))
            elif isinstance(parent, ast.Dict):
                for key, value in zip(parent.keys, parent.values, strict=False):
                    if (
                        value is child
                        and isinstance(key, ast.Constant)
                        and isinstance(key.value, str)
                        and _IDENTIFIER_KEY.fullmatch(key.value)
                    ):
                        hints.append(("dict key", key.value))
            elif isinstance(parent, ast.Assign):
                for target in parent.targets:
                    hints.extend(("assignment target", n) for n in _target_names(target))
            elif isinstance(parent, ast.AnnAssign | ast.AugAssign | ast.NamedExpr):
                hints.extend(("assignment target", n) for n in _target_names(parent.target))
            if isinstance(parent, ast.stmt):
                break
            child, parent = parent, self._parent_of(parent)
            depth += 1

        for kind, name in reversed(self._scope):
            hints.append((f"enclosing {kind}", name))
        return hints

    def _snippet(self, line: int) -> str | None:
        if not self.include_snippets or not 1 <= line <= len(self.lines):
            return None
        return redact_line(self.lines[line - 1])


_IMPORT_RE = re.compile(
    r"^\s*import\s+([A-Za-z_][\w.]*(?:\s+as\s+\w+)?(?:\s*,\s*[A-Za-z_][\w.]*(?:\s+as\s+\w+)?)*)"
)
_FROM_RE = re.compile(r"^\s*from\s+([A-Za-z_][\w.]*)\s+import\s+\(?\s*([\w\s,*]+)")


def regex_fallback(source: str, rel_path: str) -> list[ImportRecord]:
    """Detect cryptographic imports in a file that cannot be parsed."""
    records: list[ImportRecord] = []
    for number, text in enumerate(source.splitlines(), start=1):
        modules: list[str] = []
        match = _FROM_RE.match(text)
        if match:
            base = match.group(1)
            for name in match.group(2).split(","):
                name = name.strip().split(" as ")[0].strip()
                if name == "*":
                    modules.append(base)
                elif name:
                    modules.append(f"{base}.{name}")
        else:
            match = _IMPORT_RE.match(text)
            if match:
                modules = [m.strip().split(" as ")[0].strip() for m in match.group(1).split(",")]
        for module in modules:
            library = import_library(module)
            if library is None:
                continue
            algorithm = import_algorithm(module)
            records.append(
                ImportRecord(
                    module=module,
                    library=library,
                    file=rel_path,
                    line=number,
                    column=0,
                    method=DetectionMethod.REGEX_FALLBACK,
                    confidence=Confidence.LOW,
                    algorithm=algorithm[0] if algorithm else None,
                    primitive=algorithm[1] if algorithm else None,
                )
            )
    return records


def analyze_source(
    source: str,
    rel_path: str,
    classifier: ContextClassifier | None = None,
    include_snippets: bool = True,
) -> FileAnalysis:
    """Analyse Python ``source`` (never executed) and return detected usages."""
    classifier = classifier or ContextClassifier()
    analysis = FileAnalysis()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # e.g. SyntaxWarning for invalid escapes
            tree = ast.parse(source, filename=rel_path, type_comments=False)
    except SyntaxError as exc:
        analysis.error = ScanError(rel_path, "syntax-error", f"line {exc.lineno}: {exc.msg}")
        analysis.imports = regex_fallback(source, rel_path)
        return analysis
    except (ValueError, RecursionError, MemoryError) as exc:
        analysis.error = ScanError(rel_path, "parse-error", type(exc).__name__)
        analysis.imports = regex_fallback(source, rel_path)
        return analysis

    try:
        imports, analysis.imports = collect_imports(tree, rel_path)
        if not imports.can_resolve_crypto():
            # Fast path: nothing imported could resolve to a catalogued API.
            return analysis
        visitor = _Visitor(rel_path, source.splitlines(), imports, tree, classifier, include_snippets)
        visitor.visit(tree)
    except RecursionError:
        analysis.error = ScanError(rel_path, "analysis-error", "syntax tree too deeply nested")
        analysis.usages = []
        return analysis
    analysis.usages = visitor.usages
    analysis.ignored_random_calls = visitor.ignored_random_calls
    return analysis
