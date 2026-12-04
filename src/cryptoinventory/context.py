"""Identifier-based classification of the security context of a usage.

The scanner cannot know *why* code calls ``hashlib.md5`` or ``random.choice``.
As a pragmatic proxy it inspects the identifiers around the call:

* **direct** hints - assignment targets, enclosing keyword-argument names and
  dictionary keys (``reset_token = ...``, ``User(password=...)``);
* **argument** hints - names used inside the call's arguments
  (``md5(password.encode())``);
* **scope** hints - the enclosing function and class names.

Identifiers are split on ``snake_case`` and ``camelCase`` boundaries and matched
against keyword vocabularies. Only identifiers are inspected - never literal
values - so the resulting evidence is safe to place in reports.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence

from cryptoinventory.models import Confidence, SecurityContext

PASSWORD_TERMS = frozenset({"password", "passwords", "passwd", "pwd", "pw", "passphrase"})

STRONG_TERMS = PASSWORD_TERMS | frozenset(
    {
        "secret",
        "secrets",
        "credential",
        "credentials",
        "otp",
        "totp",
        "hotp",
        "csrf",
        "xsrf",
        "privkey",
        "apikey",
        "mfa",
    }
)

WEAK_TERMS = frozenset(
    {
        "token",
        "tokens",
        "key",
        "salt",
        "nonce",
        "iv",
        "session",
        "sessionid",
        "auth",
        "authentication",
        "signature",
        "signing",
        "cookie",
        "jwt",
        "reset",
        "verification",
        "login",
        "captcha",
        "challenge",
    }
)

NON_SECURITY_TERMS = frozenset(
    {
        "checksum",
        "checksums",
        "etag",
        "cache",
        "cached",
        "fingerprint",
        "dedup",
        "deduplicate",
        "md5sum",
        "crc",
        "shard",
        "sharding",
        "partition",
        "bucket",
        "filename",
        "file",
        "files",
        "simulation",
        "simulate",
        "sampling",
        "jitter",
        "backoff",
        "retry",
        "shuffle",
        "color",
        "colour",
        "dice",
        "game",
        "mock",
        "fake",
        "demo",
    }
)

#: Substrings that indicate a password even when glued to other words
#: (``userpassword``, ``hashedPasswd``).
_PASSWORD_SUBSTRINGS = ("password", "passwd", "passphrase")

_CAMEL = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")
_SEPARATORS = re.compile(r"[^A-Za-z0-9]+")


def split_identifier(name: str) -> list[str]:
    """Split ``reset_tokenValue`` into ``["reset", "token", "value"]``."""
    tokens: list[str] = []
    for part in _SEPARATORS.split(name):
        if part:
            tokens.extend(match.group(0).lower() for match in _CAMEL.finditer(part))
    return tokens


#: Sources whose hits are considered strong evidence.
DIRECT_SOURCES = frozenset({"assignment target", "keyword argument", "dict key", "argument"})


class ContextClassifier:
    """Classify identifiers into security / non-security hints."""

    def __init__(
        self,
        extra_sensitive: Iterable[str] = (),
        extra_non_security: Iterable[str] = (),
    ) -> None:
        self.weak = WEAK_TERMS | frozenset(t.lower() for t in extra_sensitive)
        self.strong = STRONG_TERMS
        self.non_security = NON_SECURITY_TERMS | frozenset(t.lower() for t in extra_non_security)

    def _terms(self, identifier: str) -> tuple[set[str], set[str], set[str], set[str]]:
        tokens = split_identifier(identifier)
        lowered = identifier.lower()
        strong = {t for t in tokens if t in self.strong}
        password = {t for t in tokens if t in PASSWORD_TERMS}
        for fragment in _PASSWORD_SUBSTRINGS:
            if fragment in lowered:
                strong.add(fragment)
                password.add(fragment)
        weak = {t for t in tokens if t in self.weak}
        non_security = {t for t in tokens if t in self.non_security}
        return strong, weak, password, non_security

    def classify(self, hints: Sequence[tuple[str, str]]) -> SecurityContext:
        """Classify ``(source, identifier)`` hints into a :class:`SecurityContext`."""
        strong: set[str] = set()
        sensitive: set[str] = set()
        password: set[str] = set()
        non_security: set[str] = set()
        evidence: list[str] = []
        best = Confidence.LOW
        seen: set[tuple[str, str]] = set()

        for source, identifier in hints:
            if (source, identifier) in seen:
                continue
            seen.add((source, identifier))
            s_hits, w_hits, p_hits, n_hits = self._terms(identifier)
            if not (s_hits or w_hits or n_hits):
                continue
            strong |= s_hits
            sensitive |= s_hits | w_hits
            password |= p_hits
            non_security |= n_hits
            evidence.append(f"{source} '{identifier}'")
            level = Confidence.HIGH if source in DIRECT_SOURCES else Confidence.MEDIUM
            if level.rank > best.rank:
                best = level

        return SecurityContext(
            sensitive_terms=tuple(sorted(sensitive)),
            strong_terms=tuple(sorted(strong)),
            password_terms=tuple(sorted(password)),
            non_security_terms=tuple(sorted(non_security)),
            evidence=tuple(evidence[:6]),
            confidence=best,
        )
