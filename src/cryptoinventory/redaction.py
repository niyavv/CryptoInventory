"""Redaction of source snippets before they are placed in reports.

Reports may be shared more widely than the code they describe, so snippets are
sanitised conservatively:

* every string/bytes literal is replaced by ``<redacted len=N>`` unless it is a
  short, well-known algorithm, curve or mode name (``"sha256"``, ``"P-256"``);
* lines that look like PEM blocks or private-key material are dropped entirely;
* long high-entropy tokens outside quotes (base64/hex fragments) are masked;
* trailing comments are removed.
"""

from __future__ import annotations

import re

from cryptoinventory.catalog import SAFE_LITERALS

MAX_SNIPPET_LENGTH = 200

_STRING_LITERAL = re.compile(
    r"""(?P<prefix>(?<![A-Za-z0-9_])[rRbBuUfF]{1,2})?"""
    r"""(?P<quote>'''|\"\"\"|'|")"""
    r"""(?P<body>(?:\\.|(?!(?P=quote)).)*)"""
    r"""(?P=quote)"""
)
_KEY_MATERIAL = re.compile(r"-----BEGIN|PRIVATE KEY|ssh-rsa |ssh-ed25519 ", re.IGNORECASE)
_LONG_TOKEN = re.compile(r"[A-Za-z0-9+/=_\-]{24,}")
_HEX = re.compile(r"[0-9a-fA-F]{24,}")


def _is_safe_literal(body: str) -> bool:
    if body == "":
        return True
    compact = re.sub(r"[\s\-_/]", "", body.lower())
    return len(body) <= 24 and compact in SAFE_LITERALS


def _replace_literal(match: re.Match[str]) -> str:
    prefix = match.group("prefix") or ""
    quote = match.group("quote")
    body = match.group("body")
    if _is_safe_literal(body):
        return match.group(0)
    return f"{prefix}{quote}<redacted len={len(body)}>{quote}"


def _looks_high_entropy(token: str) -> bool:
    if _HEX.fullmatch(token):
        return True
    has_digit = any(c.isdigit() for c in token)
    has_upper = any(c.isupper() for c in token)
    has_lower = any(c.islower() for c in token)
    return has_digit and has_upper and has_lower


def redact_line(line: str) -> str:
    """Return a version of ``line`` that is safe to include in a report."""
    if _KEY_MATERIAL.search(line):
        return "<redacted: possible key material>"

    placeholders: list[str] = []

    def stash(match: re.Match[str]) -> str:
        placeholders.append(_replace_literal(match))
        return f"\x00{len(placeholders) - 1}\x00"

    redacted = _STRING_LITERAL.sub(stash, line)
    # Anything after a leftover quote is part of a literal that continues on
    # another line (or is malformed): drop it rather than risk leaking it.
    leftover = re.search(r"['\"]", redacted)
    if leftover:
        redacted = redacted[: leftover.start()] + "<redacted>"
    redacted = _LONG_TOKEN.sub(
        lambda m: "<redacted>" if _looks_high_entropy(m.group(0)) else m.group(0), redacted
    )
    if "#" in redacted:
        redacted = redacted.split("#", 1)[0].rstrip()
    redacted = re.sub(r"\x00(\d+)\x00", lambda m: placeholders[int(m.group(1))], redacted)
    redacted = redacted.strip()
    if len(redacted) > MAX_SNIPPET_LENGTH:
        redacted = redacted[: MAX_SNIPPET_LENGTH - 3] + "..."
    return redacted
