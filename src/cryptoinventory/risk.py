"""Configurable, rule-based risk engine.

Rules are declarative :class:`RiskRule` objects: an ID, the algorithms they apply
to, a predicate over the detected :class:`~cryptoinventory.models.Usage`, and the
risk/category/explanation/remediation to report. Users can disable rules or
change their risk level, and tune numeric thresholds, through the configuration
file - no code changes needed.

Rules that share a ``group`` are mutually exclusive for one usage: the first
matching rule in declaration order wins. This is how context-dependent rules
(e.g. MD5 used for a password vs. MD5 used for an ETag) are expressed.

The engine deliberately avoids calling an algorithm insecure merely because it
appears: findings for "weak" algorithms are graded by declared intent
(``usedforsecurity=False``), surrounding identifiers and literal parameters.
"""

from __future__ import annotations

import hashlib
import string
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass

from cryptoinventory.config import ConfigError, RuleOverride, Thresholds
from cryptoinventory.inventory import asset_ref
from cryptoinventory.models import (
    Confidence,
    Finding,
    FindingCategory,
    RiskLevel,
    Usage,
)

Predicate = Callable[[Usage, Thresholds], bool]

_WEAK_DIGESTS = frozenset({"MD4", "MD5", "SHA-1"})
_FAST_HASHES = frozenset(
    {
        "SHA-224",
        "SHA-256",
        "SHA-384",
        "SHA-512",
        "SHA-512/224",
        "SHA-512/256",
        "SHA3-224",
        "SHA3-256",
        "SHA3-384",
        "SHA3-512",
        "BLAKE2b",
        "BLAKE2s",
    }
)


@dataclass(frozen=True)
class RiskRule:
    """One risk rule. See the module docstring for semantics."""

    rule_id: str
    title: str
    category: FindingCategory
    risk: RiskLevel
    explanation: str
    remediation: str
    predicate: Predicate
    algorithms: frozenset[str] | None = None
    group: str | None = None
    context_based: bool = False
    cwe: tuple[str, ...] = ()
    references: tuple[str, ...] = ()


def _param_int(usage: Usage, name: str) -> int | None:
    value = usage.params.get(name)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _not_declared_non_security(usage: Usage) -> bool:
    return usage.params.get("usedforsecurity") is not False


def _weak_hash_rules(
    algorithms: frozenset[str], base_id: int, cwe: str, refs: tuple[str, ...]
) -> list[RiskRule]:
    group = f"weak-hash-{base_id}"
    prefix = "CI-HASH-"
    return [
        RiskRule(
            f"{prefix}{base_id + 1:03d}",
            "{algorithm} explicitly marked as not used for security",
            FindingCategory.DEPRECATED_ALGORITHM,
            RiskLevel.INFO,
            "{algorithm} is called with usedforsecurity=False, declaring a non-security purpose "
            "(e.g. checksums or cache keys). This is acceptable; it is inventoried for completeness.",
            "No action required. Keep usedforsecurity=False so the intent stays explicit and the "
            "call keeps working on FIPS-restricted builds.",
            lambda u, t: u.params.get("usedforsecurity") is False,
            algorithms,
            group,
            cwe=(cwe,),
            references=refs,
        ),
        RiskRule(
            f"{prefix}{base_id + 2:03d}",
            "{algorithm} used in a security-sensitive context",
            FindingCategory.DEPRECATED_ALGORITHM,
            RiskLevel.HIGH,
            "{algorithm} is cryptographically broken (practical collision attacks) and far too fast "
            "for protecting secrets. Surrounding identifiers indicate a security purpose: {evidence}.",
            "For passwords use Argon2id, scrypt or bcrypt. For integrity or signatures use SHA-256 "
            "or stronger; for keyed integrity use HMAC-SHA-256.",
            lambda u, t: bool(u.context.strong_terms),
            algorithms,
            group,
            context_based=True,
            cwe=(cwe,),
            references=refs,
        ),
        RiskRule(
            f"{prefix}{base_id + 3:03d}",
            "{algorithm} used in an apparently non-security context",
            FindingCategory.CONTEXT_DEPENDENT,
            RiskLevel.LOW,
            "{algorithm} is deprecated for security use, but surrounding identifiers suggest a "
            "non-security purpose ({evidence}). Risk depends on whether an attacker can influence "
            "the hashed data.",
            "If the hash is only a checksum or cache key, pass usedforsecurity=False to document "
            "intent. Otherwise migrate to SHA-256 or stronger.",
            lambda u, t: u.context.likely_non_security,
            algorithms,
            group,
            context_based=True,
            cwe=(cwe,),
            references=refs,
        ),
        RiskRule(
            f"{prefix}{base_id + 4:03d}",
            "Deprecated hash algorithm {algorithm}",
            FindingCategory.DEPRECATED_ALGORITHM,
            RiskLevel.MEDIUM,
            "{algorithm} is deprecated for security purposes because practical collision attacks "
            "exist. The purpose of this call could not be determined from context; review whether "
            "it protects integrity, authenticity or secrets.",
            "Use SHA-256 (or SHA-3) for security purposes. If this is a non-security checksum, "
            "pass usedforsecurity=False to make the intent explicit.",
            lambda u, t: True,
            algorithms,
            group,
            cwe=(cwe,),
            references=refs,
        ),
    ]


_NIST_131A = "NIST SP 800-131A Rev. 2"
_OWASP_PW = "OWASP Password Storage Cheat Sheet"

DEFAULT_RULES: tuple[RiskRule, ...] = (
    *_weak_hash_rules(frozenset({"MD5", "MD4"}), 0, "CWE-328", ("RFC 6151", _NIST_131A)),
    *_weak_hash_rules(frozenset({"SHA-1"}), 10, "CWE-328", ("RFC 6194", _NIST_131A, "SHAttered (2017)")),
    RiskRule(
        "CI-HASH-020",
        "Fast general-purpose hash used for password storage",
        FindingCategory.CONTEXT_DEPENDENT,
        RiskLevel.MEDIUM,
        "{algorithm} is secure as a hash function, but it is designed to be fast, which makes "
        "offline brute-force of password hashes cheap. Identifiers suggest password handling: "
        "{evidence}.",
        "Store passwords with a memory-hard password hashing function: Argon2id (argon2-cffi), "
        "scrypt, or bcrypt with a work factor of at least 10.",
        lambda u, t: bool(u.context.password_terms) and _not_declared_non_security(u),
        _FAST_HASHES,
        context_based=True,
        cwe=("CWE-916",),
        references=(_OWASP_PW,),
    ),
    RiskRule(
        "CI-HASH-030",
        "Hash algorithm selected at runtime",
        FindingCategory.CONTEXT_DEPENDENT,
        RiskLevel.LOW,
        "The hash algorithm name is not a literal, so the scanner cannot determine which "
        "algorithm is used. A configurable algorithm may allow weak choices such as MD5.",
        "Restrict the algorithm to an allow-list of approved names (e.g. SHA-256, SHA-384, "
        "SHA-512) and validate configuration values.",
        lambda u, t: u.params.get("dynamic_algorithm") is True,
        frozenset({"UNKNOWN"}),
        cwe=("CWE-327",),
    ),
    RiskRule(
        "CI-CIPH-001",
        "DES cipher",
        FindingCategory.DEPRECATED_ALGORITHM,
        RiskLevel.HIGH,
        "Single DES has a 56-bit effective key and can be brute-forced with commodity hardware. "
        "It has been withdrawn by NIST.",
        "Replace with AES-256-GCM or ChaCha20-Poly1305 (cryptography's AESGCM / ChaCha20Poly1305).",
        lambda u, t: True,
        frozenset({"DES"}),
        cwe=("CWE-327",),
        references=(_NIST_131A,),
    ),
    RiskRule(
        "CI-CIPH-002",
        "Triple DES (3DES) cipher",
        FindingCategory.DEPRECATED_ALGORITHM,
        RiskLevel.MEDIUM,
        "3DES uses a 64-bit block size (vulnerable to Sweet32-style birthday attacks) and NIST "
        "disallowed it for encryption after 2023. Decrypting legacy data may still be acceptable.",
        "Use AES-256-GCM for new encryption; restrict 3DES to decrypting legacy data during migration.",
        lambda u, t: True,
        frozenset({"3DES"}),
        cwe=("CWE-327",),
        references=(_NIST_131A, "CVE-2016-2183 (Sweet32)"),
    ),
    RiskRule(
        "CI-CIPH-003",
        "RC4 / RC2 stream or block cipher",
        FindingCategory.DEPRECATED_ALGORITHM,
        RiskLevel.HIGH,
        "{algorithm} has practical statistical or key-recovery weaknesses and is prohibited in "
        "modern protocols (RFC 7465 for RC4).",
        "Replace with an AEAD cipher: AES-GCM or ChaCha20-Poly1305.",
        lambda u, t: True,
        frozenset({"RC4", "RC2"}),
        cwe=("CWE-327",),
        references=("RFC 7465",),
    ),
    RiskRule(
        "CI-CIPH-004",
        "Legacy 64-bit block cipher {algorithm}",
        FindingCategory.DEPRECATED_ALGORITHM,
        RiskLevel.LOW,
        "{algorithm} uses a 64-bit block size, which limits the amount of data that can be safely "
        "encrypted under one key (birthday bound), and is considered legacy.",
        "Prefer AES-GCM or ChaCha20-Poly1305 for new designs.",
        lambda u, t: True,
        frozenset({"Blowfish", "CAST5", "IDEA"}),
        cwe=("CWE-327",),
    ),
    RiskRule(
        "CI-CIPH-010",
        "ECB block cipher mode",
        FindingCategory.WEAK_CONFIGURATION,
        RiskLevel.HIGH,
        "ECB mode encrypts identical plaintext blocks to identical ciphertext blocks, leaking "
        "data patterns, and provides no integrity protection - regardless of the cipher's strength.",
        "Use an authenticated mode such as AES-GCM (cryptography's AESGCM) or ChaCha20-Poly1305 "
        "with a unique nonce per message.",
        lambda u, t: u.params.get("mode") == "ECB",
        None,
        cwe=("CWE-327",),
        references=("NIST SP 800-38A",),
    ),
    RiskRule(
        "CI-KEY-001",
        "Hard-coded cryptographic key",
        FindingCategory.HARDCODED_SECRET,
        RiskLevel.HIGH,
        "A key for {algorithm} is supplied as a literal in source code. Anyone with access to the "
        "code (or its history) can recover it. The key value is not included in this report.",
        "Load keys from a secrets manager, KMS/HSM or environment-specific configuration; rotate "
        "the exposed key and purge it from version control history.",
        lambda u, t: u.params.get("hardcoded_key") is True,
        None,
        cwe=("CWE-321", "CWE-798"),
    ),
    RiskRule(
        "CI-KDF-005",
        "Hard-coded salt",
        FindingCategory.WEAK_CONFIGURATION,
        RiskLevel.MEDIUM,
        "A constant salt is passed to {algorithm}. A fixed salt allows precomputation attacks and "
        "makes identical inputs produce identical outputs across users.",
        "Generate a unique random salt per secret (e.g. secrets.token_bytes(16)) and store it "
        "alongside the derived value.",
        lambda u, t: u.params.get("hardcoded_salt") is True,
        None,
        cwe=("CWE-760",),
        references=(_OWASP_PW,),
    ),
    RiskRule(
        "CI-ASYM-001",
        "{algorithm} key size below minimum",
        FindingCategory.WEAK_CONFIGURATION,
        RiskLevel.HIGH,
        "{algorithm} is configured with a {key_size}-bit key, below the configured minimum of "
        "{min_rsa_key_bits} bits. Keys this small no longer provide adequate security.",
        "Use at least 2048-bit keys (3072 bits for protection beyond 2030), or move to elliptic-curve "
        "algorithms such as Ed25519 / P-256.",
        lambda u, t: (_param_int(u, "key_size") or t.min_rsa_key_bits) < t.min_rsa_key_bits,
        frozenset({"RSA", "DSA", "DH"}),
        cwe=("CWE-326",),
        references=(_NIST_131A, "NIST SP 800-57 Part 1"),
    ),
    RiskRule(
        "CI-ASYM-002",
        "RSA public exponent too small",
        FindingCategory.WEAK_CONFIGURATION,
        RiskLevel.MEDIUM,
        "The RSA public exponent is {public_exponent}. Small exponents (such as 3) have enabled "
        "practical attacks when combined with weak padding.",
        "Use the standard public exponent 65537.",
        lambda u, t: (_param_int(u, "public_exponent") or 65537) < 65537,
        frozenset({"RSA"}),
        cwe=("CWE-326",),
    ),
    RiskRule(
        "CI-ASYM-003",
        "RSA PKCS#1 v1.5 encryption padding",
        FindingCategory.WEAK_CONFIGURATION,
        RiskLevel.MEDIUM,
        "PKCS#1 v1.5 padding is used for RSA encryption. It is vulnerable to padding-oracle attacks "
        "(Bleichenbacher) when decryption errors are observable.",
        "Use RSA-OAEP with SHA-256 for encryption, or prefer hybrid encryption with an AEAD cipher.",
        lambda u, t: u.params.get("padding") == "PKCS1v15" and u.params.get("purpose") == "encryption",
        frozenset({"RSA"}),
        group="rsa-padding",
        cwe=("CWE-780",),
        references=("RFC 8017",),
    ),
    RiskRule(
        "CI-ASYM-004",
        "RSA PKCS#1 v1.5 padding (purpose not determined)",
        FindingCategory.CONTEXT_DEPENDENT,
        RiskLevel.LOW,
        "PKCS#1 v1.5 padding is used but the scanner could not tell whether it is for signatures "
        "(acceptable) or encryption (vulnerable to padding-oracle attacks).",
        "If used for encryption, switch to OAEP. For signatures, PKCS#1 v1.5 is acceptable, though "
        "PSS is preferred for new designs.",
        lambda u, t: u.params.get("padding") == "PKCS1v15" and u.params.get("purpose") == "unknown",
        frozenset({"RSA"}),
        group="rsa-padding",
        cwe=("CWE-780",),
    ),
    RiskRule(
        "CI-ECC-001",
        "Elliptic curve below minimum strength",
        FindingCategory.WEAK_CONFIGURATION,
        RiskLevel.HIGH,
        "The curve {curve} provides about {curve_bits} bits of key size, below the configured "
        "minimum of {min_ec_curve_bits}.",
        "Use P-256, P-384, Ed25519 or X25519. For python-ecdsa, always pass an explicit curve "
        "(its default is NIST P-192).",
        lambda u, t: (_param_int(u, "curve_bits") or t.min_ec_curve_bits) < t.min_ec_curve_bits,
        None,
        cwe=("CWE-326",),
        references=(_NIST_131A,),
    ),
    RiskRule(
        "CI-KDF-001",
        "PBKDF2 iteration count far too low",
        FindingCategory.WEAK_CONFIGURATION,
        RiskLevel.HIGH,
        "PBKDF2 is configured with {iterations} iterations ({iterations_source}), below "
        "{pbkdf2_high_risk_iterations}. Derived keys or password hashes can be brute-forced quickly.",
        "Use at least 600,000 iterations for PBKDF2-HMAC-SHA256 (OWASP 2023), or migrate to Argon2id.",
        lambda u, t: (_param_int(u, "iterations") or t.min_pbkdf2_iterations) < t.pbkdf2_high_risk_iterations,
        frozenset({"PBKDF2"}),
        group="pbkdf2-iterations",
        cwe=("CWE-916",),
        references=(_OWASP_PW,),
    ),
    RiskRule(
        "CI-KDF-002",
        "PBKDF2 iteration count below recommendation",
        FindingCategory.WEAK_CONFIGURATION,
        RiskLevel.MEDIUM,
        "PBKDF2 is configured with {iterations} iterations ({iterations_source}), below the "
        "configured minimum of {min_pbkdf2_iterations}.",
        "Increase the iteration count (OWASP 2023: 600,000 for HMAC-SHA256, 210,000 for "
        "HMAC-SHA512) and re-hash passwords on next login.",
        lambda u, t: (_param_int(u, "iterations") or t.min_pbkdf2_iterations) < t.min_pbkdf2_iterations,
        frozenset({"PBKDF2"}),
        group="pbkdf2-iterations",
        cwe=("CWE-916",),
        references=(_OWASP_PW,),
    ),
    RiskRule(
        "CI-KDF-003",
        "PBKDF2 with legacy PRF",
        FindingCategory.WEAK_CONFIGURATION,
        RiskLevel.LOW,
        "PBKDF2 uses HMAC-{digest} as its PRF. HMAC-{digest} is not practically broken in this role, "
        "but it is deprecated by policy and needs far higher iteration counts for equal strength.",
        "Use PBKDF2-HMAC-SHA256 or SHA-512 (or Argon2id). For PyCryptodome, pass "
        "hmac_hash_module=SHA256 explicitly - the default is SHA-1.",
        lambda u, t: u.params.get("digest") in _WEAK_DIGESTS,
        frozenset({"PBKDF2"}),
        cwe=("CWE-327",),
        references=(_OWASP_PW,),
    ),
    RiskRule(
        "CI-KDF-010",
        "Bcrypt work factor below minimum",
        FindingCategory.WEAK_CONFIGURATION,
        RiskLevel.MEDIUM,
        "bcrypt is configured with {rounds} rounds (cost factor), below the configured minimum of "
        "{min_bcrypt_rounds}.",
        "Use a cost factor of at least 10 (12 is the library default) and re-hash on next login.",
        lambda u, t: (_param_int(u, "rounds") or t.min_bcrypt_rounds) < t.min_bcrypt_rounds,
        frozenset({"Bcrypt"}),
        cwe=("CWE-916",),
        references=(_OWASP_PW,),
    ),
    RiskRule(
        "CI-KDF-020",
        "Argon2 parameters below recommendation",
        FindingCategory.WEAK_CONFIGURATION,
        RiskLevel.MEDIUM,
        "Argon2 is configured below the recommended minimum (memory {min_argon2_memory_kib} KiB, "
        "time cost {min_argon2_time_cost}); found memory_cost={memory_cost_kib} KiB, "
        "time_cost={time_cost}.",
        "Use Argon2id with at least m=19456 KiB, t=2, p=1 (OWASP), or the argon2-cffi defaults.",
        lambda u, t: (
            (_param_int(u, "memory_cost_kib") or t.min_argon2_memory_kib) < t.min_argon2_memory_kib
            or (_param_int(u, "time_cost") or t.min_argon2_time_cost) < t.min_argon2_time_cost
        ),
        frozenset({"Argon2"}),
        cwe=("CWE-916",),
        references=(_OWASP_PW, "RFC 9106"),
    ),
    RiskRule(
        "CI-MAC-001",
        "HMAC with legacy hash {digest}",
        FindingCategory.CONTEXT_DEPENDENT,
        RiskLevel.LOW,
        "HMAC is used with {digest}. HMAC-{digest} is not practically broken, because HMAC does not "
        "rely on collision resistance, but {digest} is deprecated and may fail compliance reviews.",
        "Use HMAC-SHA-256. For PyCryptodome, pass digestmod explicitly - HMAC.new defaults to MD5.",
        lambda u, t: u.params.get("digest") in _WEAK_DIGESTS,
        frozenset({"HMAC"}),
        cwe=("CWE-327",),
        references=("RFC 6151",),
    ),
    RiskRule(
        "CI-RNG-001",
        "Non-cryptographic PRNG used in a security context",
        FindingCategory.INSECURE_RANDOMNESS,
        RiskLevel.HIGH,
        "The random module uses the Mersenne Twister, whose output is predictable after observing "
        "624 outputs. Identifiers indicate a security purpose: {evidence}.",
        "Use the secrets module (secrets.token_urlsafe, secrets.token_bytes, secrets.choice) or "
        "random.SystemRandom for security-sensitive values.",
        lambda u, t: u.context.security_relevant,
        frozenset({"random (Mersenne Twister)"}),
        context_based=True,
        cwe=("CWE-338",),
        references=("Python docs: random module security warning",),
    ),
    RiskRule(
        "CI-RNG-010",
        "Short security token",
        FindingCategory.WEAK_CONFIGURATION,
        RiskLevel.LOW,
        "A token is generated from {nbytes} random bytes, below the configured minimum of "
        "{min_token_bytes} bytes (128 bits).",
        "Use at least 16 bytes of randomness (32 is the secrets module default).",
        lambda u, t: (_param_int(u, "nbytes") or t.min_token_bytes) < t.min_token_bytes,
        frozenset({"secrets"}),
        cwe=("CWE-331",),
    ),
)


class _DefaultFormatter(string.Formatter):
    def get_value(self, key: int | str, args: object, kwargs: Mapping[str, object]) -> object:
        if isinstance(key, str):
            value = kwargs.get(key)
            return "unknown" if value is None else value
        return super().get_value(key, args, kwargs)  # type: ignore[arg-type]


_FORMATTER = _DefaultFormatter()


def _render(template: str, values: Mapping[str, object]) -> str:
    return _FORMATTER.vformat(template, (), values)


def finding_fingerprint(rule_id: str, usage: Usage) -> str:
    """Stable identifier for a finding, suitable for baselines and suppression lists."""
    raw = f"{rule_id}|{usage.file}|{usage.line}|{usage.column}|{usage.api}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


class RiskEngine:
    """Evaluate usages against the rule set."""

    def __init__(
        self,
        thresholds: Thresholds | None = None,
        overrides: Mapping[str, RuleOverride] | None = None,
        rules: Iterable[RiskRule] = DEFAULT_RULES,
    ) -> None:
        self.thresholds = thresholds or Thresholds()
        self.rules = tuple(rules)
        known = {rule.rule_id for rule in self.rules}
        self.overrides = dict(overrides or {})
        unknown = sorted(set(self.overrides) - known)
        if unknown:
            raise ConfigError(f"unknown rule id(s) in configuration: {', '.join(unknown)}")

    def _effective(self, rule: RiskRule) -> RiskLevel | None:
        override = self.overrides.get(rule.rule_id)
        if override is None:
            return rule.risk
        if override.enabled is False:
            return None
        return override.risk or rule.risk

    def evaluate(self, usages: Iterable[Usage]) -> list[Finding]:
        """Evaluate all usages and return findings sorted by severity then location."""
        findings: list[Finding] = []
        for usage in usages:
            findings.extend(self.evaluate_usage(usage))
        findings.sort(key=lambda f: (-f.risk.rank, f.file, f.line, f.column, f.rule_id))
        return findings

    def evaluate_usage(self, usage: Usage) -> list[Finding]:
        """Evaluate one usage."""
        if usage.method.value == "ast-import":
            return []
        findings: list[Finding] = []
        fired_groups: set[str] = set()
        values: dict[str, object] = {
            **vars(self.thresholds),
            **usage.params,
            "algorithm": usage.algorithm,
            "evidence": ", ".join(usage.context.evidence) or "none",
        }
        for rule in self.rules:
            if rule.algorithms is not None and usage.algorithm not in rule.algorithms:
                continue
            if rule.group is not None and rule.group in fired_groups:
                continue
            risk = self._effective(rule)
            if risk is None:
                continue
            if not rule.predicate(usage, self.thresholds):
                continue
            if rule.group is not None:
                fired_groups.add(rule.group)
            confidence = usage.confidence
            if rule.context_based:
                confidence = Confidence.weakest(confidence, usage.context.confidence)
            findings.append(
                Finding(
                    finding_id=finding_fingerprint(rule.rule_id, usage),
                    rule_id=rule.rule_id,
                    title=_render(rule.title, values),
                    algorithm=usage.algorithm,
                    library=usage.library,
                    api=usage.api,
                    file=usage.file,
                    line=usage.line,
                    column=usage.column,
                    method=usage.method,
                    risk=risk,
                    category=rule.category,
                    confidence=confidence,
                    explanation=_render(rule.explanation, values),
                    remediation=_render(rule.remediation, values),
                    asset_ref=asset_ref(usage.algorithm, usage.primitive),
                    cwe=rule.cwe,
                    references=rule.references,
                    context_evidence=usage.context.evidence,
                    snippet=usage.snippet,
                )
            )
        return findings
