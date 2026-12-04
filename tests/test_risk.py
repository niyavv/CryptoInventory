"""Risk classification, rule configuration and finding structure."""

from __future__ import annotations

import pytest

from cryptoinventory.config import ConfigError, RuleOverride, Thresholds
from cryptoinventory.models import Confidence, FindingCategory, RiskLevel
from cryptoinventory.risk import DEFAULT_RULES, RiskEngine

from .conftest import findings, rule_ids

RULE_CASES = [
    (
        "CI-HASH-002",
        RiskLevel.HIGH,
        "import hashlib\ndef store(password):\n    return hashlib.md5(password).hexdigest()",
    ),
    ("CI-HASH-004", RiskLevel.MEDIUM, "import hashlib\ndigest = hashlib.md5(data).hexdigest()"),
    ("CI-HASH-012", RiskLevel.HIGH, "import hashlib\napi_secret_digest = hashlib.sha1(s).digest()"),
    ("CI-HASH-014", RiskLevel.MEDIUM, "import hashlib\nhashlib.sha1(data)"),
    ("CI-HASH-020", RiskLevel.MEDIUM, "import hashlib\npassword_hash = hashlib.sha256(pw).hexdigest()"),
    ("CI-HASH-030", RiskLevel.LOW, "import hashlib\nhashlib.new(settings.HASH)"),
    ("CI-CIPH-001", RiskLevel.HIGH, "from Crypto.Cipher import DES\nDES.new(k, DES.MODE_CBC)"),
    ("CI-CIPH-002", RiskLevel.MEDIUM, "from Crypto.Cipher import DES3\nDES3.new(k, DES3.MODE_CBC)"),
    ("CI-CIPH-003", RiskLevel.HIGH, "from Crypto.Cipher import ARC4\nARC4.new(k)"),
    ("CI-CIPH-004", RiskLevel.LOW, "from Crypto.Cipher import Blowfish\nBlowfish.new(k, Blowfish.MODE_CBC)"),
    ("CI-CIPH-010", RiskLevel.HIGH, "from Crypto.Cipher import AES\nAES.new(k, AES.MODE_ECB)"),
    (
        "CI-CIPH-010",
        RiskLevel.HIGH,
        "from cryptography.hazmat.primitives.ciphers import modes\nm = modes.ECB()",
    ),
    (
        "CI-KEY-001",
        RiskLevel.HIGH,
        "from cryptography.fernet import Fernet\nFernet(b'aGVsbG8gd29ybGQgdGhpcyBpcyBhIGtleQ==')",
    ),
    ("CI-KEY-001", RiskLevel.HIGH, "import hmac\nhmac.new('static-key'.encode(), m, 'sha256')"),
    ("CI-KDF-005", RiskLevel.MEDIUM, "import hashlib\nhashlib.pbkdf2_hmac('sha256', p, b'salt', 600000)"),
    ("CI-ASYM-001", RiskLevel.HIGH, "from Crypto.PublicKey import RSA\nRSA.generate(1024)"),
    (
        "CI-ASYM-001",
        RiskLevel.HIGH,
        "from cryptography.hazmat.primitives.asymmetric import dsa\ndsa.generate_private_key(1024)",
    ),
    (
        "CI-ASYM-002",
        RiskLevel.MEDIUM,
        "from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(3, 2048)",
    ),
    ("CI-ASYM-003", RiskLevel.MEDIUM, "from Crypto.Cipher import PKCS1_v1_5\nPKCS1_v1_5.new(key)"),
    (
        "CI-ASYM-004",
        RiskLevel.LOW,
        "from cryptography.hazmat.primitives.asymmetric import padding\np = padding.PKCS1v15()",
    ),
    ("CI-ECC-001", RiskLevel.HIGH, "import ecdsa\necdsa.SigningKey.generate()"),
    ("CI-KDF-001", RiskLevel.HIGH, "import hashlib\nhashlib.pbkdf2_hmac('sha256', p, s, 1000)"),
    ("CI-KDF-002", RiskLevel.MEDIUM, "import hashlib\nhashlib.pbkdf2_hmac('sha256', p, s, 100_000)"),
    ("CI-KDF-003", RiskLevel.LOW, "import hashlib\nhashlib.pbkdf2_hmac('sha1', p, s, 1_300_000)"),
    ("CI-KDF-010", RiskLevel.MEDIUM, "import bcrypt\nbcrypt.gensalt(rounds=4)"),
    ("CI-KDF-020", RiskLevel.MEDIUM, "from argon2 import PasswordHasher\nPasswordHasher(time_cost=1)"),
    ("CI-MAC-001", RiskLevel.LOW, "from Crypto.Hash import HMAC\nHMAC.new(k, m)"),
    ("CI-RNG-001", RiskLevel.HIGH, "import random\notp_code = random.randint(100000, 999999)"),
    ("CI-RNG-010", RiskLevel.LOW, "import secrets\nsecrets.token_hex(8)"),
]


@pytest.mark.parametrize(("rule_id", "risk", "code"), RULE_CASES)
def test_rule_fires_with_expected_risk(rule_id: str, risk: RiskLevel, code: str) -> None:
    matched = [f for f in findings(code) if f.rule_id == rule_id]
    assert matched, f"{rule_id} did not fire; got {[f.rule_id for f in findings(code)]}"
    assert matched[0].risk is risk


def test_every_default_rule_has_a_test_case() -> None:
    tested = {rule_id for rule_id, _, _ in RULE_CASES} | {
        "CI-HASH-001",
        "CI-HASH-003",
        "CI-HASH-011",
        "CI-HASH-013",
    }
    assert {r.rule_id for r in DEFAULT_RULES} <= tested


def test_rule_ids_are_unique() -> None:
    ids = [r.rule_id for r in DEFAULT_RULES]
    assert len(ids) == len(set(ids))


def test_grouped_rules_are_mutually_exclusive() -> None:
    result = findings("import hashlib\ndef login(password):\n    return hashlib.md5(password)")
    assert [f.rule_id for f in result] == ["CI-HASH-002"]


def test_pbkdf2_high_and_medium_iteration_rules_do_not_both_fire() -> None:
    ids = rule_ids("import hashlib\nhashlib.pbkdf2_hmac('sha256', p, s, 5)")
    assert "CI-KDF-001" in ids and "CI-KDF-002" not in ids


def test_multiple_independent_rules_can_fire_on_one_call() -> None:
    ids = rule_ids("from Crypto.Cipher import DES\nDES.new(b'8bytekey', DES.MODE_ECB)")
    assert {"CI-CIPH-001", "CI-CIPH-010", "CI-KEY-001"} <= ids


def test_finding_contains_all_required_fields() -> None:
    (finding,) = findings("from Crypto.PublicKey import RSA\nRSA.generate(1024)")
    assert finding.algorithm == "RSA"
    assert finding.file == "snippet.py"
    assert finding.line == 2
    assert finding.method.value == "ast-call"
    assert finding.risk is RiskLevel.HIGH
    assert finding.category is FindingCategory.WEAK_CONFIGURATION
    assert finding.confidence is Confidence.HIGH
    assert "1024-bit" in finding.explanation
    assert "2048" in finding.explanation
    assert finding.remediation
    assert finding.cwe == ("CWE-326",)
    assert finding.asset_ref == "crypto:pke:rsa"
    assert len(finding.finding_id) == 16


def test_finding_ids_are_deterministic() -> None:
    code = "import hashlib\nhashlib.md5(x)"
    assert findings(code)[0].finding_id == findings(code)[0].finding_id


def test_context_based_confidence_is_reduced_for_scope_only_evidence() -> None:
    (finding,) = findings(
        """
        import random
        def generate_password():
            return random.random()
        """
    )
    assert finding.rule_id == "CI-RNG-001"
    assert finding.confidence is Confidence.MEDIUM


def test_override_disables_rule() -> None:
    engine = RiskEngine(overrides={"CI-CIPH-002": RuleOverride(enabled=False)})
    assert rule_ids("from Crypto.Cipher import DES3\nDES3.new(k, DES3.MODE_CBC)", engine) == set()


def test_override_changes_risk() -> None:
    engine = RiskEngine(overrides={"CI-CIPH-002": RuleOverride(risk=RiskLevel.CRITICAL)})
    (finding,) = findings("from Crypto.Cipher import DES3\nDES3.new(k, DES3.MODE_CBC)", engine)
    assert finding.risk is RiskLevel.CRITICAL


def test_unknown_rule_override_is_rejected() -> None:
    with pytest.raises(ConfigError, match="CI-NOPE-999"):
        RiskEngine(overrides={"CI-NOPE-999": RuleOverride(enabled=False)})


def test_thresholds_are_configurable() -> None:
    code = "from Crypto.PublicKey import RSA\nRSA.generate(2048)"
    assert rule_ids(code) == set()
    strict = RiskEngine(Thresholds(min_rsa_key_bits=3072))
    (finding,) = findings(code, strict)
    assert finding.rule_id == "CI-ASYM-001"
    assert "3072" in finding.explanation


def test_explanation_renders_unknown_placeholders_safely() -> None:
    (finding,) = findings("from argon2 import PasswordHasher\nPasswordHasher(time_cost=1)")
    assert "memory_cost=unknown" in finding.explanation
    assert "{" not in finding.explanation


def test_findings_sorted_by_risk() -> None:
    result = findings(
        """
        import secrets
        from Crypto.Cipher import AES
        secrets.token_hex(4)
        AES.new(k, AES.MODE_ECB)
        """
    )
    ranks = [f.risk.rank for f in result]
    assert ranks == sorted(ranks, reverse=True)


def test_risk_level_parse() -> None:
    assert RiskLevel.parse(" High ") is RiskLevel.HIGH
    with pytest.raises(ValueError, match="expected one of"):
        RiskLevel.parse("severe")
