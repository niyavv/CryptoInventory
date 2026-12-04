"""Code that must NOT produce findings (or must produce only low-severity ones)."""

from __future__ import annotations

import pytest

from cryptoinventory.models import RiskLevel

from .conftest import analyze, findings, rule_ids, usages

CLEAN_SNIPPETS = {
    "random for a dice game": """
        import random
        def roll_dice():
            return random.randint(1, 6)
    """,
    "random as sort key": """
        import random
        shuffled = sorted(items, key=lambda _: random.random())
    """,
    "random jitter for retries": """
        import random
        retry_delay = base * random.uniform(0.5, 1.5)
    """,
    "random over dict keys": """
        import random
        pick = random.choice(list(mapping.keys()))
    """,
    "SystemRandom is a CSPRNG": """
        import random
        token = random.SystemRandom().choice(alphabet)
    """,
    "local function named md5": """
        def md5(data):
            return data
        md5(b"x")
    """,
    "method called md5 on unrelated object": """
        checksum = response.md5()
        obj.sha1
    """,
    "algorithm names in strings and comments": """
        # we used MD5 and DES here long ago
        DOC = "md5 sha1 DES RC4 ECB"
    """,
    "variable named like a cipher": """
        aes = load_config()["aes"]
        des = "description"
    """,
    "sha256 for file integrity": """
        import hashlib
        def file_checksum(path):
            return hashlib.sha256(open(path, "rb").read()).hexdigest()
    """,
    "strong RSA": """
        from cryptography.hazmat.primitives.asymmetric import rsa
        rsa.generate_private_key(public_exponent=65537, key_size=3072)
    """,
    "RSA key size from configuration is not assumed weak": """
        from cryptography.hazmat.primitives.asymmetric import rsa
        rsa.generate_private_key(public_exponent=65537, key_size=settings.KEY_SIZE)
    """,
    "default bcrypt": """
        import bcrypt
        bcrypt.hashpw(password, bcrypt.gensalt())
    """,
    "modern PBKDF2": """
        import hashlib
        hashlib.pbkdf2_hmac("sha256", password, salt, 600_000)
    """,
    "secrets default token": """
        import secrets
        reset_token = secrets.token_urlsafe()
    """,
    "AES-GCM with random key": """
        import os
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        key = AESGCM.generate_key(bit_length=256)
        AESGCM(key).encrypt(os.urandom(12), data, None)
    """,
    "RSA PKCS1v15 for signatures": """
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives import hashes
        private_key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    """,
    "HMAC-SHA256": """
        import hmac, hashlib
        hmac.new(key, msg, hashlib.sha256).hexdigest()
    """,
    "shadowed module name without import": """
        hashlib = FakeHashlib()
        hashlib.md5(b"x")
    """,
}


@pytest.mark.parametrize("code", CLEAN_SNIPPETS.values(), ids=list(CLEAN_SNIPPETS))
def test_no_findings(code: str) -> None:
    assert findings(code) == []


def test_md5_with_usedforsecurity_false_is_informational_only() -> None:
    result = findings(
        """
        import hashlib
        password_digest = hashlib.md5(data, usedforsecurity=False)
        """
    )
    assert [(f.rule_id, f.risk) for f in result] == [("CI-HASH-001", RiskLevel.INFO)]


def test_md5_for_etag_is_low_not_high() -> None:
    result = findings(
        """
        import hashlib
        etag = hashlib.md5(body).hexdigest()
        """
    )
    assert [(f.rule_id, f.risk) for f in result] == [("CI-HASH-003", RiskLevel.LOW)]


def test_cache_key_is_not_treated_as_cryptographic_key() -> None:
    assert rule_ids("import hashlib\ncache_key = hashlib.md5(url).hexdigest()") == {"CI-HASH-003"}


def test_password_substring_is_not_matched_inside_unrelated_words() -> None:
    # "passport" must not be treated as a password identifier.
    assert rule_ids("import hashlib\npassport_number_hash = hashlib.sha256(x).hexdigest()") == set()


def test_non_security_random_calls_are_counted_not_reported() -> None:
    result = analyze(
        """
        import random
        random.shuffle(deck)
        random.random()
        """
    )
    assert result.usages == []
    assert result.ignored_random_calls == 2


def test_import_alone_produces_no_findings() -> None:
    assert findings("from Crypto.Cipher import DES\nimport hashlib\n") == []
    assert usages("from Crypto.Cipher import DES\n") == []
