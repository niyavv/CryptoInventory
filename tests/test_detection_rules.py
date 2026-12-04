"""Detection of each required algorithm/library across supported APIs."""

from __future__ import annotations

import pytest

from .conftest import analyze, usages

CASES = [
    ("MD5", "import hashlib\nhashlib.md5(b'x')"),
    ("MD5", "import hashlib\nhashlib.new('MD5')"),
    ("MD5", "from Crypto.Hash import MD5\nMD5.new(b'x')"),
    ("MD5", "from cryptography.hazmat.primitives import hashes\nhashes.MD5()"),
    ("SHA-1", "import hashlib\nhashlib.sha1(b'x')"),
    ("SHA-1", "import hashlib\nhashlib.new('sha-1')"),
    ("SHA-1", "from cryptography.hazmat.primitives import hashes\nhashes.SHA1()"),
    ("SHA-256", "import hashlib\nhashlib.sha256(b'x')"),
    ("SHA-256", "from Crypto.Hash import SHA256\nSHA256.new(b'x')"),
    ("SHA-384", "import hashlib\nhashlib.sha384(b'x')"),
    ("SHA-384", "from cryptography.hazmat.primitives import hashes\nhashes.SHA384()"),
    ("SHA-512", "import hashlib\nhashlib.sha512(b'x')"),
    ("SHA-512", "import hashlib\nhashlib.new('sha512')"),
    (
        "RSA",
        "from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(65537, 2048)",
    ),
    ("RSA", "from Crypto.PublicKey import RSA\nRSA.generate(2048)"),
    ("RSA", "from Crypto.PublicKey import RSA\nRSA.import_key(data)"),
    ("RSA", "import rsa\nrsa.newkeys(2048)"),
    (
        "ECC",
        "from cryptography.hazmat.primitives.asymmetric import ec\nec.generate_private_key(ec.SECP384R1())",
    ),
    ("ECC", "from Crypto.PublicKey import ECC\nECC.generate(curve='P-256')"),
    ("ECDSA", "from cryptography.hazmat.primitives.asymmetric import ec\nec.ECDSA(h)"),
    (
        "Ed25519",
        "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\nEd25519PrivateKey.generate()",
    ),
    (
        "X25519",
        "from cryptography.hazmat.primitives.asymmetric import x25519\nx25519.X25519PrivateKey.generate()",
    ),
    ("AES", "from Crypto.Cipher import AES\nAES.new(k, AES.MODE_GCM)"),
    ("AES", "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nAESGCM(k)"),
    ("AES", "from cryptography.hazmat.primitives.ciphers import algorithms\nalgorithms.AES(k)"),
    ("AES", "from cryptography.fernet import Fernet\nFernet(k)"),
    ("DES", "from Crypto.Cipher import DES\nDES.new(k, DES.MODE_CBC, iv)"),
    ("3DES", "from Crypto.Cipher import DES3\nDES3.new(k, DES3.MODE_CBC, iv)"),
    ("3DES", "from cryptography.hazmat.primitives.ciphers import algorithms\nalgorithms.TripleDES(k)"),
    ("3DES", "from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES\nTripleDES(k)"),
    ("HMAC", "import hmac, hashlib\nhmac.new(k, m, hashlib.sha256)"),
    ("HMAC", "import hmac\nhmac.digest(k, m, 'sha256')"),
    ("HMAC", "from cryptography.hazmat.primitives import hmac, hashes\nhmac.HMAC(k, hashes.SHA256())"),
    ("HMAC", "from Crypto.Hash import HMAC, SHA256\nHMAC.new(k, digestmod=SHA256)"),
    ("PBKDF2", "import hashlib\nhashlib.pbkdf2_hmac('sha256', p, s, 600000)"),
    (
        "PBKDF2",
        "from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC\nPBKDF2HMAC(a, 32, s, 600000)",
    ),
    ("PBKDF2", "from Crypto.Protocol.KDF import PBKDF2\nPBKDF2(p, s, 32, count=600000)"),
    ("Argon2", "from argon2 import PasswordHasher\nPasswordHasher()"),
    ("Argon2", "import argon2\nargon2.low_level.hash_secret(p, s, 3, 65536, 4, 32, t)"),
    (
        "Argon2",
        "from cryptography.hazmat.primitives.kdf.argon2 import Argon2id\nArgon2id(salt=s, length=32, iterations=3, lanes=4, memory_cost=65536)",
    ),
    ("Bcrypt", "import bcrypt\nbcrypt.hashpw(p, bcrypt.gensalt())"),
    ("Bcrypt", "import bcrypt\nbcrypt.checkpw(p, h)"),
    ("scrypt", "import hashlib\nhashlib.scrypt(p, salt=s, n=2**14, r=8, p=1)"),
    ("secrets", "import secrets\nsecrets.token_hex(32)"),
    ("secrets", "from secrets import token_urlsafe\ntoken_urlsafe()"),
    ("secrets", "import secrets\nsecrets.choice(alphabet)"),
    ("random (Mersenne Twister)", "import random\napi_key = random.getrandbits(128)"),
    ("random (Mersenne Twister)", "from random import choice\npassword = choice(words)"),
]


@pytest.mark.parametrize(("algorithm", "code"), CASES)
def test_algorithm_is_detected(algorithm: str, code: str) -> None:
    found = {u.algorithm for u in usages(code)}
    assert algorithm in found, f"expected {algorithm}, got {found}"


def test_hashlib_new_with_unknown_name_does_not_echo_literal() -> None:
    found = usages("import hashlib\nhashlib.new('hunter2')")
    assert [u.algorithm for u in found] == ["UNKNOWN"]
    assert "hunter2" not in str(found[0].params)


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("from Crypto.Cipher import AES\nAES.new(k, AES.MODE_ECB)", {"mode": "ECB"}),
        ("from Crypto.Cipher import AES\nAES.new(k, 1)", {"mode": "ECB"}),
        ("from Crypto.Cipher import AES\nAES.new(k, mode=AES.MODE_CTR)", {"mode": "CTR"}),
        (
            "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
            "Cipher(algorithms.AES(b'0123456789abcdef'), modes.ECB())",
            {"mode": "ECB", "hardcoded_key": True, "key_bits": 128},
        ),
        (
            "import os\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM\nAESGCM(os.urandom(32))",
            {"mode": "GCM", "key_bits": 256},
        ),
        (
            "from cryptography.hazmat.primitives.asymmetric import rsa\n"
            "rsa.generate_private_key(public_exponent=3, key_size=1024)",
            {"key_size": 1024, "public_exponent": 3},
        ),
        (
            "from Crypto.PublicKey import RSA\nRSA.generate(bits=2048, e=65537)",
            {"key_size": 2048, "public_exponent": 65537},
        ),
        (
            "import ecdsa\necdsa.SigningKey.generate()",
            {"curve": "P-192", "curve_bits": 192, "curve_default": True},
        ),
        (
            "import ecdsa\necdsa.SigningKey.generate(curve=ecdsa.NIST384p)",
            {"curve": "P-384", "curve_bits": 384},
        ),
        (
            "from Crypto.PublicKey import ECC\nECC.generate(curve='secp256r1')",
            {"curve": "P-256", "curve_bits": 256},
        ),
        (
            "import hashlib\nhashlib.pbkdf2_hmac('sha1', p, b'salt', 1_000)",
            {"digest": "SHA-1", "iterations": 1000, "iterations_source": "explicit", "hardcoded_salt": True},
        ),
        (
            "from Crypto.Protocol.KDF import PBKDF2\nPBKDF2(p, s)",
            {
                "digest": "SHA-1",
                "digest_default": True,
                "iterations": 1000,
                "iterations_source": "library default",
            },
        ),
        ("from Crypto.Hash import HMAC\nHMAC.new(k)", {"digest": "MD5", "digest_default": True}),
        ("import bcrypt\nbcrypt.gensalt(8)", {"rounds": 8}),
        ("import secrets\nsecrets.token_bytes(8)", {"nbytes": 8}),
        ("import hashlib\nhashlib.md5(d, usedforsecurity=False)", {"usedforsecurity": False}),
    ],
)
def test_parameters_are_extracted(code: str, expected: dict[str, object]) -> None:
    # os.urandom is inventoried separately as a CSPRNG; ignore it here.
    found = [u for u in usages(code) if u.api != "os.urandom"]
    assert len(found) == 1, found
    assert found[0].params == expected


@pytest.mark.parametrize(
    ("code", "purpose"),
    [
        (
            "from cryptography.hazmat.primitives.asymmetric import padding\npub.encrypt(m, padding.PKCS1v15())",
            "encryption",
        ),
        (
            "from cryptography.hazmat.primitives.asymmetric import padding\npriv.sign(m, padding.PKCS1v15(), h)",
            "signature",
        ),
        (
            "from cryptography.hazmat.primitives.asymmetric import padding\npad = padding.PKCS1v15()",
            "unknown",
        ),
    ],
)
def test_pkcs1v15_purpose_is_inferred(code: str, purpose: str) -> None:
    assert usages(code)[0].params["purpose"] == purpose


def test_library_inventory_from_imports() -> None:
    result = analyze(
        """
        import nacl.secret
        import jwt
        from passlib.hash import bcrypt
        """
    )
    assert {r.library for r in result.imports} == {"PyNaCl", "PyJWT", "passlib"}
