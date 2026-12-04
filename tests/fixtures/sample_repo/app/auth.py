"""Authentication helpers with several deliberate weaknesses (test fixture)."""

import hashlib
import random
import string

import bcrypt
from Crypto.Protocol.KDF import PBKDF2

ALPHABET = string.ascii_letters + string.digits


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


def generate_reset_token() -> str:
    reset_token = "".join(random.choice(ALPHABET) for _ in range(32))
    return reset_token


def legacy_bcrypt(pw: bytes) -> bytes:
    return bcrypt.hashpw(pw, bcrypt.gensalt(rounds=6))


def derive_key(passphrase: bytes) -> bytes:
    return PBKDF2(passphrase, b"static-salt-value", 32)
