"""Modern, well-configured cryptography: should produce no findings (test fixture)."""

import hashlib
import hmac
import os
import random
import secrets

import bcrypt
from argon2 import PasswordHasher
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

password_hasher = PasswordHasher()


def encrypt(plaintext: bytes) -> tuple[bytes, bytes, bytes]:
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    return key, nonce, AESGCM(key).encrypt(nonce, plaintext, None)


def file_checksum(path: str) -> str:
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def new_session_token() -> str:
    return secrets.token_urlsafe()


def keys():
    signing = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    exchange = ec.generate_private_key(ec.SECP256R1())
    return signing, exchange


def store_password(password: bytes) -> bytes:
    return bcrypt.hashpw(password, bcrypt.gensalt())


def derive(password: bytes, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600_000)
    return kdf.derive(password)


def mac(key: bytes, message: bytes) -> str:
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def pick_otp_digit() -> int:
    return random.SystemRandom().randint(0, 9)
