"""Symmetric and asymmetric crypto with weak configurations (test fixture)."""

import hmac
import hashlib

from Crypto.Cipher import AES, DES, DES3
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

SECRET_KEY = b"Sup3rS3cretKey!!"


def encrypt_ecb(data: bytes) -> bytes:
    cipher = AES.new(b"Sup3rS3cretKey!!", AES.MODE_ECB)
    return cipher.encrypt(data)


def encrypt_des(key: bytes, data: bytes) -> bytes:
    return DES.new(key, DES.MODE_CBC).encrypt(data)


def encrypt_3des(key: bytes, iv: bytes, data: bytes) -> bytes:
    return DES3.new(key, DES3.MODE_CBC, iv).encrypt(data)


def weak_rsa():
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)


def weak_curve():
    return ec.generate_private_key(ec.SECP192R1())


def rsa_encrypt(public_key, message: bytes) -> bytes:
    return public_key.encrypt(message, padding.PKCS1v15())


def sign_message(key: bytes, message: bytes) -> str:
    return hmac.new(key, message, hashlib.md5).hexdigest()
