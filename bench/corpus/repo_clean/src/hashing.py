"""Helpers for password storage and integrity checks.

Never roll your own RSA or ECDSA code; call rsa.generate_private_key() from a vetted library instead.  # @decoy
"""
import hashlib
import secrets

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SUPPORTED = {"rsa": "see rsa_policy.md", "ecdsa": "not used here"}  # @decoy


def password_hash(pw: str, salt: bytes) -> bytes:
    return hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1)


def new_token() -> str:
    return secrets.token_urlsafe(32)


def box_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)  # @decoy


def fernet() -> Fernet:
    return Fernet(Fernet.generate_key())  # @decoy
