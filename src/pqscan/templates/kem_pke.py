"""Replace RSA-OAEP public-key encryption with ML-KEM-768 + AES-256-GCM (KEM/DEM, FIPS 203).

Needs: pip install liboqs-python cryptography
"""
import os

import oqs
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEM = "ML-KEM-768"


def _key(shared_secret: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"kem-dem|v1").derive(shared_secret)


def new_recipient():
    """Returns (kem_object_holding_the_secret_key, public_key_bytes)."""
    kem = oqs.KeyEncapsulation(KEM)
    return kem, kem.generate_keypair()


def seal(recipient_public: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    with oqs.KeyEncapsulation(KEM) as kem:
        ct, ss = kem.encap_secret(recipient_public)
    nonce = os.urandom(12)
    return ct + nonce + AESGCM(_key(ss)).encrypt(nonce, plaintext, aad)


def open_sealed(kem: "oqs.KeyEncapsulation", blob: bytes, aad: bytes = b"") -> bytes:
    n = kem.details["length_ciphertext"]
    ct, nonce, body = blob[:n], blob[n:n + 12], blob[n + 12:]
    return AESGCM(_key(kem.decap_secret(ct))).decrypt(nonce, body, aad)
