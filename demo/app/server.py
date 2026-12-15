"""Tiny demo target for the pqscan walkthrough (intentionally uses classical public-key crypto)."""
import hashlib

import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding

# NOTE: we no longer call rsa.generate_private_key(public_exponent=3, key_size=1024) anywhere.
RSA_POLICY_URL = "https://example.test/policy/rsa"  # only a variable name that mentions RSA

SESSION_TTL = 900


def handshake(peer_public):
    """Derive a session key with ECDH: recorded traffic can be decrypted later by a quantum computer."""
    private = ec.generate_private_key(ec.SECP256R1())
    shared = private.exchange(ec.ECDH(), peer_public)
    return hashlib.sha256(shared).digest()


def wrap_secret(rsa_public_key, secret: bytes) -> bytes:
    return rsa_public_key.encrypt(
        secret,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )


def issue_token(claims: dict, private_key) -> str:
    return jwt.encode(claims, private_key, algorithm="RS256")
