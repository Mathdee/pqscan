"""Hybrid key exchange: X25519 + ML-KEM-768 (FIPS 203).

Needs: pip install liboqs-python cryptography
If either component is broken, the derived key is still secure.
"""
import oqs
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

KEM = "ML-KEM-768"


def _combine(ss_classical: bytes, ss_pq: bytes, context: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"hybrid-kex|" + context).derive(ss_classical + ss_pq)


class Responder:
    """Long-term or per-session side that publishes its keys first."""

    def __init__(self) -> None:
        self._x = X25519PrivateKey.generate()
        self._kem = oqs.KeyEncapsulation(KEM)
        self.kem_public = self._kem.generate_keypair()
        self.x_public = self._x.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    def finish(self, initiator_x_public: bytes, kem_ciphertext: bytes, context: bytes = b"v1") -> bytes:
        ss_c = self._x.exchange(X25519PublicKey.from_public_bytes(initiator_x_public))
        ss_pq = self._kem.decap_secret(kem_ciphertext)
        return _combine(ss_c, ss_pq, context)


def initiate(responder_x_public: bytes, responder_kem_public: bytes, context: bytes = b"v1"):
    """Returns (initiator_x_public, kem_ciphertext, shared_key)."""
    x = X25519PrivateKey.generate()
    ss_c = x.exchange(X25519PublicKey.from_public_bytes(responder_x_public))
    with oqs.KeyEncapsulation(KEM) as kem:
        ct, ss_pq = kem.encap_secret(responder_kem_public)
    return x.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw), ct, _combine(ss_c, ss_pq, context)
