"""Replace RSA/ECDSA/EdDSA signatures with ML-DSA-65 (FIPS 204).

Needs: pip install liboqs-python
Use SLH-DSA (FIPS 205, e.g. "SPHINCS+-SHA2-128s-simple" in older liboqs) if you want a hash-based fallback.
"""
import oqs

SIG = "ML-DSA-65"


def keygen():
    """Returns (signer_object_holding_the_secret_key, public_key_bytes)."""
    signer = oqs.Signature(SIG)
    return signer, signer.generate_keypair()


def sign(signer: "oqs.Signature", message: bytes) -> bytes:
    return signer.sign(message)


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    with oqs.Signature(SIG) as verifier:
        return verifier.verify(message, signature, public_key)
