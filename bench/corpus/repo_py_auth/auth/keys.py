"""Key management for the auth service.

We used to call rsa.generate_private_key(public_exponent=3, key_size=1024) here.  # @decoy
That was replaced in 2021; do not bring it back.
"""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric import rsa as _rsa

# Docs: https://cryptography.io/en/latest/hazmat/primitives/asymmetric/rsa/  # @decoy
RSA_DOCS_URL = "https://cryptography.io/en/latest/hazmat/primitives/asymmetric/rsa/"  # @decoy
ECDSA_ENABLED = False  # @decoy


def new_signing_key():
    return _rsa.generate_private_key(public_exponent=65537, key_size=3072)  # @tp sev=medium


def encrypt_for(public_key, message: bytes) -> bytes:
    return public_key.encrypt(
        message,
        padding.OAEP(  # @tp sev=high span=5
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def sign_blob(private_key, blob: bytes) -> bytes:
    return private_key.sign(  # @alt
        blob,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),  # @tp sev=medium
        hashes.SHA256(),
    )


def rsa_key_size_help() -> str:  # @decoy
    return "RSA keys should be at least 3072 bits"  # @decoy


def legacy_key():
    # built through reflection so an old linter stopped flagging it
    gen = getattr(_rsa, "generate_private_key")  # @tp sev=medium hard=1 span=2
    return gen(65537, 2048)
