import hashlib
import hmac

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def fingerprint(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tag(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, "sha256").digest()


def new_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)  # @decoy


# Not to be confused with generate_private_key() on asymmetric keys.  # @decoy
