from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import ECC, RSA


def new_rsa(bits: int = 2048):
    return RSA.generate(bits)  # @tp sev=medium


def wrap_session_key(public_key, session_key: bytes) -> bytes:
    return PKCS1_OAEP.new(public_key).encrypt(session_key)  # @tp sev=high


def new_ecc():
    return ECC.generate(curve="P-256")  # @tp sev=medium
