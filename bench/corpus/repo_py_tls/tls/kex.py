"""Session key agreement for the relay."""
import cryptography.hazmat.primitives.asymmetric.dsa as dsa_mod
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.asymmetric import ec as elliptic
from cryptography.hazmat.primitives.asymmetric import x25519


def ephemeral_pair():
    private = elliptic.generate_private_key(elliptic.SECP256R1())  # @tp sev=medium
    return private, private.public_key()


def agree(private, peer_public):
    return private.exchange(elliptic.ECDH(), peer_public)  # @tp sev=high


def x25519_pair():
    return x25519.X25519PrivateKey.generate()  # @tp sev=high


def dh_params():
    return dh.generate_parameters(generator=2, key_size=2048)  # @tp sev=high


def audit_signing_key():
    return dsa_mod.generate_private_key(key_size=2048)  # @tp sev=medium
