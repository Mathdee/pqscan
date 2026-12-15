
from cryptography.hazmat.primitives.asymmetric import ec

def make_shared(peer_public):
    private = ec.generate_private_key(ec.SECP256R1())
    return private.exchange(ec.ECDH(), peer_public)
