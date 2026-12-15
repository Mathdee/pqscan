"""Demo: sign a message with an ECDSA key."""  # @decoy
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

key = ec.generate_private_key(ec.SECP256R1())  # @tp sev=low
sig = key.sign(b"hello", ec.ECDSA(hashes.SHA256()))  # @tp sev=low
print(len(sig))
