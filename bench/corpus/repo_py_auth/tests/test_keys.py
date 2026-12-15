from cryptography.hazmat.primitives.asymmetric import rsa


def test_roundtrip():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # @tp sev=low
    assert key.key_size == 2048
