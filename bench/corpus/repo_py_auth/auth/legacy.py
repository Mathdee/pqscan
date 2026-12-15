from cryptography.hazmat.primitives.asymmetric import ec

DEBUG_KEYS = False


def make_debug_key():
    if False:  # retained for reference only
        return ec.generate_private_key(ec.SECP256R1())  # @tp sev=low
    return None
