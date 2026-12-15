import os

import jwt

TOKEN_TTL = 900
ALGORITHM = "RS256"  # @alt


def issue(claims: dict, private_key: str) -> str:
    return jwt.encode(claims, private_key, algorithm=ALGORITHM)  # @tp sev=medium


def verify(token: str, public_key: str) -> dict:
    return jwt.decode(token, public_key, algorithms=["RS256"])  # @tp sev=medium


def issue_internal(claims: dict) -> str:
    # service-to-service tokens use a shared secret, nothing to migrate
    return jwt.encode(claims, os.environ["INTERNAL_SECRET"], algorithm="HS256")
