from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from jwt.algorithms import RSAAlgorithm
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher
from pwdlib.hashers.bcrypt import BcryptHasher

from app.core.config import settings

password_hash = PasswordHash(
    (
        Argon2Hasher(),
        BcryptHasher(),
    )
)


ALGORITHM = "HS256"


def create_access_token(subject: str | Any, expires_delta: timedelta) -> str:
    expire = datetime.now(timezone.utc) + expires_delta
    to_encode = {"exp": expire, "sub": str(subject)}
    encoded_jwt = jwt.encode(to_encode, settings.SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


def verify_password(
    plain_password: str, hashed_password: str
) -> tuple[bool, str | None]:
    return password_hash.verify_and_update(plain_password, hashed_password)


def get_password_hash(password: str) -> str:
    return password_hash.hash(password)



def get_oauth_public_key(token: str, jwks: dict) -> Any:
    # Extract public key from JWKS using token's kid.
    try:
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")

        if not kid:
            return None

        for key in jwks.get("keys", []):
            if key.get("kid") == kid:
                return RSAAlgorithm.from_jwk(key)

        return None
    except Exception:
        return None



def verify_jwt_token(
    token: str,
    public_key: Any,
    algorithms: list[str],
    audience: str | None = None,
    issuer: str | None = None,
) -> dict | None:
    """
    Verify a JWT token with the provided public key.
    """
    try:
        options = {
            "verify_signature": True,
            "verify_exp": True,
            "verify_aud": audience is not None,
            "verify_iss": issuer is not None,
        }

        decoded = jwt.decode(
            token,
            public_key,
            algorithms=algorithms,
            audience=audience,
            issuer=issuer,
            options=options,
        )

        return decoded

    except (jwt.InvalidTokenError, jwt.ExpiredSignatureError):
        return None
