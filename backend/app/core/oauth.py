from datetime import datetime
from functools import lru_cache

import jwt
import requests

from app.core import security
from app.core.config import settings


@lru_cache(maxsize=10)
def _fetch_jwks(jwks_url: str, cache_key: str) -> dict | None:
    try:
        response = requests.get(jwks_url, timeout=10)
        response.raise_for_status()
        return response.json()
    except Exception:
        return None


def verify_oauth_token(token: str) -> dict | None:
    try:
        unverified = jwt.decode(token, options={"verify_signature": False})
    except Exception:
        return None

    issuer = unverified.get("iss", "")
    provider_config = settings.get_provider_by_issuer(issuer)
    if not provider_config:
        return None

    cache_key = str(int(datetime.now().timestamp() // 3600))
    jwks = _fetch_jwks(provider_config["jwks_url"], cache_key)
    if not jwks:
        return None

    public_key = security.get_oauth_public_key(token, jwks)
    if not public_key:
        return None

    audience = provider_config.get("audience")
    decoded = security.verify_jwt_token(token, public_key, ["RS256"], audience, issuer)

    return decoded
