
"""Strict local JWT access-token codec."""
import re
import secrets
import time

import jwt

from .config import (
    AUDIENCE,
    ISSUER,
    LIFETIME_SECONDS,
    MAX_TOKEN_CHARS,
    SecuritySettings,
)

REQUIRED = ("sub", "iss", "aud", "iat", "nbf", "exp", "jti", "token_use")
MAX_SQLITE_ID = 9_223_372_036_854_775_807


class BadToken(ValueError):
    """Never expose the original library error or token to HTTP clients."""


def issue_access_token(user_id: int, settings: SecuritySettings) -> str:
    """Create a short-lived access token using the fixed local profile."""
    if type(user_id) is not int or not 1 <= user_id <= MAX_SQLITE_ID:
        raise ValueError("user id must be a positive SQLite integer")

    if not isinstance(settings, SecuritySettings):
        raise ValueError("invalid security settings")

    now = int(time.time())

    payload = {
        "sub": str(user_id),
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": now,
        "nbf": now,
        "exp": now + LIFETIME_SECONDS,
        "jti": secrets.token_hex(16),
        "token_use": "access",
    }

    token = jwt.encode(
        payload,
        settings.key,
        algorithm="HS256",
        headers={"typ": "JWT"},
    )

    if len(token) > MAX_TOKEN_CHARS:
        raise ValueError("generated token exceeds maximum length")

    return token


def read_access_token(token: str, settings: SecuritySettings) -> int:
    """Verify the signature and every semantic property of the local profile."""
    try:
        if not isinstance(settings, SecuritySettings):
            raise BadToken("invalid token")

        if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_CHARS:
            raise BadToken("invalid token")

        # Inspect the untrusted header only to reject non-profile headers.
        header = jwt.get_unverified_header(token)

        if (
            type(header) is not dict
            or set(header) != {"alg", "typ"}
            or header.get("alg") != "HS256"
            or header.get("typ") != "JWT"
        ):
            raise BadToken("invalid token")

        # Verify the MAC, fixed algorithm, issuer and audience.
        # NumericDate types and exact time relationships are checked below.
        claims = jwt.decode(
            token,
            settings.key,
            algorithms=["HS256"],
            issuer=ISSUER,
            audience=AUDIENCE,
            options={
                "require": list(REQUIRED),
                "verify_exp": False,
                "verify_iat": False,
                "verify_nbf": False,
            },
        )

        if type(claims) is not dict or set(claims) != set(REQUIRED):
            raise BadToken("invalid token")

        if claims["iss"] != ISSUER or type(claims["iss"]) is not str:
            raise BadToken("invalid token")

        if claims["aud"] != AUDIENCE or type(claims["aud"]) is not str:
            raise BadToken("invalid token")

        if claims["token_use"] != "access" or type(claims["token_use"]) is not str:
            raise BadToken("invalid token")

        # bool is a subclass of int, so use exact type checks.
        for name in ("iat", "nbf", "exp"):
            if type(claims[name]) is not int or claims[name] < 0:
                raise BadToken("invalid token")

        issued = claims["iat"]
        not_before = claims["nbf"]
        expires = claims["exp"]
        now = int(time.time())

        if not_before != issued:
            raise BadToken("invalid token")

        if expires - issued != LIFETIME_SECONDS:
            raise BadToken("invalid token")

        if issued > now or not_before > now or expires <= now:
            raise BadToken("invalid token")

        subject = claims["sub"]

        if (
            type(subject) is not str
            or not re.fullmatch(r"[1-9][0-9]*", subject)
        ):
            raise BadToken("invalid token")

        user_id = int(subject)

        if user_id > MAX_SQLITE_ID:
            raise BadToken("invalid token")

        token_id = claims["jti"]

        if (
            type(token_id) is not str
            or not re.fullmatch(r"[0-9a-f]{32}", token_id)
        ):
            raise BadToken("invalid token")

        return user_id

    except BadToken:
        raise
    except (jwt.PyJWTError, ValueError, TypeError, KeyError, OverflowError):
        raise BadToken("invalid token") from None
