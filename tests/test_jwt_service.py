import time

import jwt
import pytest

from app.services.jwt_service import (
    TokenValidationError,
    verify_access_token,
)
from app.services.token_service import (
    ALGORITHM,
    ISSUER,
    get_jwks,
    load_private_key,
)


def make_token(**overrides):
    payload = {
        "iss": ISSUER,
        "sub": "123",
        "aud": "test-client",
        "iat": int(time.time()) - 120,
        "exp": int(time.time()) + 3600,
        "jti": "test-token-id",
    }
    payload.update(overrides)

    return jwt.encode(
        payload,
        load_private_key(),
        algorithm=ALGORITHM,
        headers={
          "typ": "at+jwt",
          "kid": get_jwks()["keys"][0]["kid"],
        },
    )


def test_valid_access_token_is_accepted():
    token = make_token()

    claims = verify_access_token(token, "test-client")

    assert claims["sub"] == "123"
    assert claims["aud"] == "test-client"


def test_wrong_audience_is_rejected():
    token = make_token(aud="wrong-client")

    with pytest.raises(TokenValidationError):
        verify_access_token(token, "test-client")


def test_wrong_issuer_is_rejected():
    token = make_token(iss="https://wrong-issuer.example.com")

    with pytest.raises(TokenValidationError):
        verify_access_token(token, "test-client")


def test_expired_access_token_is_rejected():
    token = make_token(
        iat=int(time.time()) - 3600,
        exp=int(time.time()) - 120,
    )

    with pytest.raises(TokenValidationError):
        verify_access_token(token, "test-client")


def test_wrong_token_type_is_rejected():
    token = jwt.encode(
        {
            "iss": ISSUER,
            "sub": "123",
            "aud": "test-client",
            "iat": int(time.time()) - 120,
            "exp": int(time.time()) + 3600,
            "jti": "wrong-type-test",
        },
        load_private_key(),
        algorithm=ALGORITHM,
        headers={
          "typ": "JWT",
          "kid": get_jwks()["keys"][0]["kid"],
        },
    )

    with pytest.raises(TokenValidationError):
        verify_access_token(token, "test-client")

def test_invalid_iat_is_rejected():
    token = make_token(iat="not-a-timestamp")
    with pytest.raises(TokenValidationError):
        verify_access_token(token, "test-client")


def test_future_iat_is_rejected():
    token = make_token(iat=int(time.time()) + 3600)
    with pytest.raises(TokenValidationError):
        verify_access_token(token, "test-client")
