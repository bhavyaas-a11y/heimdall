import jwt

from app.services.token_service import (
    create_id_token,
    load_private_key,
    load_public_key,
    ISSUER,
    ALGORITHM,
)


def test_create_id_token():
    user_id = 123
    client_id = "test-client"
    nonce = "test-nonce-123"

    token = create_id_token(
        user_id=user_id,
        client_id=client_id,
        nonce=nonce,
    )

    claims = jwt.decode(
        token,
        load_public_key(),
        algorithms=[ALGORITHM],
        audience=client_id,
        issuer=ISSUER,
    )

    assert claims["iss"] == ISSUER
    assert claims["sub"] == str(user_id)
    assert claims["aud"] == client_id
    assert claims["nonce"] == nonce
    assert "iat" in claims
    assert "exp" in claims
    assert "jti" in claims

    header = jwt.get_unverified_header(token)
    assert header["typ"] == "JWT"


def test_expired_id_token_is_rejected():
    import time

    now = int(time.time())

    payload = {
        "iss": ISSUER,
        "sub": "123",
        "aud": "test-client",
        "iat": now - 120,
        "exp": now - 60,
        "jti": "expired-test-token",
        "nonce": "test-nonce",
    }

    token = jwt.encode(
        payload,
        load_private_key(),
        algorithm=ALGORITHM,
        headers={"typ": "JWT"},
    )

    try:
        jwt.decode(
            token,
            load_public_key(),
            algorithms=[ALGORITHM],
            audience="test-client",
            issuer=ISSUER,
        )
        assert False, "Expired ID token was accepted"
    except jwt.ExpiredSignatureError:
        assert True
def test_invalid_id_token_signature_is_rejected():
    import pytest
    from cryptography.hazmat.primitives.asymmetric import rsa

    wrong_private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    payload = {
        "iss": ISSUER,
        "sub": "123",
        "aud": "test-client",
        "iat": 1800000000,
        "exp": 1800003600,
        "jti": "invalid-signature-test",
        "nonce": "test-nonce",
    }

    token = jwt.encode(
        payload,
        wrong_private_key,
        algorithm=ALGORITHM,
        headers={"typ": "JWT"},
    )

    with pytest.raises(jwt.InvalidSignatureError):
        jwt.decode(
            token,
            load_public_key(),
            algorithms=[ALGORITHM],
            audience="test-client",
            issuer=ISSUER,
        )
    def test_wrong_issuer_id_token_is_rejected():
        import pytest

        payload = {
            "iss": "https://wrong-issuer.example.com",
            "sub": "123",
            "aud": "test-client",
            "iat": 1800000000,
            "exp": 1800003600,
            "jti": "wrong-issuer-test",
            "nonce": "test-nonce",
        }

        token = jwt.encode(
            payload,
            load_private_key(),
            algorithm=ALGORITHM,
            headers={"typ": "JWT"},
        )

        with pytest.raises(jwt.InvalidIssuerError):
            jwt.decode(
                token,
                load_public_key(),
                algorithms=[ALGORITHM],
                audience="test-client",
                issuer=ISSUER,
            )
    def test_wrong_audience_id_token_is_rejected():
        import pytest

        payload = {
            "iss": ISSUER,
            "sub": "123",
            "aud": "different-client",
            "iat": 1800000000,
            "exp": 1800003600,
            "jti": "wrong-audience-test",
            "nonce": "test-nonce",
        }

        token = jwt.encode(
            payload,
            load_private_key(),
            algorithm=ALGORITHM,
            headers={"typ": "JWT"},
        )

        with pytest.raises(jwt.InvalidAudienceError):
            jwt.decode(
                token,
                load_public_key(),
                algorithms=[ALGORITHM],
                audience="test-client",
                issuer=ISSUER,
            )