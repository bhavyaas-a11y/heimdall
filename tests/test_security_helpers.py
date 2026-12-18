from app.security.client_secrets import hash_client_secret, verify_client_secret
from app.security.passwords import hash_password, verify_password


def test_password_hash_round_trip():
    encoded = hash_password("correct horse battery staple")
    assert encoded != "correct horse battery staple"
    assert verify_password("correct horse battery staple", encoded)
    assert not verify_password("wrong password", encoded)


def test_client_secret_hash_round_trip():
    secret = "a-long-random-client-secret-value-123456"
    encoded = hash_client_secret(secret)
    assert encoded != secret
    assert verify_client_secret(secret, encoded)
    assert not verify_client_secret("another-long-random-client-secret-123", encoded)


def test_short_client_secrets_are_rejected():
    try:
        hash_client_secret("too-short")
    except ValueError as exc:
        assert "32 characters" in str(exc)
    else:
        raise AssertionError("Expected short client secret to be rejected")
