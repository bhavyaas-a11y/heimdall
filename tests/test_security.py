
from app.core.security import hash_password, verify_password


def test_password_hash_is_not_plaintext():
    password = "TestPassword123!"
    hashed = hash_password(password)

    assert hashed != password


def test_correct_password_is_verified():
    password = "TestPassword123!"
    hashed = hash_password(password)

    assert verify_password(password, hashed) is True


def test_incorrect_password_is_rejected():
    password = "TestPassword123!"
    hashed = hash_password(password)

    assert verify_password("WrongPassword123!", hashed) is False
