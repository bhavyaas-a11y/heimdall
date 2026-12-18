"""Password hashing using the maintained Argon2 implementation from pwdlib."""
from pwdlib import PasswordHash

_password_hash = PasswordHash.recommended()


def hash_password(password: str) -> str:
    if len(password) < 1:
        raise ValueError("Password must not be empty")
    return _password_hash.hash(password)


def verify_password(password: str, encoded_hash: str) -> bool:
    try:
        return _password_hash.verify(password, encoded_hash)
    except (ValueError, TypeError):
        return False
