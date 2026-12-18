"""Hash and verify high-entropy OAuth client secrets."""
import hashlib
import hmac


def hash_client_secret(secret: str) -> str:
    if len(secret) < 32:
        raise ValueError("Client secrets must contain at least 32 characters")
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def verify_client_secret(secret: str, expected_hash: str) -> bool:
    if len(secret) < 32:
        return False
    actual = hashlib.sha256(secret.encode("utf-8")).hexdigest()
    return hmac.compare_digest(actual, expected_hash)
