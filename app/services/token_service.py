import base64
import hashlib
import os
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

KEY_DIR = Path(
    os.environ.get(
        "HEIMDALL_KEY_DIR",
        str(Path(__file__).resolve().parents[2] / "keys"),
    )
)
PRIVATE_KEY_PATH = KEY_DIR / "private.pem"
PUBLIC_KEY_PATH = KEY_DIR / "public.pem"

ALGORITHM = "RS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 15
from app.config import settings

ISSUER = settings.ISSUER


def load_private_key() -> str:
    return PRIVATE_KEY_PATH.read_text()


def load_public_key() -> str:
    return PUBLIC_KEY_PATH.read_text()


def validate_signing_keys() -> None:
    """Validate that the configured RSA signing keys form a matching pair."""
    if not PRIVATE_KEY_PATH.is_file() or not PUBLIC_KEY_PATH.is_file():
        raise RuntimeError("Signing key files are missing. See README key setup.")

    private_key = serialization.load_pem_private_key(
        load_private_key().encode("utf-8"),
        password=None,
    )
    public_key = serialization.load_pem_public_key(
        load_public_key().encode("utf-8")
    )

    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise TypeError("The signing private key must be RSA.")
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise TypeError("The signing public key must be RSA.")
    if private_key.public_key().public_numbers() != public_key.public_numbers():
        raise RuntimeError("The signing private and public keys do not match.")


def get_jwks() -> dict:
    """Return the public RSA key in JWKS format."""

    public_key = serialization.load_pem_public_key(
        load_public_key().encode("utf-8")
    )

    if not isinstance(public_key, rsa.RSAPublicKey):
     raise TypeError("Expected an RSA public key.")

    numbers = public_key.public_numbers()

    def encode_integer(value: int) -> str:
        byte_length = (value.bit_length() + 7) // 8
        raw = value.to_bytes(byte_length, "big")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    modulus = encode_integer(numbers.n)
    exponent = encode_integer(numbers.e)

    kid_source = f"{modulus}.{exponent}".encode("ascii")
    kid = hashlib.sha256(kid_source).hexdigest()[:16]

    return {
        "keys": [
            {
                "kty": "RSA",
                "use": "sig",
                "alg": ALGORITHM,
                "key_ops": ["verify"],
                "kid": kid,
                "n": modulus,
                "e": exponent,
            }
        ]
    }


def create_access_token(
    user_id: int,
    client_id: str,
    scope: str | None = None,
) -> str:
    now = datetime.now(UTC)

    public_jwk = get_jwks()["keys"][0]

    payload = {
        "iss": ISSUER,
        "sub": str(user_id),
        "aud": client_id,
        **({"scope": scope} if scope else {}),
        "iat": now,
        "exp": now + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES),
        "jti": secrets.token_urlsafe(16),
    }

    return jwt.encode(
        payload,
        load_private_key(),
        algorithm=ALGORITHM,
        headers={
            "typ": "at+jwt",
            "kid": public_jwk["kid"],
        },
    )

def create_id_token(
    user_id: int,
    client_id: str,
    nonce: str,
) -> str:
    """Create an OpenID Connect ID token."""

    now = datetime.now(UTC)

    public_jwk = get_jwks()["keys"][0]

    payload = {
        "iss": ISSUER,
        "sub": str(user_id),
        "aud": client_id,
        "iat": now,
        "exp": now + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES),
        "jti": secrets.token_urlsafe(16),
        "nonce": nonce,
    }

    return jwt.encode(
        payload,
        load_private_key(),
        algorithm=ALGORITHM,
        headers={
            "typ": "JWT",
            "kid": public_jwk["kid"],
        },
    )
