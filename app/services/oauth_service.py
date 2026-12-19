
import base64
import hashlib
import re
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import update
from sqlalchemy.orm import Session

from app.models.authorization_code import AuthorizationCode


AUTHORIZATION_CODE_LIFETIME_SECONDS = 60


def hash_authorization_code(code: str) -> str:
    """Hash an authorization code using SHA-256."""
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def generate_authorization_code() -> str:
    """Generate a cryptographically secure authorization code."""
    return secrets.token_urlsafe(32)


def verify_pkce(
    code_verifier: str,
    code_challenge: str,
    method: str = "S256",
) -> bool:
    """Verify a PKCE S256 challenge against its verifier."""

    if method != "S256":
        return False

    if not 43 <= len(code_verifier) <= 128:
        return False

    if not re.fullmatch(r"[A-Za-z0-9\-._~]+", code_verifier):
        return False

    digest = hashlib.sha256(
        code_verifier.encode("ascii")
    ).digest()

    calculated_challenge = (
        base64.urlsafe_b64encode(digest)
        .rstrip(b"=")
        .decode("ascii")
    )

    return secrets.compare_digest(
        calculated_challenge,
        code_challenge,
    )


def create_authorization_code(
    db: Session,
    client_id: str,
    user_id: int,
    redirect_uri: str,
    code_challenge: str,
    session_id: int | None = None,
    scope: str | None = None,
    nonce: str | None = None,
) -> str:
    """Create and persist a short-lived authorization code."""

    code = generate_authorization_code()
    now = datetime.now(timezone.utc)

    authorization_code = AuthorizationCode(
        code_hash=hash_authorization_code(code),
        client_id=client_id,
        user_id=user_id,
        session_id=session_id,
        scope=scope,
        nonce=nonce,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        code_challenge_method="S256",
        expires_at=now + timedelta(
            seconds=AUTHORIZATION_CODE_LIFETIME_SECONDS
        ),
        is_used=False,
    )

    try:
        db.add(authorization_code)
        db.commit()
    except Exception:
        db.rollback()
        raise

    return code


def consume_authorization_code(
    db: Session,
    code: str,
    client_id: str,
    redirect_uri: str,
    code_verifier: str,
) -> AuthorizationCode | None:
    """
    Validate and atomically consume an authorization code.

    Only one request can successfully change an unused code
    into a used code.
    """

    code_hash = hash_authorization_code(code)

    authorization_code = (
        db.query(AuthorizationCode)
        .filter(AuthorizationCode.code_hash == code_hash)
        .first()
    )

    if authorization_code is None:
        return None

    if authorization_code.client_id != client_id:
        return None

    if authorization_code.redirect_uri != redirect_uri:
        return None

    if not verify_pkce(
        code_verifier,
        authorization_code.code_challenge,
        authorization_code.code_challenge_method,
    ):
        return None

    now = datetime.now(timezone.utc)

    result = db.execute(
        update(AuthorizationCode)
        .where(
            AuthorizationCode.code_hash == code_hash,
            AuthorizationCode.client_id == client_id,
            AuthorizationCode.redirect_uri == redirect_uri,
            AuthorizationCode.is_used.is_(False),
            AuthorizationCode.expires_at > now,
        )
        .values(is_used=True)
        .execution_options(synchronize_session=False)
    )

    if result.rowcount != 1:
        db.rollback()
        return None

    try:
        db.commit()
        db.refresh(authorization_code)
    except Exception:
        db.rollback()
        raise

    return authorization_code
