import hashlib
import secrets
from datetime import UTC, datetime, timedelta

from sqlalchemy import update
from sqlalchemy.orm import Session

from app.models.session import UserSession

SESSION_LIFETIME_HOURS = 8


def hash_session_token(token: str) -> str:
    """Create a SHA-256 hash of a session token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_session(
    db: Session,
    user_id: int,
) -> str:
    """Create a session and return its raw token once."""
    token = secrets.token_urlsafe(32)
    token_hash = hash_session_token(token)
    now = datetime.now(UTC)

    session = UserSession(
        user_id=user_id,
        session_token_hash=token_hash,
        created_at=now,
        expires_at=now + timedelta(hours=SESSION_LIFETIME_HOURS),
    )

    try:
        db.add(session)
        db.commit()
    except Exception:
        db.rollback()
        raise

    return token


def validate_session(
    db: Session,
    token: str,
) -> UserSession | None:
    """Return the session if its token is valid and active."""
    token_hash = hash_session_token(token)

    session = (
        db.query(UserSession)
        .filter(UserSession.session_token_hash == token_hash)
        .first()
    )

    if session is None or session.revoked_at is not None:
        return None

    now = datetime.now(UTC)
    expires_at = session.expires_at

    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)

    if expires_at <= now:
        return None

    return session


def revoke_session(
    db: Session,
    token: str,
) -> bool:
    """Revoke an active session atomically."""
    token_hash = hash_session_token(token)
    now = datetime.now(UTC)

    try:
        result = db.execute(
            update(UserSession)
            .where(
                UserSession.session_token_hash == token_hash,
                UserSession.revoked_at.is_(None),
                UserSession.expires_at > now,
            )
            .values(revoked_at=now)
            .execution_options(synchronize_session=False)
        )

        db.commit()
        return result.rowcount == 1

    except Exception:
        db.rollback()
        raise
