import hashlib
import secrets
from datetime import UTC, datetime, timedelta

from sqlalchemy import update
from sqlalchemy.orm import Session

from app.models.refresh_token import RefreshToken
from app.models.session import UserSession

REFRESH_TOKEN_LIFETIME_DAYS = 30


def hash_refresh_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_refresh_token() -> str:
    return secrets.token_urlsafe(48)


def create_refresh_token(
    db: Session,
    user_id: int,
    client_id: str,
    family_id: str | None = None,
    session_id: int | None = None,
    scope: str | None = None,
) -> tuple[str, str]:
    """Create a refresh token and return its raw value and family ID."""

    raw_token = generate_refresh_token()
    token_family = family_id or secrets.token_hex(32)
    now = datetime.now(UTC)

    record = RefreshToken(
        token_hash=hash_refresh_token(raw_token),
        family_id=token_family,
        user_id=user_id,
        client_id=client_id,
        session_id=session_id,
        scope=scope,
        expires_at=now + timedelta(days=REFRESH_TOKEN_LIFETIME_DAYS),
        is_used=False,
    )

    try:
        db.add(record)
        db.commit()
    except Exception:
        db.rollback()
        raise

    return raw_token, token_family


def rotate_refresh_token(
    db: Session,
    raw_token: str,
    client_id: str,
    include_scope: bool = False,

) -> tuple[str, int] | tuple[str, int, str | None] | None:
    """Consume a refresh token and issue its replacement atomically."""

    token_hash = hash_refresh_token(raw_token)

    try:
        record = (
            db.query(RefreshToken)
            .filter(RefreshToken.token_hash == token_hash)
            .with_for_update()
            .first()
        )

        if record is None or record.client_id != client_id:
            db.rollback()
            return None

        now = datetime.now(UTC)

        if record.is_used:
            db.query(RefreshToken).filter(
                RefreshToken.family_id == record.family_id,
                RefreshToken.revoked_at.is_(None),
            ).update(
                {RefreshToken.revoked_at: now},
                synchronize_session=False,
            )
            db.commit()
            return None

        expires_at = record.expires_at

        # SQLite may return timezone-naive datetimes.
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=UTC)

        if record.revoked_at is not None or expires_at <= now:
            db.rollback()
            return None
        if record.session_id is not None:
            session = (
                db.query(UserSession)
                .filter(UserSession.id == record.session_id)
                .first()
            )

            if session is None or session.revoked_at is not None:
                db.rollback()
                return None

            session_expires_at = session.expires_at

            if session_expires_at.tzinfo is None:
                session_expires_at = session_expires_at.replace(
                    tzinfo=UTC
                )

            if session_expires_at <= now:
                db.rollback()
                return None
        result = db.execute(
            update(RefreshToken)
            .where(
                RefreshToken.id == record.id,
                RefreshToken.is_used.is_(False),
                RefreshToken.revoked_at.is_(None),
                RefreshToken.expires_at > now,
            )
            .values(is_used=True, used_at=now)
            .execution_options(synchronize_session=False)
        )

        if result.rowcount != 1:
            db.rollback()

            latest_record = (
                db.query(RefreshToken)
                .filter(RefreshToken.token_hash == token_hash)
                .first()
            )

            if (
                latest_record is not None
                and latest_record.client_id == client_id
                and latest_record.is_used
            ):
                db.query(RefreshToken).filter(
                    RefreshToken.family_id == latest_record.family_id,
                    RefreshToken.revoked_at.is_(None),
                ).update(
                    {RefreshToken.revoked_at: datetime.now(UTC)},
                    synchronize_session=False,
                )
                db.commit()

            return None

        new_raw_token = generate_refresh_token()

        replacement = RefreshToken(
            token_hash=hash_refresh_token(new_raw_token),
            family_id=record.family_id,
            user_id=record.user_id,
            client_id=record.client_id,
            session_id=record.session_id,
            scope=record.scope,
            expires_at=now + timedelta(days=REFRESH_TOKEN_LIFETIME_DAYS),
            is_used=False,
        )

        db.add(replacement)
        db.commit()

        if include_scope:
          return new_raw_token, record.user_id, record.scope

        return new_raw_token, record.user_id
    except Exception:
        db.rollback()
        raise


def revoke_refresh_token_family(
    db: Session,
    family_id: str,
) -> None:
    now = datetime.now(UTC)

    db.query(RefreshToken).filter(
        RefreshToken.family_id == family_id,
        RefreshToken.revoked_at.is_(None),
    ).update(
        {RefreshToken.revoked_at: now},
        synchronize_session=False,
    )

    db.commit()
def revoke_refresh_tokens_for_session(
    db: Session,
    session_id: int,
) -> None:
    """Revoke all active refresh tokens associated with a session."""

    now = datetime.now(UTC)

    db.query(RefreshToken).filter(
        RefreshToken.session_id == session_id,
        RefreshToken.revoked_at.is_(None),
    ).update(
        {RefreshToken.revoked_at: now},
        synchronize_session=False,
    )

    db.commit()
