from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.database import Base
from app.models.session import UserSession
from app.models.user import User
from app.services.session_service import (
    create_session,
    hash_session_token,
    revoke_session,
    validate_session,
)


@pytest.fixture
def db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    TestingSessionLocal = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=engine,
    )

    Base.metadata.create_all(bind=engine)
    session = TestingSessionLocal()

    yield session

    session.close()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def create_test_user(db):
    user = User(
        username="session_test_user",
        email="session_test@example.com",
        password_hash="dummy_hash",
        is_active=True,
    )

    db.add(user)
    db.commit()
    db.refresh(user)

    return user


def test_create_session(db):
    user = create_test_user(db)
    token = create_session(db, user.id)

    assert token is not None
    assert len(token) > 20


def test_validate_session(db):
    user = create_test_user(db)
    token = create_session(db, user.id)

    session = validate_session(db, token)

    assert session is not None
    assert session.user_id == user.id


def test_invalid_session_token(db):
    session = validate_session(db, "invalid-token")

    assert session is None


def test_revoke_session(db):
    user = create_test_user(db)
    token = create_session(db, user.id)

    result = revoke_session(db, token)

    assert result is True
    assert validate_session(db, token) is None


def test_revoke_invalid_session(db):
    result = revoke_session(db, "invalid-token")

    assert result is False


def test_session_stores_only_token_hash(db):
    user = create_test_user(db)
    token = create_session(db, user.id)

    session = (
        db.query(UserSession)
        .filter(
            UserSession.session_token_hash == hash_session_token(token)
        )
        .first()
    )

    assert session is not None
    assert session.session_token_hash != token


def test_expired_session_is_rejected(db):
    user = create_test_user(db)
    token = create_session(db, user.id)

    session = (
        db.query(UserSession)
        .filter(
            UserSession.session_token_hash == hash_session_token(token)
        )
        .first()
    )

    session.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    db.commit()

    assert validate_session(db, token) is None


def test_session_expires_after_eight_hours(db):
    user = create_test_user(db)
    token = create_session(db, user.id)

    session = (
        db.query(UserSession)
        .filter(
            UserSession.session_token_hash == hash_session_token(token)
        )
        .first()
    )

    created_at = session.created_at
    expires_at = session.expires_at

    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=UTC)

    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)

    assert expires_at - created_at == timedelta(hours=8)

def test_revoke_expired_session(db):
    user = create_test_user(db)
    token = create_session(db, user.id)

    session = (
        db.query(UserSession)
        .filter(
            UserSession.session_token_hash == hash_session_token(token)
        )
        .first()
    )

    session.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    db.commit()

    assert revoke_session(db, token) is False
