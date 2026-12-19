
import pytest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.database import Base
from app.models.user import User
from app.services.session_service import (
    create_session,
    validate_session,
    revoke_session,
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
