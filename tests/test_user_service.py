
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.database import Base
from app.models.user import User  # noqa: F401
from app.services.user_service import (
    authenticate_user,
    register_user,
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


def test_user_registration(db):
    user = register_user(
        db,
        "bhavya",
        "bhavya@example.com",
        "securepassword123",
    )

    assert user.username == "bhavya"
    assert user.email == "bhavya@example.com"


def test_password_is_hashed(db):
    password = "securepassword123"

    user = register_user(
        db,
        "testuser",
        "test@example.com",
        password,
    )

    assert user.password_hash != password


def test_duplicate_username_rejected(db):
    register_user(
        db,
        "bhavya",
        "first@example.com",
        "securepassword123",
    )

    with pytest.raises(ValueError):
        register_user(
            db,
            "bhavya",
            "second@example.com",
            "securepassword123",
        )


def test_duplicate_email_rejected(db):
    register_user(
        db,
        "firstuser",
        "same@example.com",
        "securepassword123",
    )

    with pytest.raises(ValueError):
        register_user(
            db,
            "seconduser",
            "same@example.com",
            "securepassword123",
        )


def test_successful_authentication(db):
    register_user(
        db,
        "bhavya",
        "bhavya@example.com",
        "securepassword123",
    )

    user = authenticate_user(
        db,
        "bhavya",
        "securepassword123",
    )

    assert user is not None
    assert user.username == "bhavya"


def test_wrong_password_rejected(db):
    register_user(
        db,
        "bhavya",
        "bhavya@example.com",
        "securepassword123",
    )

    user = authenticate_user(
        db,
        "bhavya",
        "wrongpassword123",
    )

    assert user is None


def test_unknown_user_rejected(db):
    user = authenticate_user(
        db,
        "unknown",
        "securepassword123",
    )

    assert user is None


def test_inactive_user_rejected(db):
    user = register_user(
        db,
        "bhavya",
        "bhavya@example.com",
        "securepassword123",
    )

    user.is_active = False
    db.commit()

    result = authenticate_user(
        db,
        "bhavya",
        "securepassword123",
    )

    assert result is None
