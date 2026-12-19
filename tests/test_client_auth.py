
import pytest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.database import Base
from app.models.client import OAuthClient
from app.services.client_service import register_client
from app.services.client_auth import authenticate_client


@pytest.fixture
def db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    Base.metadata.create_all(bind=engine)

    TestingSession = sessionmaker(bind=engine)
    session = TestingSession()

    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest.fixture
def registered_client(db):
    credentials = register_client(
        db,
        "Test Application",
        ["https://example.com/callback"],
    )
    return credentials


def test_valid_client_authentication(db, registered_client):
    client = authenticate_client(
        db,
        registered_client["client_id"],
        registered_client["client_secret"],
    )

    assert client is not None
    assert client.client_name == "Test Application"


def test_invalid_client_secret_rejected(db, registered_client):
    client = authenticate_client(
        db,
        registered_client["client_id"],
        "incorrect-secret",
    )

    assert client is None


def test_unknown_client_rejected(db):
    client = authenticate_client(
        db,
        "unknown-client",
        "some-secret",
    )

    assert client is None


def test_inactive_client_rejected(db, registered_client):
    client_record = (
        db.query(OAuthClient)
        .filter_by(client_id=registered_client["client_id"])
        .first()
    )

    client_record.is_active = False
    db.commit()

    client = authenticate_client(
        db,
        registered_client["client_id"],
        registered_client["client_secret"],
    )

    assert client is None
