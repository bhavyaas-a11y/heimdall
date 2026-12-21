
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.database import Base
from app.models.client import OAuthClient
from app.services.client_service import (
    register_client,
    validate_redirect_uris,
)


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


def test_client_registration(db):
    result = register_client(
        db,
        "Test Application",
        ["https://example.com/callback"],
    )

    assert result["client_id"]
    assert result["client_secret"]
    assert result["client_name"] == "Test Application"


def test_client_secret_is_hashed(db):
    result = register_client(
        db,
        "Test Application",
        ["https://example.com/callback"],
    )

    client = db.query(OAuthClient).filter_by(
        client_id=result["client_id"]
    ).first()

    assert client is not None
    assert client.client_secret_hash != result["client_secret"]


def test_empty_redirect_uri_rejected():
    with pytest.raises(ValueError):
        validate_redirect_uris([])


def test_http_non_localhost_rejected():
    with pytest.raises(ValueError):
        validate_redirect_uris(["http://example.com/callback"])


def test_localhost_http_allowed():
    validate_redirect_uris(["http://localhost:3000/callback"])


def test_duplicate_redirect_uris_rejected():
    with pytest.raises(ValueError):
        validate_redirect_uris([
            "https://example.com/callback",
            "https://example.com/callback",
        ])


def test_redirect_uri_with_fragment_rejected():
    with pytest.raises(ValueError):
        validate_redirect_uris([
            "https://example.com/callback#fragment"
        ])


def test_redirect_uri_with_whitespace_rejected():
    with pytest.raises(ValueError):
        validate_redirect_uris(["https://example.com/call back"])


def test_unsupported_redirect_scheme_rejected():
    with pytest.raises(ValueError):
        validate_redirect_uris(["ftp://example.com/callback"])


def test_redirect_uri_with_backslash_rejected():
    with pytest.raises(ValueError):
        validate_redirect_uris(["https://example.com\\@evil.com/callback"])


def test_redirect_uri_with_credentials_rejected():
    with pytest.raises(ValueError):
        validate_redirect_uris(["https://user:pass@example.com/callback"])


def test_invalid_redirect_uri_port_rejected():
    with pytest.raises(ValueError):
        validate_redirect_uris(["https://example.com:99999/callback"])


def test_redirect_uri_without_hostname_rejected():
    with pytest.raises(ValueError):
        validate_redirect_uris(["https:///callback"])
