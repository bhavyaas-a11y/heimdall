
import base64
import hashlib
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.database import Base
from app.models.authorization_code import AuthorizationCode
from app.models.client import OAuthClient
from app.models.user import User
from app.services.oauth_service import (
    consume_authorization_code,
    create_authorization_code,
    verify_pkce,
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
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture
def authorization_setup(db):
    user = User(
        username="testuser",
        email="test@example.com",
        password_hash="test-password-hash",
    )
    client = OAuthClient(
        client_id="test-client",
        client_secret_hash="test-secret-hash",
        client_name="Test Client",
        redirect_uris=["http://localhost:3000/callback"],
        is_active=True,
    )
    db.add_all([user, client])
    db.commit()
    db.refresh(user)
    db.refresh(client)

    verifier = "a" * 43
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).decode("ascii").rstrip("=")

    code = create_authorization_code(
        db=db,
        client_id=client.client_id,
        user_id=user.id,
        redirect_uri="http://localhost:3000/callback",
        code_challenge=challenge,
        session_id=None,
        scope="openid",
        nonce="test-nonce",
    )

    return {
        "user": user,
        "client": client,
        "code": code,
        "verifier": verifier,
        "challenge": challenge,
    }


def test_authorization_code_is_stored_as_hash(
    db, authorization_setup
):
    code = authorization_setup["code"]
    code_hash = hashlib.sha256(
        code.encode("utf-8")
    ).hexdigest()

    record = (
        db.query(AuthorizationCode)
        .filter(AuthorizationCode.code_hash == code_hash)
        .first()
    )

    assert record is not None
    assert record.code_hash != code


def test_authorization_code_can_only_be_used_once(
    db, authorization_setup
):
    data = authorization_setup

    result = consume_authorization_code(
        db=db,
        code=data["code"],
        client_id=data["client"].client_id,
        redirect_uri="http://localhost:3000/callback",
        code_verifier=data["verifier"],
    )

    assert result is not None

    replay = consume_authorization_code(
        db=db,
        code=data["code"],
        client_id=data["client"].client_id,
        redirect_uri="http://localhost:3000/callback",
        code_verifier=data["verifier"],
    )

    assert replay is None


def test_expired_authorization_code_is_rejected(
    db, authorization_setup
):
    data = authorization_setup

    code_hash = hashlib.sha256(
        data["code"].encode("utf-8")
    ).hexdigest()

    record = (
        db.query(AuthorizationCode)
        .filter(AuthorizationCode.code_hash == code_hash)
        .first()
    )

    record.expires_at = datetime.now(UTC) - timedelta(
        minutes=5
    )
    db.commit()

    result = consume_authorization_code(
        db=db,
        code=data["code"],
        client_id=data["client"].client_id,
        redirect_uri="http://localhost:3000/callback",
        code_verifier=data["verifier"],
    )

    assert result is None


def test_wrong_client_is_rejected(
    db, authorization_setup
):
    data = authorization_setup

    result = consume_authorization_code(
        db=db,
        code=data["code"],
        client_id="wrong-client",
        redirect_uri="http://localhost:3000/callback",
        code_verifier=data["verifier"],
    )

    assert result is None


def test_wrong_redirect_uri_is_rejected(
    db, authorization_setup
):
    data = authorization_setup

    result = consume_authorization_code(
        db=db,
        code=data["code"],
        client_id=data["client"].client_id,
        redirect_uri="http://localhost:4000/callback",
        code_verifier=data["verifier"],
    )

    assert result is None


def test_wrong_pkce_verifier_is_rejected(
    db, authorization_setup
):
    data = authorization_setup

    result = consume_authorization_code(
        db=db,
        code=data["code"],
        client_id=data["client"].client_id,
        redirect_uri="http://localhost:3000/callback",
        code_verifier="b" * 43,
    )

    assert result is None


def test_invalid_authorization_code_is_rejected(
    db, authorization_setup
):
    data = authorization_setup

    result = consume_authorization_code(
        db=db,
        code="invalid-authorization-code",
        client_id=data["client"].client_id,
        redirect_uri="http://localhost:3000/callback",
        code_verifier=data["verifier"],
    )

    assert result is None


def test_unsupported_pkce_method_is_rejected(
    authorization_setup
):
    data = authorization_setup

    result = verify_pkce(
        code_verifier=data["verifier"],
        code_challenge=data["challenge"],
        method="plain",
    )

    assert result is False


@pytest.mark.parametrize(
    "verifier",
    [
        "a" * 42,
        "a" * 129,
        "a" * 42 + "!",
    ],
)
def test_invalid_pkce_verifier_format_is_rejected(
    authorization_setup, verifier
):
    data = authorization_setup

    result = verify_pkce(
        code_verifier=verifier,
        code_challenge=data["challenge"],
    )

    assert result is False


def test_failed_validation_does_not_consume_authorization_code(
    db, authorization_setup
):
    data = authorization_setup

    invalid_result = consume_authorization_code(
        db=db,
        code=data["code"],
        client_id=data["client"].client_id,
        redirect_uri="http://localhost:3000/callback",
        code_verifier="b" * 43,
    )

    assert invalid_result is None

    valid_result = consume_authorization_code(
        db=db,
        code=data["code"],
        client_id=data["client"].client_id,
        redirect_uri="http://localhost:3000/callback",
        code_verifier=data["verifier"],
    )

    assert valid_result is not None


def test_consumed_authorization_code_preserves_expected_data(
    db, authorization_setup
):
    data = authorization_setup

    result = consume_authorization_code(
        db=db,
        code=data["code"],
        client_id=data["client"].client_id,
        redirect_uri="http://localhost:3000/callback",
        code_verifier=data["verifier"],
    )

    assert result is not None
    assert result.user_id == data["user"].id
    assert result.scope == "openid"
    assert result.nonce == "test-nonce"
    assert result.client_id == data["client"].client_id


def test_authorization_code_expires_after_60_seconds(
    db, authorization_setup
):
    data = authorization_setup

    record = (
        db.query(AuthorizationCode)
        .filter(
            AuthorizationCode.code_hash
            == hashlib.sha256(
                data["code"].encode("utf-8")
            ).hexdigest()
        )
        .first()
    )

    assert record is not None

    remaining = (
        record.expires_at - record.created_at
    ).total_seconds()

    assert 59 <= remaining <= 60
