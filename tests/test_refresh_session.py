from datetime import UTC, datetime

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.database import Base
from app.models.client import OAuthClient
from app.models.session import UserSession  # noqa: F401
from app.models.user import User
from app.services.refresh_token_service import (
    create_refresh_token,
    rotate_refresh_token,
)
from app.services.session_service import create_session, validate_session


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


def test_revoked_session_cannot_rotate_refresh_token(db):
    user = User(
        username="refresh_session_user",
        email="refresh_session@example.com",
        password_hash="dummy_hash",
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    client = OAuthClient(
        client_id="refresh-session-test-client",
        client_secret_hash="dummy_hash",
        client_name="Refresh Session Test",
        redirect_uris=["http://localhost:3000/callback"],
        is_active=True,
    )
    db.add(client)
    db.commit()

    session_token = create_session(db, user.id)
    active_session = validate_session(db, session_token)

    assert active_session is not None

    raw_token, _ = create_refresh_token(
        db=db,
        user_id=user.id,
        client_id=client.client_id,
        session_id=active_session.id,
    )

    active_session.revoked_at = datetime.now(UTC)
    db.commit()

    result = rotate_refresh_token(
        db=db,
        raw_token=raw_token,
        client_id=client.client_id,
    )

    assert result is None
def test_reused_refresh_token_revokes_entire_family(db):
        user = User(
            username="replay_test_user",
            email="replay_test@example.com",
            password_hash="dummy_hash",
            is_active=True,
        )
        db.add(user)
        db.commit()
        db.refresh(user)

        client = OAuthClient(
            client_id="replay-test-client",
            client_secret_hash="dummy_hash",
            client_name="Replay Test",
            redirect_uris=["http://localhost:3000/callback"],
            is_active=True,
        )
        db.add(client)
        db.commit()

        original_token, family_id = create_refresh_token(
            db=db,
            user_id=user.id,
            client_id=client.client_id,
        )

        rotated = rotate_refresh_token(
            db=db,
            raw_token=original_token,
            client_id=client.client_id,
        )

        assert rotated is not None

        replacement_token, _ = rotated

        replay_result = rotate_refresh_token(
            db=db,
            raw_token=original_token,
            client_id=client.client_id,
        )

        assert replay_result is None

        from app.models.refresh_token import RefreshToken

        family_tokens = (
            db.query(RefreshToken)
            .filter(RefreshToken.family_id == family_id)
            .all()
        )

        assert len(family_tokens) == 2
        assert all(token.revoked_at is not None for token in family_tokens)

        replacement_result = rotate_refresh_token(
            db=db,
            raw_token=replacement_token,
            client_id=client.client_id,
        )

        assert replacement_result is None


def _create_refresh_test_user_and_client(db, suffix):
    user = User(
        username=f"refresh_user_{suffix}",
        email=f"refresh_{suffix}@example.com",
        password_hash="dummy_hash",
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    client = OAuthClient(
        client_id=f"refresh-client-{suffix}",
        client_secret_hash="dummy_hash",
        client_name=f"Refresh Client {suffix}",
        redirect_uris=["http://localhost:3000/callback"],
        is_active=True,
    )
    db.add(client)
    db.commit()

    return user, client


def test_expired_refresh_token_is_rejected(db):
    from app.models.refresh_token import RefreshToken

    user, client = _create_refresh_test_user_and_client(db, "expired")

    raw_token, _ = create_refresh_token(
        db=db,
        user_id=user.id,
        client_id=client.client_id,
    )

    from app.services.refresh_token_service import hash_refresh_token

    record = (
        db.query(RefreshToken)
        .filter(
            RefreshToken.token_hash == hash_refresh_token(raw_token)
        )
        .first()
    )

    record.expires_at = datetime(2000, 1, 1, tzinfo=UTC)
    db.commit()

    result = rotate_refresh_token(
        db=db,
        raw_token=raw_token,
        client_id=client.client_id,
    )

    assert result is None


def test_revoked_refresh_token_is_rejected(db):
    from app.models.refresh_token import RefreshToken

    user, client = _create_refresh_test_user_and_client(db, "revoked")

    raw_token, _ = create_refresh_token(
        db=db,
        user_id=user.id,
        client_id=client.client_id,
    )

    record = (
        db.query(RefreshToken)
        .filter(RefreshToken.family_id.is_not(None))
        .order_by(RefreshToken.id.desc())
        .first()
    )

    record.revoked_at = datetime.now(UTC)
    db.commit()

    result = rotate_refresh_token(
        db=db,
        raw_token=raw_token,
        client_id=client.client_id,
    )

    assert result is None


def test_wrong_client_cannot_rotate_refresh_token(db):
    user, client = _create_refresh_test_user_and_client(db, "wrong_client")

    raw_token, _ = create_refresh_token(
        db=db,
        user_id=user.id,
        client_id=client.client_id,
    )

    result = rotate_refresh_token(
        db=db,
        raw_token=raw_token,
        client_id="another-client",
    )

    assert result is None


def test_replacement_preserves_family_and_session(db):
    from app.models.refresh_token import RefreshToken

    user, client = _create_refresh_test_user_and_client(db, "family")

    session_token = create_session(db, user.id)
    active_session = validate_session(db, session_token)
    assert active_session is not None

    original_token, family_id = create_refresh_token(
        db=db,
        user_id=user.id,
        client_id=client.client_id,
        session_id=active_session.id,
    )

    rotated = rotate_refresh_token(
        db=db,
        raw_token=original_token,
        client_id=client.client_id,
    )

    assert rotated is not None
    _replacement_token, returned_user_id = rotated

    assert returned_user_id == user.id

    tokens = (
        db.query(RefreshToken)
        .filter(RefreshToken.family_id == family_id)
        .all()
    )

    assert len(tokens) == 2

    original = next(token for token in tokens if token.is_used)
    replacement = next(token for token in tokens if not token.is_used)

    assert original.session_id == active_session.id
    assert replacement.session_id == active_session.id
    assert replacement.client_id == client.client_id
    assert replacement.user_id == user.id
    assert replacement.family_id == family_id


def test_refresh_token_scope_is_preserved_during_rotation(db):
    from app.models.refresh_token import RefreshToken
    from app.services.refresh_token_service import hash_refresh_token

    user, client = _create_refresh_test_user_and_client(db, "scope")

    raw_token, family_id = create_refresh_token(
        db=db,
        user_id=user.id,
        client_id=client.client_id,
        scope="openid",
    )

    original = (
        db.query(RefreshToken)
        .filter(RefreshToken.token_hash == hash_refresh_token(raw_token))
        .first()
    )
    assert original.scope == "openid"

    rotated = rotate_refresh_token(
        db=db,
        raw_token=raw_token,
        client_id=client.client_id,
        include_scope=True,
    )

    assert rotated is not None
    replacement_token, returned_user_id, returned_scope = rotated
    assert returned_user_id == user.id
    assert returned_scope == "openid"

    replacement = (
        db.query(RefreshToken)
        .filter(
            RefreshToken.token_hash
            == hash_refresh_token(replacement_token)
        )
        .first()
    )
    assert replacement is not None
    assert replacement.family_id == family_id
    assert replacement.scope == "openid"
