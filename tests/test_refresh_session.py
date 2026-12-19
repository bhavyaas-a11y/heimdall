from datetime import datetime, timedelta, timezone

import pytest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.database import Base
from app.models.user import User
from app.models.client import OAuthClient
from app.models.session import UserSession

from app.services.session_service import create_session, validate_session
from app.services.refresh_token_service import (
    create_refresh_token,
    rotate_refresh_token,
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

    active_session.revoked_at = datetime.now(timezone.utc)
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
