
import base64
import hashlib
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.dependencies import get_db
from app.core.database import Base
from app.core.security import hash_password
from app.main import app
from app.models.session import UserSession
from app.models.user import User
from app.services.client_service import register_client
from app.services.oauth_service import create_authorization_code
from app.services.session_service import create_session


@pytest.fixture
def oauth_setup():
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

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    db = TestingSessionLocal()

    user = User(
        username="oauth_session_test",
        email="oauth_session_test@example.com",
        password_hash=hash_password("TestPassword123!"),
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    credentials = register_client(
        db,
        "OAuth Session Test",
        ["https://example.com/callback"],
    )

    create_session(db, user.id)

    session = (
        db.query(UserSession)
        .filter_by(user_id=user.id)
        .first()
    )
    session_id = session.id

    code_verifier = "a" * 43
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(code_verifier.encode()).digest()
    ).rstrip(b"=").decode()

    authorization_code = create_authorization_code(
        db=db,
        client_id=credentials["client_id"],
        user_id=user.id,
        redirect_uri="https://example.com/callback",
        code_challenge=challenge,
        session_id=session_id,
    )

    db.close()

    try:
        with TestClient(app) as test_client:
            yield {
                "client": test_client,
                "credentials": credentials,
                "session_factory": TestingSessionLocal,
                "session_id": session_id,
                "code": authorization_code,
                "code_verifier": code_verifier,
            }
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def exchange_authorization_code(oauth_setup):
    return oauth_setup["client"].post(
        "/oauth/token",
        auth=(
            oauth_setup["credentials"]["client_id"],
            oauth_setup["credentials"]["client_secret"],
        ),
        data={
            "grant_type": "authorization_code",
            "code": oauth_setup["code"],
            "redirect_uri": "https://example.com/callback",
            "code_verifier": oauth_setup["code_verifier"],
        },
    )


def test_revoked_session_cannot_exchange_authorization_code(
    oauth_setup,
):
    db = oauth_setup["session_factory"]()
    try:
        session = db.get(UserSession, oauth_setup["session_id"])
        session.revoked_at = datetime.now(UTC)
        db.commit()
    finally:
        db.close()

    response = exchange_authorization_code(oauth_setup)

    assert response.status_code == 400


def test_expired_session_cannot_exchange_authorization_code(
    oauth_setup,
):
    db = oauth_setup["session_factory"]()
    try:
        session = db.get(UserSession, oauth_setup["session_id"])
        session.expires_at = datetime.now(UTC) - timedelta(minutes=1)
        db.commit()
    finally:
        db.close()

    response = exchange_authorization_code(oauth_setup)

    assert response.status_code == 400
