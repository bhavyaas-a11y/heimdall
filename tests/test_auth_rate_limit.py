import pytest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.api.dependencies import get_db
from app.core.database import Base
from app.models.user import User
from app.core.security import hash_password
import app.services.rate_limit_service as limiter


@pytest.fixture
def client():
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

    limiter._attempts.clear()
    limiter._blocked_until.clear()

    db = TestingSessionLocal()
    user = User(
        username="rate_test_user",
        email="rate_test@example.com",
        password_hash=hash_password("CorrectPassword123!"),
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.close()

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()
    limiter._attempts.clear()
    limiter._blocked_until.clear()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def test_login_rate_limit_returns_429_after_five_failures(client):
    for attempt in range(5):
      response = client.post(
        "/auth/login",
        json={
            "username": "rate_test_user",
            "password": "WrongPassword123!",
        },
    )

    if attempt < 4:
        assert response.status_code == 401
    else:
        assert response.status_code == 401

    assert limiter.is_login_blocked("rate_test_user", "testclient")

    blocked_response = client.post(
        "/auth/login",
        json={
            "username": "rate_test_user",
            "password": "WrongPassword123!",
        },
    )

    assert blocked_response.status_code == 429
