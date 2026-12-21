import pytest
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials

from app.api.dependencies import require_admin
from app.config import settings


def test_valid_admin_key_accepted(monkeypatch):
    monkeypatch.setattr(settings, "ADMIN_API_KEY", "test-admin-secret")

    credentials = HTTPAuthorizationCredentials(
        scheme="Bearer",
        credentials="test-admin-secret",
    )

    assert require_admin(credentials) is True


def test_invalid_admin_key_rejected(monkeypatch):
    monkeypatch.setattr(settings, "ADMIN_API_KEY", "test-admin-secret")

    credentials = HTTPAuthorizationCredentials(
        scheme="Bearer",
        credentials="wrong-secret",
    )

    with pytest.raises(HTTPException) as exc:
        require_admin(credentials)

    assert exc.value.status_code == 401


def test_missing_admin_key_configuration_rejected(monkeypatch):
    monkeypatch.setattr(settings, "ADMIN_API_KEY", "")

    credentials = HTTPAuthorizationCredentials(
        scheme="Bearer",
        credentials="some-secret",
    )

    with pytest.raises(HTTPException) as exc:
        require_admin(credentials)

    assert exc.value.status_code == 503
