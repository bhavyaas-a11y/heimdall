
import secrets
from collections.abc import Generator

from fastapi import Cookie, Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.config import settings
from app.core.database import SessionLocal
from app.models.user import User
from app.services.jwt_service import TokenValidationError, verify_access_token
from app.services.session_service import validate_session

security = HTTPBearer()


def get_db() -> Generator[Session, None, None]:
    """Provide a database session for an API request."""

    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()


def require_admin(
    credentials: HTTPAuthorizationCredentials = Depends(security),
):
    """Allow access only with the configured administrator API key."""

    expected_key = settings.ADMIN_API_KEY

    if not expected_key:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Administrator authentication is not configured.",
        )

    if not secrets.compare_digest(
        credentials.credentials,
        expected_key,
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid administrator credentials.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return True


def get_current_user(
    heimdall_session: str | None = Cookie(default=None),
    db: Session = Depends(get_db),
) -> User:
    """Retrieve the authenticated user from the session cookie."""

    if not heimdall_session:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )

    session = validate_session(db, heimdall_session)

    if session is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session.",
        )

    user = db.query(User).filter(User.id == session.user_id).first()

    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session.",
        )

    return user


def require_access_token(expected_audience: str):
    """Create a dependency that authenticates OAuth Bearer access tokens."""

    def dependency(
        credentials: HTTPAuthorizationCredentials = Depends(security),
        db: Session = Depends(get_db),
    ) -> User:
        try:
            claims = verify_access_token(
                credentials.credentials,
                expected_audience,
            )
            user_id = int(claims["sub"])
        except (TokenValidationError, KeyError, TypeError, ValueError):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired access token.",
                headers={"WWW-Authenticate": "Bearer"},
            ) from None

        user = db.query(User).filter(User.id == user_id).first()

        if user is None or not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or inactive user.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        return user

    return dependency
