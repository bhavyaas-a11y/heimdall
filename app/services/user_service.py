
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.security import (
    hash_password,
    password_hasher,
    verify_password,
)
from app.models.user import User

# Used to perform password verification for unknown usernames.
DUMMY_PASSWORD_HASH = password_hasher.hash(
    "heimdall-dummy-password-for-timing-only"
)


def register_user(
    db: Session,
    username: str,
    email: str,
    password: str,
) -> User:

    """Register a new user with a securely hashed password."""

    username = username.strip().casefold()
    email = email.strip().lower()

    if not username:
        raise ValueError("Username cannot be empty.")

    if db.query(User).filter(func.lower(User.username) == username).first():
        raise ValueError("Username is already registered.")

    if db.query(User).filter(User.email == email).first():
        raise ValueError("Email is already registered.")

    user = User(
        username=username,
        email=email,
        password_hash=hash_password(password),
        is_active=True,
    )

    try:
        db.add(user)
        db.commit()
        db.refresh(user)
    except Exception:
        db.rollback()
        raise

    return user


def authenticate_user(
    db: Session,
    username: str,
    password: str,
) -> User | None:

    """Authenticate a user using their username and password."""

    user = (
        db.query(User)
        .filter(func.lower(User.username) == username.strip().casefold())
        .first()
    )

    if user is None:
        verify_password(password, DUMMY_PASSWORD_HASH)
        return None

    password_valid = verify_password(
        password,
        user.password_hash,
    )

    if not password_valid or not user.is_active:
        return None

    return user
