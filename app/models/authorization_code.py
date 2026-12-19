from datetime import datetime, timezone

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Integer,
    String,
    Boolean,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class AuthorizationCode(Base):
    __tablename__ = "authorization_codes"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        index=True,
    )

    code_hash: Mapped[str] = mapped_column(
        String(64),
        unique=True,
        nullable=False,
        index=True,
    )

    client_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("oauth_clients.client_id"),
        nullable=False,
        index=True,
    )

    user_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id"),
        nullable=False,
        index=True,
    )

    session_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("user_sessions.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    scope: Mapped[str | None] = mapped_column(
        String(512),
        nullable=True,
    )

    nonce: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
    )

    redirect_uri: Mapped[str] = mapped_column(
        String(2048),
        nullable=False,
    )

    code_challenge: Mapped[str] = mapped_column(
        String(128),
        nullable=False,
    )

    code_challenge_method: Mapped[str] = mapped_column(
        String(10),
        nullable=False,
        default="S256",
    )

    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    is_used: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
