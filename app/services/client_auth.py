
from sqlalchemy.orm import Session

from app.core.security import verify_password
from app.models.client import OAuthClient


def authenticate_client(
    db: Session,
    client_id: str,
    client_secret: str,
) -> OAuthClient | None:
    """
    Authenticate an OAuth client.

    Returns the client if credentials are valid and the client
    is active. Otherwise, returns None.
    """

    client = (
        db.query(OAuthClient)
        .filter(OAuthClient.client_id == client_id)
        .first()
    )

    if client is None:
        return None

    if not client.is_active:
        return None

    if not verify_password(
        client_secret,
        client.client_secret_hash,
    ):
        return None

    return client
