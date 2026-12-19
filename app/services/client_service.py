
import secrets
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from app.core.security import hash_password
from app.models.client import OAuthClient


def validate_redirect_uris(redirect_uris: list[str]) -> None:
    """Validate OAuth redirect URIs before registration."""

    if not redirect_uris:
        raise ValueError("At least one redirect URI is required.")

    if len(set(redirect_uris)) != len(redirect_uris):
        raise ValueError("Duplicate redirect URIs are not allowed.")

    for uri in redirect_uris:
        if (
            not uri
            or uri != uri.strip()
            or any(char.isspace() for char in uri)
            or "\\" in uri
        ):
          raise ValueError("Invalid redirect URI.")

        try:
            parsed = urlsplit(uri)
            hostname = parsed.hostname
            parsed.port  # Accessing this validates the port.
        except ValueError:
            raise ValueError("Invalid redirect URI.") from None

        if not hostname or parsed.fragment:
            raise ValueError("Invalid redirect URI.")

        if parsed.username or parsed.password:
            raise ValueError("Credentials in redirect URIs are not allowed.")

        is_localhost = hostname in {
            "localhost",
            "127.0.0.1",
            "::1",
        }

        if parsed.scheme != "https":
            if not (parsed.scheme == "http" and is_localhost):
                raise ValueError(
                    "Redirect URIs must use HTTPS, except localhost."
                )


def register_client(
    db: Session,
    client_name: str,
    redirect_uris: list[str],
) -> dict:
    """Register an OAuth client and return its credentials."""

    client_name = client_name.strip()

    if not client_name:
        raise ValueError("Client name cannot be empty.")

    validate_redirect_uris(redirect_uris)

    client_id = secrets.token_urlsafe(24)
    client_secret = secrets.token_urlsafe(48)

    client = OAuthClient(
        client_id=client_id,
        client_secret_hash=hash_password(client_secret),
        client_name=client_name,
        redirect_uris=redirect_uris,
        is_active=True,
    )

    db.add(client)
    db.commit()
    db.refresh(client)

    return {
        "client_id": client.client_id,
        "client_secret": client_secret,
        "client_name": client.client_name,
        "redirect_uris": client.redirect_uris,
    }
