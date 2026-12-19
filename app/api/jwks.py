from fastapi import APIRouter

from app.services.token_service import get_jwks

router = APIRouter(tags=["OIDC"])


@router.get("/.well-known/jwks.json")
def jwks():
    """Publish public signing keys for JWT verification."""
    return get_jwks()
