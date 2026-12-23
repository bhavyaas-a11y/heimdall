
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api.auth import router as auth_router
from app.api.clients import router as clients_router
from app.api.jwks import router as jwks_router
from app.api.oauth import router as oauth_router
from app.core.database import Base, engine
from app.models import OAuthClient, User  # noqa: F401
from app.core.security import hash_password
from app.services.token_service import validate_signing_keys

PLAYGROUND_CLIENT_ID = "heimdall-playground"
PLAYGROUND_CLIENT_SECRET = "heimdall-playground-demo-client-secret-v1"
PLAYGROUND_REDIRECT_URI = "https://heimdall-playground-1.onrender.com/callback"


def ensure_playground_client():
    from app.core.database import SessionLocal

    db = SessionLocal()
    try:
        client = db.query(OAuthClient).filter(
            OAuthClient.client_id == PLAYGROUND_CLIENT_ID
        ).first()
        if client is None:
            client = OAuthClient(
                client_id=PLAYGROUND_CLIENT_ID,
                client_secret_hash=hash_password(PLAYGROUND_CLIENT_SECRET),
                client_name="Heimdall Playground",
                redirect_uris=[PLAYGROUND_REDIRECT_URI],
                is_active=True,
            )
            db.add(client)
        else:
            client.client_secret_hash = hash_password(PLAYGROUND_CLIENT_SECRET)
            client.client_name = "Heimdall Playground"
            client.redirect_uris = [PLAYGROUND_REDIRECT_URI]
            client.is_active = True
        db.commit()
    finally:
        db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    validate_signing_keys()
    Base.metadata.create_all(bind=engine)
    ensure_playground_client()
    yield


app = FastAPI(
    title="Heimdall",
    description="Aegis Gate - OAuth 2.0 and OpenID Connect Identity Provider",
    version="0.1.0",
    lifespan=lifespan,
)
app.include_router(clients_router)
app.include_router(auth_router)
app.include_router(oauth_router)
app.include_router(jwks_router)
@app.get("/")
def root():
    return {
        "name": "Heimdall",
        "message": "Identity Provider is running",
        "version": "0.1.0",
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "heimdall",
    }
