
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api.auth import router as auth_router
from app.api.clients import router as clients_router
from app.api.jwks import router as jwks_router
from app.api.oauth import router as oauth_router
from app.core.database import Base, engine
from app.models import OAuthClient, User  # noqa: F401
from app.services.token_service import validate_signing_keys


@asynccontextmanager
async def lifespan(app: FastAPI):
    validate_signing_keys()
    Base.metadata.create_all(bind=engine)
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
