import re
from datetime import UTC, datetime
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from fastapi import (
    APIRouter,
    Cookie,
    Depends,
    Form,
    HTTPException,
    Query,
    Request,
    status,
)
from fastapi.responses import RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from sqlalchemy.orm import Session

from app.api.dependencies import get_db
from app.models.client import OAuthClient
from app.models.session import UserSession
from app.models.user import User
from app.services.client_auth import authenticate_client
from app.services.oauth_service import (
    consume_authorization_code,
    create_authorization_code,
)
from app.services.refresh_token_service import (
    create_refresh_token,
    rotate_refresh_token,
)
from app.services.session_service import validate_session
from app.services.token_service import (
    create_access_token,
    create_id_token,
)

router = APIRouter(prefix="/oauth", tags=["OAuth 2.0"])

client_security = HTTPBasic(auto_error=False)


@router.get("/authorize")
def authorize(
    request: Request,
    response_type: str = Query(default="code"),
    client_id: str = Query(min_length=1, max_length=128),
    redirect_uri: str = Query(min_length=1, max_length=2048),
    code_challenge: str = Query(min_length=43, max_length=43),
    code_challenge_method: str = Query(default="S256"),
    state: str | None = Query(default=None, max_length=512),
    scope: str = Query(default="", max_length=512),
    nonce: str | None = Query(default=None, max_length=255),
    prompt: str | None = Query(default=None, max_length=32),
    db: Session = Depends(get_db),
    heimdall_session: str | None = Cookie(default=None),
):
    """Authorize a client and issue a short-lived PKCE-bound code."""
    if prompt not in (None, "login"):
        raise HTTPException(status_code=400, detail="Unsupported prompt value.")

    if prompt == "login":
        return_params = [
            (key, value)
            for key, value in parse_qsl(request.url.query, keep_blank_values=True)
            if key != "prompt"
        ]
        return_to = request.url.path
        if return_params:
            return_to += "?" + urlencode(return_params)
        login_url = "/auth/browser-login?return_to=" + quote(return_to, safe="")
        return RedirectResponse(url=login_url, status_code=303)
    if not heimdall_session:
        return_to = request.url.path
        if request.url.query:
            return_to += "?" + request.url.query
        login_url = "/auth/browser-login?return_to=" + quote(return_to, safe="")
        return RedirectResponse(url=login_url, status_code=303)

    active_session = validate_session(db, heimdall_session)

    if active_session is None:
        return_to = request.url.path
        if request.url.query:
            return_to += "?" + request.url.query
        login_url = "/auth/browser-login?return_to=" + quote(return_to, safe="")
        return RedirectResponse(url=login_url, status_code=303)

    current_user = (
        db.query(User)
        .filter(User.id == active_session.user_id)
        .first()
    )

    if current_user is None or not current_user.is_active:
        return_to = request.url.path
        if request.url.query:
            return_to += "?" + request.url.query
        login_url = "/auth/browser-login?return_to=" + quote(return_to, safe="")
        return RedirectResponse(url=login_url, status_code=303)

    session_id = active_session.id

    if response_type != "code":
        raise HTTPException(400, "Unsupported response type.")

    client = (
        db.query(OAuthClient)
        .filter(OAuthClient.client_id == client_id)
        .first()
    )

    requested_scopes = scope.split()
    supported_scopes = {"openid"}

    if not set(requested_scopes).issubset(supported_scopes):
        raise HTTPException(400, "Unsupported scope requested.")

    if "openid" in requested_scopes and not nonce:
        raise HTTPException(400, "Nonce is required for OpenID Connect.")

    if client is None or not client.is_active:
        raise HTTPException(400, "Invalid OAuth client.")

    if redirect_uri not in client.redirect_uris:
        raise HTTPException(400, "Invalid redirect URI.")

    if code_challenge_method != "S256":
        raise HTTPException(400, "Only PKCE S256 is supported.")

    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", code_challenge):
        raise HTTPException(400, "Invalid PKCE code challenge.")

    parsed_uri = urlsplit(redirect_uri)
    existing_params = parse_qsl(
        parsed_uri.query,
        keep_blank_values=True,
    )

    reserved_params = {
        "code",
        "state",
        "error",
        "error_description",
    }

    if any(key in reserved_params for key, _ in existing_params):
        raise HTTPException(
            400,
            "Redirect URI contains reserved OAuth parameters.",
        )

    code = create_authorization_code(
        db=db,
        client_id=client.client_id,
        user_id=current_user.id,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        session_id=session_id,
        scope=scope,
        nonce=nonce,
    )

    response_params = existing_params + [("code", code)]

    if state is not None:
        response_params.append(("state", state))

    destination = urlunsplit((
        parsed_uri.scheme,
        parsed_uri.netloc,
        parsed_uri.path,
        urlencode(response_params),
        "",
    ))

    return RedirectResponse(url=destination, status_code=302)


@router.post("/token")

def exchange_token(
    grant_type: str = Form(...),
    code: str | None = Form(default=None),
    redirect_uri: str | None = Form(default=None),
    code_verifier: str | None = Form(default=None),
    refresh_token: str | None = Form(default=None),
    credentials: HTTPBasicCredentials | None = Depends(client_security),
    db: Session = Depends(get_db),
):
    """Exchange authorization codes or rotate refresh tokens."""

    auth_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid client credentials.",
        headers={"WWW-Authenticate": "Basic"},
    )

    if credentials is None:
        raise auth_error

    client = authenticate_client(
        db=db,
        client_id=credentials.username,
        client_secret=credentials.password,
    )

    if client is None:
        raise auth_error

    granted_scope = None

    if grant_type == "authorization_code":
        if not code or not redirect_uri or not code_verifier:
            raise HTTPException(
                status_code=400,
                detail="Missing authorization-code parameters.",
            )

        authorization_code = consume_authorization_code(
            db=db,
            code=code,
            client_id=client.client_id,
            redirect_uri=redirect_uri,
            code_verifier=code_verifier,
        )

        if authorization_code is None:
            raise HTTPException(
                status_code=400,
                detail="Invalid or expired authorization code.",
            )

        user = (
            db.query(User)
            .filter(User.id == authorization_code.user_id)
            .first()
        )

        if user is None or not user.is_active:
            raise HTTPException(
                status_code=400,
                detail="Invalid or expired authorization code.",
            )

        active_session = (
            db.query(UserSession)
            .filter(UserSession.id == authorization_code.session_id)
            .first()
        )

        if active_session is None or active_session.user_id != user.id:
            raise HTTPException(
                status_code=400,
                detail="Invalid or expired authorization code.",
            )

        if active_session.revoked_at is not None:
            raise HTTPException(
                status_code=400,
                detail="Invalid or expired authorization code.",
            )

        expires_at = active_session.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=UTC)

        if expires_at <= datetime.now(UTC):
            raise HTTPException(
                status_code=400,
                detail="Invalid or expired authorization code.",
            )

        granted_scope = authorization_code.scope

        raw_refresh_token, _ = create_refresh_token(
            db=db,
            user_id=user.id,
            client_id=client.client_id,
            session_id=authorization_code.session_id,
            scope=authorization_code.scope,
        )

    elif grant_type == "refresh_token":
        if not refresh_token:
            raise HTTPException(
                status_code=400,
                detail="Missing refresh token.",
            )

        rotated = rotate_refresh_token(
            db=db,
            raw_token=refresh_token,
            client_id=client.client_id,
            include_scope=True,
        )

        if rotated is None:
            raise HTTPException(
                status_code=400,
                detail="Invalid or expired refresh token.",
            )

        raw_refresh_token, user_id, granted_scope = rotated

        user = (
            db.query(User)
            .filter(User.id == user_id)
            .first()
        )

        if user is None or not user.is_active:
            raise HTTPException(
                status_code=400,
                detail="Invalid or expired refresh token.",
            )

    else:
        raise HTTPException(
            status_code=400,
            detail="Unsupported grant type.",
        )

    access_token = create_access_token(
        user_id=user.id,
        client_id=client.client_id,
        scope=granted_scope,
    )

    response = {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": 900,
        "refresh_token": raw_refresh_token,
    }
    if granted_scope:
        response["scope"] = granted_scope

    if (
        grant_type == "authorization_code"
        and "openid" in (authorization_code.scope or "").split()
    ):
        if not authorization_code.nonce:
            raise HTTPException(
                status_code=400,
                detail="Missing OpenID Connect nonce.",
            )

        response["id_token"] = create_id_token(
            user_id=user.id,
            client_id=client.client_id,
            nonce=authorization_code.nonce,
        )

    return response
