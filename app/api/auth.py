

from fastapi import (
    APIRouter,
    Cookie,
    Depends,
    HTTPException,
    Request,
    Response,
    status,
)
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user, get_db
from app.config import settings
from app.models.user import User
from app.schemas.user import UserLogin, UserRegister, UserResponse
from app.services.rate_limit_service import (
    clear_login_attempts,
    is_login_blocked,
    record_failed_login,
)
from app.services.refresh_token_service import (
    revoke_refresh_tokens_for_session,
)
from app.services.session_service import (
    create_session,
    revoke_session,
    validate_session,
)
from app.services.user_service import authenticate_user, register_user

router = APIRouter(
    prefix="/auth",
    tags=["Authentication"],
)


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
)
def register(
    request: UserRegister,
    db: Session = Depends(get_db),
):
    try:
        user = register_user(
            db=db,
            username=request.username,
            email=str(request.email),
            password=request.password,
        )
        return user

    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc


@router.post("/login")

def login(
    request: UserLogin,
    http_request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    username = request.username.strip()
    ip_address = (
        http_request.client.host
        if http_request.client
        else "unknown"
    )

    if is_login_blocked(username, ip_address):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Try again later.",
        )

    user = authenticate_user(
        db=db,
        username=username,
        password=request.password,
    )

    if user is None:
        record_failed_login(username, ip_address)

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    clear_login_attempts(username)

    session_token = create_session(
        db=db,
        user_id=user.id,
    )

    response.set_cookie(
        key="heimdall_session",
        value=session_token,
        httponly=True,
        secure=settings.SECURE_COOKIES,
        samesite="lax",
        max_age=8 * 60 * 60,
        path="/",
    )

    return {
        "message": "Login successful",
        "user_id": user.id,
        "username": user.username,
    }
@router.get("/me", response_model=UserResponse)
def get_me(
    current_user: User = Depends(get_current_user),
):
    return current_user


@router.post("/logout")
def logout(
    response: Response,
    heimdall_session: str | None = Cookie(default=None),
    db: Session = Depends(get_db),
):
    if heimdall_session:
        active_session = validate_session(db, heimdall_session)

        if active_session is not None:
            revoke_refresh_tokens_for_session(
                db,
                active_session.id,
            )

            revoke_session(db, heimdall_session)

    response.delete_cookie(
        key="heimdall_session",
        path="/",
        httponly=True,
        secure=settings.SECURE_COOKIES,
        samesite="lax",
    )

    return {
        "message": "Logout successful"
    }
