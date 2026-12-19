
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.dependencies import get_db, require_admin
from app.services.client_service import register_client


router = APIRouter(
    prefix="/admin/clients",
    tags=["Admin - OAuth Clients"],
)


class ClientRegistrationRequest(BaseModel):
    client_name: str = Field(min_length=1, max_length=150)
    redirect_uris: list[str] = Field(min_length=1)


@router.post("/", status_code=status.HTTP_201_CREATED)
def create_client(
    request: ClientRegistrationRequest,
    db: Session = Depends(get_db),
    _: bool = Depends(require_admin),
):
    try:
        result = register_client(
            db=db,
            client_name=request.client_name,
            redirect_uris=request.redirect_uris,
        )
        return result

    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
