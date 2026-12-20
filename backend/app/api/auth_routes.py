"""Authentication and current-user endpoints."""

from fastapi import APIRouter, Depends

from app.auth import CurrentUser, get_current_user

router = APIRouter(prefix="/auth", tags=["authentication"])


@router.get("/me")
async def get_me(user: CurrentUser = Depends(get_current_user)) -> dict:
    return {
        "subject": user.subject,
        "name": user.name,
        "role": user.role,
    }
