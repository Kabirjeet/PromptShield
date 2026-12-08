from fastapi import APIRouter, HTTPException, status

from app.schemas.auth_schema import (
    LoginRequest,
    RegisterRequest,
    TokenResponse,
    UserResponse
)

from app.services.auth_service import AuthService
from app.database.mongodb import DatabaseUnavailableError
from app.schemas.error_schema import STANDARD_ERROR_RESPONSES


router = APIRouter(
    prefix="/auth",
    tags=["Authentication"]
)


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    responses=STANDARD_ERROR_RESPONSES,
)
async def register(request: RegisterRequest):

    try:

        user = await AuthService.register_user(
            name=request.name,
            email=request.email,
            password=request.password
        )

        return user

    except DatabaseUnavailableError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service is temporarily unavailable",
        ) from None

    except ValueError as error:

        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                str(error)
                if str(error) == "User with this email already exists"
                else "Invalid registration request"
            ),
        ) from None


@router.post(
    "/login",
    response_model=TokenResponse,
    responses=STANDARD_ERROR_RESPONSES,
)
async def login(request: LoginRequest):

    try:
        token = await AuthService.authenticate_user(
            email=request.email,
            password=request.password
        )
    except DatabaseUnavailableError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service is temporarily unavailable",
        ) from None

    if not token:

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None

    return {
        "access_token": token,
        "token_type": "bearer"
    }
