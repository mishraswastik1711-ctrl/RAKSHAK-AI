
import hashlib
import hmac
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Annotated
from uuid import uuid4

import jwt
from dotenv import load_dotenv
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer
from jwt.exceptions import InvalidTokenError
from pydantic import BaseModel, ConfigDict, Field, field_validator
from pwdlib import PasswordHash
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.database import User, UserSession, get_db
from backend.app.rate_limit import limiter


load_dotenv()

auth_router = APIRouter(
    prefix="/auth",
    tags=["Authentication"],
)

oauth2_scheme = OAuth2PasswordBearer(
    tokenUrl="/api/v1/auth/login",
)

password_hash = PasswordHash.recommended()

ALGORITHM = "HS256"
ACCESS_TOKEN_MINUTES = 30
REFRESH_TOKEN_DAYS = 7


def get_jwt_secret() -> str:
    secret = os.getenv("JWT_SECRET_KEY", "").strip()

    if len(secret) < 32:
        raise RuntimeError(
            "JWT_SECRET_KEY is missing or too short. "
            "Configure a strong secret in the .env file."
        )

    return secret


def validate_auth_configuration() -> None:
    get_jwt_secret()


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def normalize_datetime(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc)


def hash_refresh_token(token: str) -> str:
    return hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()


def unauthorized_error() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired authentication token.",
        headers={"WWW-Authenticate": "Bearer"},
    )


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=12, max_length=128)

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        value = value.strip().lower()

        if not re.fullmatch(
            r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+"
            r"@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+",
            value,
        ):
            raise ValueError("Enter a valid email address.")

        return value

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        if value != value.strip():
            raise ValueError(
                "Password cannot begin or end with whitespace."
            )

        if len(value.encode("utf-8")) > 128:
            raise ValueError("Password is too long.")

        return value


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return value.strip().lower()


class RefreshRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    refresh_token: str = Field(min_length=20, max_length=2048)


class UserResponse(BaseModel):
    id: str
    email: str
    created_at: datetime


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    refresh_expires_in: int
    user: UserResponse


def create_access_token(
    user_id: str,
    session_id: str,
) -> str:
    now = utc_now()

    payload = {
        "sub": user_id,
        "sid": session_id,
        "type": "access",
        "iat": now,
        "exp": now + timedelta(minutes=ACCESS_TOKEN_MINUTES),
    }

    return jwt.encode(
        payload,
        get_jwt_secret(),
        algorithm=ALGORITHM,
    )


def create_refresh_token(
    user_id: str,
    session_id: str,
) -> tuple[str, datetime]:
    now = utc_now()
    expires_at = now + timedelta(days=REFRESH_TOKEN_DAYS)

    payload = {
        "sub": user_id,
        "sid": session_id,
        "jti": str(uuid4()),
        "type": "refresh",
        "iat": now,
        "exp": expires_at,
    }

    token = jwt.encode(
        payload,
        get_jwt_secret(),
        algorithm=ALGORITHM,
    )

    return token, expires_at


async def create_user_session(
    db: AsyncSession,
    user: User,
) -> TokenResponse:
    session_id = str(uuid4())

    refresh_token, refresh_expires_at = create_refresh_token(
        user.id,
        session_id,
    )

    user_session = UserSession(
        id=session_id,
        user_id=user.id,
        refresh_token_hash=hash_refresh_token(refresh_token),
        expires_at=refresh_expires_at,
    )

    db.add(user_session)
    await db.commit()

    access_token = create_access_token(
        user.id,
        session_id,
    )

    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=ACCESS_TOKEN_MINUTES * 60,
        refresh_expires_in=REFRESH_TOKEN_DAYS * 24 * 60 * 60,
        user=UserResponse.model_validate(
            user,
            from_attributes=True,
        ),
    )


async def get_current_user(
    token: Annotated[str, Depends(oauth2_scheme)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> User:
    try:
        payload = jwt.decode(
            token,
            get_jwt_secret(),
            algorithms=[ALGORITHM],
            options={
                "require": ["exp", "sub", "iat", "sid", "type"],
            },
        )

        user_id = payload.get("sub")
        session_id = payload.get("sid")

        if (
            payload.get("type") != "access"
            or not isinstance(user_id, str)
            or not user_id
            or not isinstance(session_id, str)
            or not session_id
        ):
            raise unauthorized_error()

    except (InvalidTokenError, RuntimeError):
        raise unauthorized_error()

    now = utc_now()

    result = await db.execute(
        select(UserSession).where(
            UserSession.id == session_id,
            UserSession.user_id == user_id,
            UserSession.revoked_at.is_(None),
        )
    )

    user_session = result.scalar_one_or_none()

    if (
        user_session is None
        or normalize_datetime(user_session.expires_at) <= now
    ):
        raise unauthorized_error()

    user_result = await db.execute(
        select(User).where(User.id == user_id)
    )

    user = user_result.scalar_one_or_none()

    if user is None:
        raise unauthorized_error()

    return user


@auth_router.post(
    "/register",
    response_model=TokenResponse,
    status_code=status.HTTP_201_CREATED,
)
@limiter.limit("3/hour")
async def register(
    request: Request,
    payload: RegisterRequest,
    db: Annotated[AsyncSession, Depends(get_db)],
):
    existing = await db.execute(
        select(User).where(User.email == payload.email)
    )

    if existing.scalar_one_or_none() is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    user = User(
        email=payload.email,
        password_hash=password_hash.hash(payload.password),
    )

    try:
        db.add(user)
        await db.commit()
        await db.refresh(user)

    except IntegrityError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    return await create_user_session(db, user)


@auth_router.post(
    "/login",
    response_model=TokenResponse,
)
@limiter.limit("5/minute")
async def login(
    request: Request,
    payload: LoginRequest,
    db: Annotated[AsyncSession, Depends(get_db)],
):
    result = await db.execute(
        select(User).where(User.email == payload.email)
    )

    user = result.scalar_one_or_none()

    if (
        user is None
        or not password_hash.verify(
            payload.password,
            user.password_hash,
        )
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return await create_user_session(db, user)


@auth_router.post(
    "/refresh",
    response_model=TokenResponse,
)
@limiter.limit("10/minute")
async def refresh_session(
    request: Request,
    payload: RefreshRequest,
    db: Annotated[AsyncSession, Depends(get_db)],
):
    try:
        token_payload = jwt.decode(
            payload.refresh_token,
            get_jwt_secret(),
            algorithms=[ALGORITHM],
            options={
                "require": [
                    "exp",
                    "sub",
                    "iat",
                    "sid",
                    "jti",
                    "type",
                ],
            },
        )

        user_id = token_payload.get("sub")
        session_id = token_payload.get("sid")

        if (
            token_payload.get("type") != "refresh"
            or not isinstance(user_id, str)
            or not isinstance(session_id, str)
        ):
            raise unauthorized_error()

    except (InvalidTokenError, RuntimeError):
        raise unauthorized_error()

    now = utc_now()
    presented_hash = hash_refresh_token(payload.refresh_token)

    result = await db.execute(
        select(UserSession).where(
            UserSession.id == session_id,
            UserSession.user_id == user_id,
        )
    )

    user_session = result.scalar_one_or_none()

    if user_session is None or user_session.revoked_at is not None:
        raise unauthorized_error()

    if normalize_datetime(user_session.expires_at) <= now:
        user_session.revoked_at = now
        await db.commit()
        raise unauthorized_error()

    if not hmac.compare_digest(
        user_session.refresh_token_hash,
        presented_hash,
    ):
        user_session.revoked_at = now
        await db.commit()
        raise unauthorized_error()

    user_result = await db.execute(
        select(User).where(User.id == user_id)
    )
    user = user_result.scalar_one_or_none()

    if user is None:
        user_session.revoked_at = now
        await db.commit()
        raise unauthorized_error()

    new_refresh_token, new_expiry = create_refresh_token(
        user_id,
        session_id,
    )

    new_hash = hash_refresh_token(new_refresh_token)

    rotation = await db.execute(
        update(UserSession)
        .where(
            UserSession.id == session_id,
            UserSession.refresh_token_hash == presented_hash,
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > now,
        )
        .values(
            refresh_token_hash=new_hash,
            expires_at=new_expiry,
        )
        .execution_options(synchronize_session=False)
    )

    if rotation.rowcount != 1:
        await db.rollback()

        latest_result = await db.execute(
            select(UserSession).where(
                UserSession.id == session_id,
                UserSession.user_id == user_id,
            )
        )
        latest_session = latest_result.scalar_one_or_none()

        if (
            latest_session is not None
            and latest_session.revoked_at is None
        ):
            latest_session.revoked_at = utc_now()
            await db.commit()

        raise unauthorized_error()

    await db.commit()

    return TokenResponse(
        access_token=create_access_token(
            user_id,
            session_id,
        ),
        refresh_token=new_refresh_token,
        expires_in=ACCESS_TOKEN_MINUTES * 60,
        refresh_expires_in=REFRESH_TOKEN_DAYS * 24 * 60 * 60,
        user=UserResponse.model_validate(
            user,
            from_attributes=True,
        ),
    )


@auth_router.post("/logout")
async def logout(
    token: Annotated[str, Depends(oauth2_scheme)],
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
):
    try:
        payload = jwt.decode(
            token,
            get_jwt_secret(),
            algorithms=[ALGORITHM],
            options={"require": ["exp", "sub", "sid", "type"]},
        )
        session_id = payload.get("sid")

    except (InvalidTokenError, RuntimeError):
        raise unauthorized_error()

    result = await db.execute(
        select(UserSession).where(
            UserSession.id == session_id,
            UserSession.user_id == current_user.id,
            UserSession.revoked_at.is_(None),
        )
    )

    user_session = result.scalar_one_or_none()

    if user_session is not None:
        user_session.revoked_at = utc_now()
        await db.commit()

    return {"message": "Logged out successfully."}


@auth_router.get(
    "/me",
    response_model=UserResponse,
)
async def get_me(
    current_user: Annotated[User, Depends(get_current_user)],
):
    return UserResponse.model_validate(
        current_user,
        from_attributes=True,
    )
