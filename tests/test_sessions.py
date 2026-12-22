
import asyncio
import os
import secrets
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from backend.app.database import Base, get_db
from backend.app.main import app


PASSWORD = "TestPassword123!"


@pytest.fixture
def session_client(tmp_path, monkeypatch):
    secret = secrets.token_urlsafe(64)
    monkeypatch.setenv("JWT_SECRET_KEY", secret)

    database_path = tmp_path / "test_sessions.db"
    engine = create_async_engine(
        f"sqlite+aiosqlite:///{database_path.as_posix()}",
        echo=False,
    )
    session_factory = async_sessionmaker(
        bind=engine,
        expire_on_commit=False,
    )

    async def setup_database():
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)

    asyncio.run(setup_database())

    async def override_get_db():
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db

    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.pop(get_db, None)
        asyncio.run(engine.dispose())


def register_user(client, email="session-test@example.com"):
    response = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": PASSWORD,
        },
    )

    assert response.status_code == 201
    return response.json()


def authorization(token):
    return {"Authorization": f"Bearer {token}"}


def test_register_creates_active_session(session_client):
    result = register_user(session_client)

    assert result["access_token"]
    assert result["refresh_token"]
    assert result["token_type"] == "bearer"

    response = session_client.get(
        "/api/v1/auth/me",
        headers=authorization(result["access_token"]),
    )

    assert response.status_code == 200


def test_refresh_rotates_token_and_replay_revokes_session(
    session_client,
):
    client = session_client
    original = register_user(client)

    response = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": original["refresh_token"]},
    )

    assert response.status_code == 200

    rotated = response.json()

    assert rotated["access_token"]
    assert rotated["refresh_token"]
    assert rotated["refresh_token"] != original["refresh_token"]

    response = client.get(
        "/api/v1/auth/me",
        headers=authorization(rotated["access_token"]),
    )
    assert response.status_code == 200

    replay_response = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": original["refresh_token"]},
    )
    assert replay_response.status_code == 401

    response = client.get(
        "/api/v1/auth/me",
        headers=authorization(rotated["access_token"]),
    )
    assert response.status_code == 401

    response = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": rotated["refresh_token"]},
    )
    assert response.status_code == 401


def test_logout_revokes_access_and_refresh_tokens(session_client):
    client = session_client
    result = register_user(client)

    response = client.post(
        "/api/v1/auth/logout",
        headers=authorization(result["access_token"]),
    )
    assert response.status_code == 200

    response = client.get(
        "/api/v1/auth/me",
        headers=authorization(result["access_token"]),
    )
    assert response.status_code == 401

    response = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": result["refresh_token"]},
    )
    assert response.status_code == 401


def test_expired_refresh_token_is_rejected(
    session_client,
):
    client = session_client
    result = register_user(client)

    secret = os.environ["JWT_SECRET_KEY"]
    now = datetime.now(timezone.utc)

    expired_token = jwt.encode(
        {
            "sub": result["user"]["id"],
            "sid": "expired-session",
            "jti": secrets.token_urlsafe(16),
            "type": "refresh",
            "iat": now - timedelta(hours=2),
            "exp": now - timedelta(hours=1),
        },
        secret,
        algorithm="HS256",
    )

    response = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": expired_token},
    )

    assert response.status_code == 401


def test_users_can_refresh_their_own_independent_sessions(
    session_client,
):
    client = session_client

    first_user = register_user(
        client,
        "first-session@example.com",
    )
    second_user = register_user(
        client,
        "second-session@example.com",
    )

    first_response = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": first_user["refresh_token"]},
    )
    second_response = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": second_user["refresh_token"]},
    )

    assert first_response.status_code == 200
    assert second_response.status_code == 200

    rotated_first = first_response.json()
    rotated_second = second_response.json()

    assert rotated_first["user"]["id"] != (
        rotated_second["user"]["id"]
    )

    assert client.get(
        "/api/v1/auth/me",
        headers=authorization(rotated_first["access_token"]),
    ).status_code == 200

    assert client.get(
        "/api/v1/auth/me",
        headers=authorization(rotated_second["access_token"]),
    ).status_code == 200


def test_mismatched_user_and_session_claims_are_rejected(
    session_client,
):
    client = session_client

    first_user = register_user(
        client,
        "first-forgery@example.com",
    )
    second_user = register_user(
        client,
        "second-forgery@example.com",
    )

    secret = os.environ["JWT_SECRET_KEY"]
    now = datetime.now(timezone.utc)

    mismatched_token = jwt.encode(
        {
            "sub": first_user["user"]["id"],
            "sid": jwt.decode(
                second_user["refresh_token"],
                secret,
                algorithms=["HS256"],
            )["sid"],
            "jti": secrets.token_urlsafe(16),
            "type": "refresh",
            "iat": now,
            "exp": now + timedelta(minutes=10),
        },
        secret,
        algorithm="HS256",
    )

    response = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": mismatched_token},
    )

    assert response.status_code == 401

    # Neither legitimate session should be affected.
    first_refresh = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": first_user["refresh_token"]},
    )
    second_refresh = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": second_user["refresh_token"]},
    )

    assert first_refresh.status_code == 200
    assert second_refresh.status_code == 200
