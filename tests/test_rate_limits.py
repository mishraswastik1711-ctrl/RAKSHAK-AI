import asyncio
import secrets

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from backend.app.database import Base, get_db
from backend.app.main import app


PASSWORD = "TestPassword123!"


@pytest.fixture
def rate_limit_client(tmp_path, monkeypatch):
    monkeypatch.setenv(
        "JWT_SECRET_KEY",
        secrets.token_urlsafe(64),
    )

    database_path = tmp_path / "test_rate_limits.db"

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


def test_registration_rate_limit(rate_limit_client):
    client = rate_limit_client

    for number in range(1, 4):
        response = client.post(
            "/api/v1/auth/register",
            json={
                "email": f"user{number}@example.com",
                "password": PASSWORD,
            },
        )

        assert response.status_code == 201

    limited_response = client.post(
        "/api/v1/auth/register",
        json={
            "email": "user4@example.com",
            "password": PASSWORD,
        },
    )

    assert limited_response.status_code == 429


def test_login_rate_limit(rate_limit_client):
    client = rate_limit_client

    registration = client.post(
        "/api/v1/auth/register",
        json={
            "email": "login@example.com",
            "password": PASSWORD,
        },
    )

    assert registration.status_code == 201

    login_payload = {
        "email": "login@example.com",
        "password": PASSWORD,
    }

    for _ in range(5):
        response = client.post(
            "/api/v1/auth/login",
            json=login_payload,
        )

        assert response.status_code == 200

    limited_response = client.post(
        "/api/v1/auth/login",
        json=login_payload,
    )

    assert limited_response.status_code == 429


def test_login_wrong_password_still_counts_towards_limit(
    rate_limit_client,
):
    client = rate_limit_client

    registration = client.post(
        "/api/v1/auth/register",
        json={
            "email": "wrong-password@example.com",
            "password": PASSWORD,
        },
    )

    assert registration.status_code == 201

    for _ in range(5):
        response = client.post(
            "/api/v1/auth/login",
            json={
                "email": "wrong-password@example.com",
                "password": "IncorrectPassword123!",
            },
        )

        assert response.status_code == 401

    limited_response = client.post(
        "/api/v1/auth/login",
        json={
            "email": "wrong-password@example.com",
            "password": "IncorrectPassword123!",
        },
    )

    assert limited_response.status_code == 429


def test_public_analysis_endpoint_rate_limit(rate_limit_client):
    client = rate_limit_client

    payload = {
        "content": "Hello, how are you?",
    }

    for _ in range(30):
        response = client.post(
            "/api/v1/scamshield/analyze",
            json=payload,
        )

        assert response.status_code == 200

    limited_response = client.post(
        "/api/v1/scamshield/analyze",
        json=payload,
    )

    assert limited_response.status_code == 429


def test_public_aggregation_endpoint_rate_limit(rate_limit_client):
    client = rate_limit_client

    payload = {
        "analyses": [
            {
                "module": "scamshield",
                "status": "COMPLETED",
                "risk_level": "REVIEW",
                "indicators": ["Urgent payment request"],
                "explanation": "Test analysis.",
                "limitations": ["Rule-based analysis."],
                "recommended_actions": ["Verify independently."],
            }
        ]
    }

    for _ in range(30):
        response = client.post(
            "/api/v1/intelligence/aggregate",
            json=payload,
        )

        assert response.status_code == 200

    limited_response = client.post(
        "/api/v1/intelligence/aggregate",
        json=payload,
    )

    assert limited_response.status_code == 429
