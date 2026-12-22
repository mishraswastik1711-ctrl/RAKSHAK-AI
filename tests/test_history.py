import asyncio
import secrets

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from backend.app.database import (
    AnalysisRecord,
    Base,
    get_db,
)
from backend.app.intelligence.engine import aggregate_analyses
from backend.app.main import app
from backend.app.schemas.common import (
    AggregatedAnalysisRequest,
    AnalysisResponse,
)


PASSWORD = "TestPassword123!"


@pytest.fixture
def history_client(tmp_path, monkeypatch):
    monkeypatch.setenv(
        "JWT_SECRET_KEY",
        secrets.token_urlsafe(64),
    )

    database_path = tmp_path / "test_history.db"

    test_engine = create_async_engine(
        f"sqlite+aiosqlite:///{database_path.as_posix()}",
        echo=False,
    )

    test_session = async_sessionmaker(
        bind=test_engine,
        expire_on_commit=False,
    )

    async def setup_database():
        async with test_engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)

    asyncio.run(setup_database())

    async def override_get_db():
        async with test_session() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as test_client:
        registration = test_client.post(
            "/api/v1/auth/register",
            json={
                "email": "first@example.com",
                "password": PASSWORD,
            },
        )

        assert registration.status_code == 201

        token = registration.json()["access_token"]

        test_client.headers.update(
            {"Authorization": f"Bearer {token}"}
        )

        yield test_client

    app.dependency_overrides.pop(get_db, None)
    asyncio.run(test_engine.dispose())


def register_second_user(client):
    response = client.post(
        "/api/v1/auth/register",
        json={
            "email": "second@example.com",
            "password": PASSWORD,
        },
    )

    assert response.status_code == 201
    return response.json()["access_token"]


def module_report():
    return AnalysisResponse(
        module="scamshield",
        status="COMPLETED",
        risk_level="REVIEW",
        indicators=["Urgent payment request"],
        explanation="The message contains warning signs.",
        limitations=["Rule-based analysis only."],
        recommended_actions=["Verify the sender independently."],
    ).model_dump(mode="json")


def aggregate_report():
    analyses = AggregatedAnalysisRequest(
        analyses=[
            AnalysisResponse(
                module="scamshield",
                status="COMPLETED",
                risk_level="SUSPICIOUS",
                indicators=["Urgent payment request"],
                explanation="Suspicious message.",
                limitations=["Rule-based analysis only."],
                recommended_actions=["Verify independently."],
            ),
            AnalysisResponse(
                module="webshield",
                status="COMPLETED",
                risk_level="REVIEW",
                indicators=["Unusual URL structure"],
                explanation="The URL needs review.",
                limitations=["No live lookup."],
                recommended_actions=["Avoid unverified links."],
            ),
        ]
    )

    return aggregate_analyses(analyses).model_dump(mode="json")


def save_module(client):
    return client.post(
        "/api/v1/history",
        json={
            "analysis_type": "scamshield",
            "report_data": module_report(),
        },
    )


def test_history_requires_authentication(history_client):
    history_client.headers.pop("Authorization")

    response = history_client.get("/api/v1/history")

    assert response.status_code == 401


def test_save_module_report(history_client):
    response = save_module(history_client)

    assert response.status_code == 201

    data = response.json()

    assert data["analysis_type"] == "scamshield"
    assert data["risk_level"] == "REVIEW"
    assert data["report_data"]["module"] == "scamshield"


def test_save_aggregate_report(history_client):
    response = history_client.post(
        "/api/v1/history",
        json={
            "analysis_type": "intelligence",
            "report_data": aggregate_report(),
        },
    )

    assert response.status_code == 201
    assert response.json()["analysis_type"] == "intelligence"


def test_reject_incomplete_module_report(history_client):
    report = module_report()
    report["status"] = "FAILED"

    response = history_client.post(
        "/api/v1/history",
        json={
            "analysis_type": "scamshield",
            "report_data": report,
        },
    )

    assert response.status_code == 422


def test_reject_mismatched_module(history_client):
    response = history_client.post(
        "/api/v1/history",
        json={
            "analysis_type": "webshield",
            "report_data": module_report(),
        },
    )

    assert response.status_code == 422


def test_list_history_with_pagination(history_client):
    for _ in range(3):
        response = save_module(history_client)
        assert response.status_code == 201

    response = history_client.get(
        "/api/v1/history",
        params={"limit": 2, "offset": 0},
    )

    assert response.status_code == 200
    assert response.json()["total"] == 3
    assert len(response.json()["items"]) == 2


def test_get_history_record(history_client):
    saved = save_module(history_client)
    record_id = saved.json()["id"]

    response = history_client.get(
        f"/api/v1/history/{record_id}"
    )

    assert response.status_code == 200
    assert response.json()["id"] == record_id


def test_delete_history_record(history_client):
    saved = save_module(history_client)
    record_id = saved.json()["id"]

    response = history_client.delete(
        f"/api/v1/history/{record_id}"
    )

    assert response.status_code == 200
    assert response.json()["deleted"] is True

    missing = history_client.get(
        f"/api/v1/history/{record_id}"
    )

    assert missing.status_code == 404


def test_missing_history_record_returns_404(history_client):
    response = history_client.get(
        "/api/v1/history/nonexistent-record"
    )

    assert response.status_code == 404


def test_user_cannot_read_another_users_history(history_client):
    saved = save_module(history_client)
    record_id = saved.json()["id"]

    second_token = register_second_user(history_client)

    history_client.headers.update(
        {"Authorization": f"Bearer {second_token}"}
    )

    response = history_client.get(
        f"/api/v1/history/{record_id}"
    )

    assert response.status_code == 404


def test_user_cannot_delete_another_users_history(history_client):
    saved = save_module(history_client)
    record_id = saved.json()["id"]

    second_token = register_second_user(history_client)

    history_client.headers.update(
        {"Authorization": f"Bearer {second_token}"}
    )

    response = history_client.delete(
        f"/api/v1/history/{record_id}"
    )

    assert response.status_code == 404


def test_users_only_see_their_own_history(history_client):
    first_report = save_module(history_client)
    assert first_report.status_code == 201

    first_token = history_client.headers["Authorization"]

    second_token = register_second_user(history_client)

    history_client.headers.update(
        {"Authorization": f"Bearer {second_token}"}
    )

    second_report = save_module(history_client)
    assert second_report.status_code == 201

    second_history = history_client.get("/api/v1/history")

    assert second_history.status_code == 200
    assert second_history.json()["total"] == 1
    assert (
        second_history.json()["items"][0]["id"]
        == second_report.json()["id"]
    )

    history_client.headers.update(
        {"Authorization": first_token}
    )

    first_history = history_client.get("/api/v1/history")

    assert first_history.status_code == 200
    assert first_history.json()["total"] == 1
    assert (
        first_history.json()["items"][0]["id"]
        == first_report.json()["id"]
    )


def test_save_database_failure_returns_500(
    history_client,
    monkeypatch,
):
    async def failing_commit(self):
        raise SQLAlchemyError("Simulated database failure")

    monkeypatch.setattr(
        AsyncSession,
        "commit",
        failing_commit,
    )

    response = save_module(history_client)

    assert response.status_code == 500
    assert response.json()["detail"] == (
        "Unable to save the analysis report."
    )


def test_delete_database_failure_rolls_back(
    history_client,
    monkeypatch,
):
    saved = save_module(history_client)

    assert saved.status_code == 201

    record_id = saved.json()["id"]

    async def failing_commit(self):
        raise SQLAlchemyError("Simulated database failure")

    monkeypatch.setattr(
        AsyncSession,
        "commit",
        failing_commit,
    )

    response = history_client.delete(
        f"/api/v1/history/{record_id}"
    )

    assert response.status_code == 500
    assert response.json()["detail"] == (
        "Unable to delete the history record."
    )

    existing = history_client.get(
        f"/api/v1/history/{record_id}"
    )

    assert existing.status_code == 200
    assert existing.json()["id"] == record_id