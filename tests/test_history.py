
import asyncio

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from backend.app.database import Base, get_db
from backend.app.intelligence.engine import aggregate_analyses
from backend.app.main import app
from backend.app.schemas.common import (
    AggregatedAnalysisRequest,
    AnalysisResponse,
)

client = TestClient(app)


@pytest.fixture
def history_client(tmp_path):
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
        yield test_client

    app.dependency_overrides.pop(get_db, None)
    asyncio.run(test_engine.dispose())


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


def test_save_module_report(history_client):
    response = history_client.post(
        "/api/v1/history",
        json={
            "analysis_type": "scamshield",
            "report_data": module_report(),
        },
    )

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
        response = history_client.post(
            "/api/v1/history",
            json={
                "analysis_type": "scamshield",
                "report_data": module_report(),
            },
        )
        assert response.status_code == 201

    response = history_client.get(
        "/api/v1/history",
        params={"limit": 2, "offset": 0},
    )

    assert response.status_code == 200
    assert response.json()["total"] == 3
    assert len(response.json()["items"]) == 2


def test_get_history_record(history_client):
    saved = history_client.post(
        "/api/v1/history",
        json={
            "analysis_type": "scamshield",
            "report_data": module_report(),
        },
    )

    record_id = saved.json()["id"]

    response = history_client.get(
        f"/api/v1/history/{record_id}"
    )

    assert response.status_code == 200
    assert response.json()["id"] == record_id


def test_delete_history_record(history_client):
    saved = history_client.post(
        "/api/v1/history",
        json={
            "analysis_type": "scamshield",
            "report_data": module_report(),
        },
    )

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


def test_save_database_failure_returns_500(
    history_client,
    monkeypatch,
):
    async def failing_commit(self):
        raise SQLAlchemyError("Simulated database failure")

    monkeypatch.setattr(AsyncSession, "commit", failing_commit)

    response = history_client.post(
        "/api/v1/history",
        json={
            "analysis_type": "scamshield",
            "report_data": module_report(),
        },
    )

    assert response.status_code == 500
    assert response.json()["detail"] == (
        "Unable to save the analysis report."
    )


def test_delete_database_failure_rolls_back(
    history_client,
    monkeypatch,
):
    saved = history_client.post(
        "/api/v1/history",
        json={
            "analysis_type": "scamshield",
            "report_data": module_report(),
        },
    )

    assert saved.status_code == 201
    record_id = saved.json()["id"]

    async def failing_commit(self):
        raise SQLAlchemyError("Simulated database failure")

    monkeypatch.setattr(AsyncSession, "commit", failing_commit)

    response = history_client.delete(
        f"/api/v1/history/{record_id}"
    )

    assert response.status_code == 500
    assert response.json()["detail"] == (
        "Unable to delete the history record."
    )

    # The failed deletion should have been rolled back.
    existing = history_client.get(
        f"/api/v1/history/{record_id}"
    )

    assert existing.status_code == 200
    assert existing.json()["id"] == record_id
