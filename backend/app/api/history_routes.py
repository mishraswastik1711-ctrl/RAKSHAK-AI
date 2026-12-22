
from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ValidationError
from sqlalchemy import desc, func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.database import AnalysisRecord, get_db
from backend.app.schemas.common import (
    AnalysisResponse,
    AggregatedAnalysisResponse,
)

history_router = APIRouter(prefix="/history", tags=["Analysis History"])


class HistoryCreateRequest(BaseModel):
    analysis_type: Literal[
        "scamshield",
        "webshield",
        "appshield",
        "cybershield",
        "identityshield",
        "intelligence",
    ]
    report_data: dict[str, Any]


class HistoryRecordResponse(BaseModel):
    id: str
    analysis_type: str
    risk_level: str
    explanation: str
    indicators: list[str]
    recommendations: list[str]
    limitations: list[str]
    report_data: dict[str, Any]
    created_at: datetime


class HistoryListResponse(BaseModel):
    total: int
    items: list[HistoryRecordResponse]


def record_to_response(record: AnalysisRecord) -> HistoryRecordResponse:
    return HistoryRecordResponse(
        id=record.id,
        analysis_type=record.analysis_type,
        risk_level=record.risk_level,
        explanation=record.explanation,
        indicators=record.indicators or [],
        recommendations=record.recommendations or [],
        limitations=record.limitations or [],
        report_data=record.report_data,
        created_at=record.created_at,
    )


@history_router.post(
    "",
    response_model=HistoryRecordResponse,
    status_code=201,
)
async def save_analysis(
    request: HistoryCreateRequest,
    db: AsyncSession = Depends(get_db),
):
    try:
        if request.analysis_type == "intelligence":
            report = AggregatedAnalysisResponse.model_validate(
                request.report_data
            )
            risk_level = report.overall_risk_level

        else:
            report = AnalysisResponse.model_validate(
                request.report_data
            )

            if report.status != "COMPLETED":
                raise ValueError(
                    "Only completed analyses can be saved."
                )

            if report.module.value != request.analysis_type:
                raise ValueError(
                    "analysis_type does not match the report module."
                )

            if report.risk_level is None:
                raise ValueError(
                    "The report must contain a risk level."
                )

            risk_level = report.risk_level

        # Persist only validated report fields.
        safe_report = report.model_dump(mode="json")

    except ValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail="Invalid report data.",
        ) from exc

    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc

    record = AnalysisRecord(
        analysis_type=request.analysis_type,
        risk_level=risk_level,
        explanation=safe_report["explanation"],
        indicators=safe_report.get("indicators", []),
        recommendations=safe_report.get("recommended_actions", []),
        limitations=safe_report.get("limitations", []),
        report_data=safe_report,
    )

    try:
        db.add(record)
        await db.commit()
        await db.refresh(record)

    except SQLAlchemyError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Unable to save the analysis report.",
        ) from exc

    return record_to_response(record)


@history_router.get(
    "",
    response_model=HistoryListResponse,
)
async def list_history(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
):
    total = await db.scalar(
        select(func.count()).select_from(AnalysisRecord)
    )

    result = await db.scalars(
        select(AnalysisRecord)
        .order_by(desc(AnalysisRecord.created_at))
        .offset(offset)
        .limit(limit)
    )

    return HistoryListResponse(
        total=total or 0,
        items=[
            record_to_response(item)
            for item in result.all()
        ],
    )


@history_router.get(
    "/{record_id}",
    response_model=HistoryRecordResponse,
)
async def get_history_record(
    record_id: str,
    db: AsyncSession = Depends(get_db),
):
    record = await db.get(AnalysisRecord, record_id)

    if record is None:
        raise HTTPException(
            status_code=404,
            detail="History record not found.",
        )

    return record_to_response(record)


@history_router.delete("/{record_id}")
async def delete_history_record(
    record_id: str,
    db: AsyncSession = Depends(get_db),
):
    record = await db.get(AnalysisRecord, record_id)

    if record is None:
        raise HTTPException(
            status_code=404,
            detail="History record not found.",
        )

    try:
        await db.delete(record)
        await db.commit()

    except SQLAlchemyError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Unable to delete the history record.",
        ) from exc

    return {
        "deleted": True,
        "id": record_id,
    }
