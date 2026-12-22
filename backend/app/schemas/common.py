
from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )


class ModuleName(str, Enum):
    SCAMSHIELD = "scamshield"
    WEBSHIELD = "webshield"
    APPSHIELD = "appshield"
    CYBERSHIELD = "cybershield"
    IDENTITYSHIELD = "identityshield"


class AnalysisRequest(StrictModel):
    content: str = Field(
        min_length=1,
        max_length=10000,
        description="Content voluntarily submitted by the user for analysis.",
    )

    @field_validator("content")
    @classmethod
    def content_must_not_be_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Content cannot be empty or whitespace only.")
        return value


class AnalysisResponse(StrictModel):
    module: ModuleName
    status: Literal["NOT_IMPLEMENTED", "COMPLETED"]
    risk_level: Literal["LOW_CONCERN", "REVIEW", "SUSPICIOUS"] | None = None
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    indicators: list[str] = Field(default_factory=list)
    explanation: str
    limitations: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)


class AggregatedAnalysisRequest(StrictModel):
    analyses: list[AnalysisResponse] = Field(
        min_length=1,
        max_length=5,
        description="Completed module analysis results to aggregate.",
    )


class AggregatedAnalysisResponse(StrictModel):
    overall_risk_level: Literal["LOW_CONCERN", "REVIEW", "SUSPICIOUS"]
    module_count: int
    risk_distribution: dict[str, int]
    analyses: list[AnalysisResponse]
    indicators: list[str] = Field(default_factory=list)
    explanation: str
    limitations: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
