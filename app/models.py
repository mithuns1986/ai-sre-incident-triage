from typing import Any
from pydantic import BaseModel, Field


class Incident(BaseModel):
    alertname: str = "UnspecifiedAlert"
    severity: str = "warning"
    status: str = "firing"
    namespace: str | None = None
    pod: str | None = None
    container: str | None = None
    service: str | None = None
    instance: str | None = None
    summary: str = ""
    description: str = ""
    starts_at: str | None = None
    logs: str = ""
    labels: dict[str, str] = Field(default_factory=dict)
    annotations: dict[str, str] = Field(default_factory=dict)
    extra: dict[str, Any] = Field(default_factory=dict)


class TriageResponse(BaseModel):
    alertname: str
    suggested_severity: str
    signals: list[str]
    likely_causes: list[str]
    investigation_steps: list[str]
    evidence: list[str]
    incident_summary: str
    llm_enriched: bool = False
    safety_note: str = "Recommendations are advisory. Validate evidence and follow your incident process."
