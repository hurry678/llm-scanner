"""Pydantic models for the Web API layer."""

from datetime import datetime

from pydantic import BaseModel, Field

from llm_scanner.core.models import ScanStatus


class ScanRequest(BaseModel):
    """Request to start a new scan."""
    target: dict = Field(description="ScanTarget as dict")
    config: dict = Field(default_factory=dict, description="ScanConfig as dict")


class ScanStatusResponse(BaseModel):
    """Scan status response."""
    scan_id: str
    status: ScanStatus
    target_name: str
    model: str
    progress_completed: int = 0
    progress_total: int = 0
    risk_score: float | None = None
    created_at: datetime = Field(default_factory=datetime.now)
    duration_seconds: float | None = None
    error: str | None = None


class ScanListResponse(BaseModel):
    """List of scan summaries."""
    scans: list[ScanStatusResponse]
    total: int


class AttackInfo(BaseModel):
    """Information about an attack module."""
    name: str
    display_name: str
    category: str
    description: str
    version: str
    payload_count: int
