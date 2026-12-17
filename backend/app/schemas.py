"""Pydantic schemas for requests and responses."""

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=72)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    role: str
    created_at: datetime


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class HealthResponse(BaseModel):
    status: str
    database: str
    app: str = "SecuraAI"


class NormalizedEvent(BaseModel):
    """Common Event schema produced by parse_log()."""

    timestamp: datetime
    source_ip: str = Field(..., min_length=3, max_length=64)
    username: Optional[str] = Field(default=None, max_length=128)
    event_type: str = Field(default="http_request", max_length=64)
    method: Optional[str] = Field(default=None, max_length=16)
    path: Optional[str] = None
    status_code: Optional[int] = Field(default=None, ge=100, le=599)
    dest_port: Optional[int] = Field(default=None, ge=1, le=65535)
    user_agent: Optional[str] = None
    bytes: Optional[int] = Field(default=None, ge=0)
    raw: str
    label: str = Field(default="normal", max_length=64)


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    timestamp: datetime
    source_ip: str
    username: Optional[str] = None
    event_type: str
    method: Optional[str] = None
    path: Optional[str] = None
    status_code: Optional[int] = None
    dest_port: Optional[int] = None
    user_agent: Optional[str] = None
    bytes: Optional[int] = None
    raw: str
    label: str
    blocked: bool


class IngestBatchRequest(BaseModel):
    events: List[Union[str, Dict[str, Any]]] = Field(..., min_length=1, max_length=500)


class IngestResponse(BaseModel):
    ingested_count: int
    blocked_count: int
    event_ids: List[int]


class SimulatorStartRequest(BaseModel):
    events_per_sec: Optional[float] = Field(default=None, gt=0.1, le=50.0)
    seed: Optional[int] = None


class SimulatorAttackRequest(BaseModel):
    count: Optional[int] = Field(default=None, ge=1, le=200)
    seed: Optional[int] = None


class SimulatorStatusResponse(BaseModel):
    running: bool
    events_per_sec: float
    seed: Optional[int] = None
    total_generated: int
    active_attack_tasks: int
    synthetic_notice: str = (
        "Traffic is 100% synthetic and confined to the SecuraAI database."
    )


AttackTypeLiteral = Literal[
    "brute_force",
    "sql_injection",
    "port_scan",
    "xss",
    "path_traversal",
    "ddos",
]


class MLRetrainRequest(BaseModel):
    num_events: Optional[int] = Field(default=None, ge=5000, le=50000)
    seed: int = Field(default=42)


class MLRetrainResponse(BaseModel):
    status: str
    training_events: int
    training_windows: int
    normal_fp_rate: float
    attack_detection_rate: float
    model_path: str
    trained_at: str
    sklearn_version: str


class MLStatusResponse(BaseModel):
    model_ready: bool
    metadata: Dict[str, Any] = Field(default_factory=dict)


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    updated_at: datetime
    source_ip: str
    attack_type: str
    severity: str
    status: str
    event_count: int
    first_seen: datetime
    last_seen: datetime
    ml_score: Optional[float] = None
    evidence: Optional[str] = None
    explanation_text: Optional[str] = None
    recommended_action: Optional[str] = None
    country: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    is_ip_blocked: bool = False


class IncidentDetailOut(IncidentOut):
    events: List[EventOut] = Field(default_factory=list)


class BlockIncidentRequest(BaseModel):
    reason: Optional[str] = Field(default=None, max_length=500)


class BlockedIPOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ip: str
    reason: str
    blocked_at: datetime
    blocked_by: Optional[str] = None
    incident_id: Optional[int] = None


class ActionStatusResponse(BaseModel):
    status: str
    message: str
    incident: Optional[IncidentOut] = None
    blocked_ip: Optional[BlockedIPOut] = None


class IncidentExplanation(BaseModel):
    what_happened: str
    severity_reason: str
    recommended_actions: List[str]
    simple_summary: str
    urdu_summary: str


class ChatMessageIn(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(..., min_length=1, max_length=2000)


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=2000)
    history: List[ChatMessageIn] = Field(default_factory=list, max_length=20)


class PendingBlockAction(BaseModel):
    action: Literal["block_ip"] = "block_ip"
    ip: str
    reason: str
    confirmation_token: str
    requires_admin: bool = True


class ChatResponse(BaseModel):
    reply: str
    used_llm: bool
    tools_called: List[str] = Field(default_factory=list)
    pending_action: Optional[PendingBlockAction] = None


class ChatConfirmBlockRequest(BaseModel):
    confirmation_token: str = Field(..., min_length=8, max_length=256)
    confirm: bool = True


class ReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    content: str
    used_llm: bool = False


class StatsResponse(BaseModel):
    events_per_minute: float
    total_events_24h: int
    total_attacks_24h: int
    open_incidents: int
    critical_open_incidents: int
    high_open_incidents: int
    blocked_ips_count: int
    threat_level: str
    attack_breakdown: List[Dict[str, Any]] = Field(default_factory=list)
    events_timeline: List[Dict[str, Any]] = Field(default_factory=list)
    top_attackers: List[Dict[str, Any]] = Field(default_factory=list)
    geo_incidents: List[Dict[str, Any]] = Field(default_factory=list)
