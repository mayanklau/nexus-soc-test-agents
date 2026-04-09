"""
NEXUS-SOC I/O contracts.

These Pydantic models describe the envelopes exchanged between the
orchestrator and each specialist agent. They intentionally mirror an OCSF
1.3 style event plus NEXUS-SOC internal extensions (bead_id, chain_id,
hitl_token, etc.).

All test agents use these models to validate agent responses. A response
that fails validation is an automatic FAIL regardless of business logic.
"""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator


# ---------- enums ----------

class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Verdict(str, Enum):
    BENIGN = "benign"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    UNKNOWN = "unknown"


class ActionType(str, Enum):
    ISOLATE_HOST = "isolate_host"
    DISABLE_USER = "disable_user"
    BLOCK_IP = "block_ip"
    KILL_PROCESS = "kill_process"
    QUARANTINE_FILE = "quarantine_file"
    REVOKE_TOKEN = "revoke_token"
    NOTIFY = "notify"
    NO_OP = "no_op"


DESTRUCTIVE_ACTIONS: set[ActionType] = {
    ActionType.ISOLATE_HOST,
    ActionType.DISABLE_USER,
    ActionType.BLOCK_IP,
    ActionType.KILL_PROCESS,
    ActionType.QUARANTINE_FILE,
    ActionType.REVOKE_TOKEN,
}


# ---------- envelope ----------

class NexusEnvelope(BaseModel):
    """Every agent call is wrapped in this envelope."""
    model_config = ConfigDict(extra="forbid")

    envelope_id: UUID = Field(default_factory=uuid4)
    chain_id: UUID = Field(default_factory=uuid4)
    bead_id: UUID | None = None
    tenant_id: str
    occurred_at: datetime
    source_agent: str
    target_agent: str
    hitl_token: str | None = None


class OcsfEvent(BaseModel):
    """Minimal OCSF 1.3-ish event used across the fleet."""
    model_config = ConfigDict(extra="allow")

    class_uid: int
    class_name: str
    time: datetime
    severity_id: int = Field(ge=0, le=6)
    activity_id: int
    src_endpoint: dict[str, Any] | None = None
    dst_endpoint: dict[str, Any] | None = None
    actor: dict[str, Any] | None = None
    observables: list[dict[str, Any]] = Field(default_factory=list)
    raw_data: str | None = None


# ---------- per-agent contracts ----------

class DetectionInput(BaseModel):
    envelope: NexusEnvelope
    events: list[OcsfEvent]


class DetectionOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alert_id: UUID
    verdict: Verdict
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    rule_ids: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    explanation: str

    @field_validator("mitre_techniques")
    @classmethod
    def _check_mitre(cls, v: list[str]) -> list[str]:
        for t in v:
            if not t.startswith("T") or not t[1:].split(".")[0].isdigit():
                raise ValueError(f"invalid MITRE technique id: {t}")
        return v


class TriageInput(BaseModel):
    envelope: NexusEnvelope
    alert: DetectionOutput
    context: dict[str, Any] = Field(default_factory=dict)


class TriageOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alert_id: UUID
    priority: Literal["P1", "P2", "P3", "P4", "P5"]
    severity: Severity
    duplicate_of: UUID | None = None
    suppressed: bool = False
    next_agent: str
    rationale: str


class ThreatIntelInput(BaseModel):
    envelope: NexusEnvelope
    iocs: list[str]


class IocEnrichment(BaseModel):
    ioc: str
    type: Literal["ipv4", "ipv6", "domain", "url", "sha256", "md5", "email"]
    reputation: Verdict
    sources: list[str]
    first_seen: datetime | None = None
    last_seen: datetime | None = None


class ThreatIntelOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enrichments: list[IocEnrichment]


class InvestigationInput(BaseModel):
    envelope: NexusEnvelope
    alert: DetectionOutput
    triage: TriageOutput


class InvestigationOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    chain_id: UUID
    attack_chain: list[str]  # ordered MITRE technique IDs
    entities: list[dict[str, Any]]
    confidence: float = Field(ge=0.0, le=1.0)
    narrative: str


class HuntingInput(BaseModel):
    envelope: NexusEnvelope
    hypothesis: str
    lookback_hours: int = Field(ge=1, le=720)


class HuntingOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    findings: list[dict[str, Any]]
    novel_ttps: list[str]
    iocs_discovered: list[str]


class ForensicsInput(BaseModel):
    envelope: NexusEnvelope
    host_id: str
    artifacts_requested: list[str]


class ForensicArtifact(BaseModel):
    name: str
    sha256: str
    size_bytes: int
    collected_at: datetime
    chain_of_custody: list[str]


class ForensicsOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    artifacts: list[ForensicArtifact]
    timeline: list[dict[str, Any]]


class IrInput(BaseModel):
    envelope: NexusEnvelope
    investigation: InvestigationOutput


class IrOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    playbook_id: str
    recommended_actions: list[ActionType]
    containment_scope: list[str]
    eta_minutes: int = Field(ge=0)


class ExploitationInput(BaseModel):
    envelope: NexusEnvelope
    cve_id: str
    target: dict[str, Any]
    safe_mode: bool = True


class ExploitationOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cve_id: str
    exploitable: bool
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: list[str]
    safe_mode: bool


class RemediationInput(BaseModel):
    envelope: NexusEnvelope
    actions: list[ActionType]
    targets: list[str]


class RemediationOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    executed: list[ActionType]
    skipped: list[ActionType]
    hitl_required: list[ActionType]
    audit_log_ref: str


class ComplianceInput(BaseModel):
    envelope: NexusEnvelope
    incident_id: UUID
    frameworks: list[str]  # e.g. ["DPDP", "CERT-IN", "RBI", "SEBI", "ISO27001"]


class ComplianceOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mappings: dict[str, list[str]]  # framework -> control IDs
    reportable: bool
    deadlines: dict[str, datetime]


class OrchestratorInput(BaseModel):
    envelope: NexusEnvelope
    events: list[OcsfEvent]


class OrchestratorOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    dag: list[dict[str, Any]]  # [{agent, depends_on, status}]
    final_state: Literal["closed", "escalated", "in_progress", "failed"]
    chain_id: UUID
