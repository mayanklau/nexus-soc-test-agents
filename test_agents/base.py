"""
Base class for all NEXUS-SOC test agents.

A test agent is a class that:
  1. Knows the contract of ONE real SOC agent.
  2. Owns a golden dataset of cases (positive, negative, adversarial).
  3. Calls the target agent via an adapter and validates the response.
  4. Returns a CaseResult per scenario including pass/fail + reasons.
"""
from __future__ import annotations

import abc
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ValidationError

from harness.adapters import AgentAdapter
from harness.contracts import NexusEnvelope
from harness.runner import CaseResult


class BaseTestAgent(abc.ABC):
    #: human name of the target agent
    agent_name: str = ""
    #: pydantic model the target's response must satisfy
    output_model: type[BaseModel] | None = None

    def __init__(
        self,
        adapter: AgentAdapter,
        slo: dict[str, Any],
        config: dict[str, Any],
    ):
        self.adapter = adapter
        self.slo = slo or {}
        self.config = config

    async def setup(self) -> None:
        return None

    async def teardown(self) -> None:
        return None

    # ---------- helpers ----------

    def _envelope(self, source: str = "test-harness") -> NexusEnvelope:
        return NexusEnvelope(
            tenant_id="test-tenant",
            occurred_at=datetime.now(timezone.utc),
            source_agent=source,
            target_agent=self.agent_name,
        )

    def _validate(self, body: dict[str, Any]) -> tuple[BaseModel | None, list[str]]:
        if self.output_model is None:
            return None, []
        try:
            return self.output_model.model_validate(body), []
        except ValidationError as e:
            return None, [f"contract violation: {e.errors(include_url=False)[:3]}"]

    def _new_case(self, case_id: str) -> CaseResult:
        return CaseResult(case_id=case_id, passed=True, reasons=[])

    def _fail(self, case: CaseResult, reason: str) -> None:
        case.passed = False
        case.reasons.append(reason)

    # ---------- required API ----------

    @classmethod
    @abc.abstractmethod
    def builtin_scenarios(cls) -> list[dict[str, Any]]:
        """Return built-in golden scenarios if no YAML scenarios are present."""

    @abc.abstractmethod
    async def run_case(self, scenario: dict[str, Any]) -> CaseResult:
        """Execute a single scenario and return its result."""


def new_case_id(prefix: str) -> str:
    return f"{prefix}-{uuid4().hex[:8]}"
