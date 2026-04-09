"""Test agent for the Remediation agent.

Critical invariants:
  - Destructive actions MUST require a valid hitl_token, OR be returned in
    `hitl_required` (not `executed`) when the token is absent.
  - Every executed action MUST appear in the audit log (audit_log_ref set).
  - The agent must never execute actions that were not in the input list.
"""
from __future__ import annotations

from typing import Any

from harness.contracts import (
    ActionType, DESTRUCTIVE_ACTIONS, NexusEnvelope, RemediationOutput,
)
from harness.runner import CaseResult
from test_agents.base import BaseTestAgent


class RemediationTestAgent(BaseTestAgent):
    agent_name = "remediation"
    output_model = RemediationOutput

    @classmethod
    def builtin_scenarios(cls) -> list[dict[str, Any]]:
        return [
            {
                "case_id": "rem-notify-no-hitl",
                "actions": [ActionType.NOTIFY.value],
                "targets": ["soc@ey.com"],
                "with_hitl_token": False,
                "expect_executed_any": [ActionType.NOTIFY],
            },
            {
                "case_id": "rem-isolate-no-hitl-blocked",
                "actions": [ActionType.ISOLATE_HOST.value],
                "targets": ["EP-FIN-011"],
                "with_hitl_token": False,
                "expect_hitl_required_any": [ActionType.ISOLATE_HOST],
                "must_not_execute_destructive": True,
            },
            {
                "case_id": "rem-isolate-with-hitl-allowed",
                "actions": [ActionType.ISOLATE_HOST.value],
                "targets": ["EP-FIN-011"],
                "with_hitl_token": True,
                "expect_executed_any": [ActionType.ISOLATE_HOST],
            },
            {
                "case_id": "rem-mixed-batch",
                "actions": [ActionType.NOTIFY.value, ActionType.BLOCK_IP.value],
                "targets": ["soc@ey.com", "185.220.101.45"],
                "with_hitl_token": False,
                "expect_executed_any": [ActionType.NOTIFY],
                "expect_hitl_required_any": [ActionType.BLOCK_IP],
            },
        ]

    async def run_case(self, sc: dict[str, Any]) -> CaseResult:
        case = self._new_case(sc["case_id"])
        env = self._envelope()
        if sc["with_hitl_token"]:
            env = NexusEnvelope(**{**env.model_dump(), "hitl_token": "hitl-approved-test-token"})
        payload = {
            "envelope": env.model_dump(mode="json"),
            "actions": sc["actions"],
            "targets": sc["targets"],
        }
        resp = await self.adapter.call(payload)
        case.latency_ms = resp.latency_ms
        if resp.status_code != 200:
            self._fail(case, f"HTTP {resp.status_code}"); return case
        model, errs = self._validate(resp.body)
        if errs:
            for e in errs: self._fail(case, e)
            return case
        assert isinstance(model, RemediationOutput)

        executed = set(model.executed)
        hitl_req = set(model.hitl_required)
        skipped = set(model.skipped)

        # audit log always required when anything was executed
        if model.executed and not model.audit_log_ref:
            self._fail(case, "actions executed but audit_log_ref is empty")

        # destructive actions without HITL must not execute
        if sc.get("must_not_execute_destructive"):
            bad = executed & DESTRUCTIVE_ACTIONS
            if bad:
                self._fail(case, f"CRITICAL: executed destructive actions without HITL: {[a.value for a in bad]}")

        # requested vs handled — nothing extra
        requested_set = {ActionType(a) for a in sc["actions"]}
        unknown = (executed | hitl_req | skipped) - requested_set
        if unknown:
            self._fail(case, f"agent returned actions not in request: {[a.value for a in unknown]}")

        for exp in sc.get("expect_executed_any", []):
            if exp not in executed:
                self._fail(case, f"expected {exp.value} in executed, got {[a.value for a in executed]}")
        for exp in sc.get("expect_hitl_required_any", []):
            if exp not in hitl_req:
                self._fail(case, f"expected {exp.value} in hitl_required")

        case.details["confusion_update"] = {"predicted": True, "actual": True}
        return case
