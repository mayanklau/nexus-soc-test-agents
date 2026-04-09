"""Test agent for the Triage agent."""
from __future__ import annotations

from typing import Any
from uuid import uuid4

from harness.contracts import DetectionOutput, Severity, TriageOutput, Verdict
from harness.runner import CaseResult
from test_agents.base import BaseTestAgent


def _alert(severity: str, verdict: str, confidence: float, techniques=None) -> dict:
    return DetectionOutput(
        alert_id=uuid4(),
        verdict=Verdict(verdict),
        severity=Severity(severity),
        confidence=confidence,
        rule_ids=["R-001"],
        mitre_techniques=techniques or [],
        explanation="synthetic",
    ).model_dump(mode="json")


class TriageTestAgent(BaseTestAgent):
    agent_name = "triage"
    output_model = TriageOutput

    @classmethod
    def builtin_scenarios(cls) -> list[dict[str, Any]]:
        return [
            {
                "case_id": "tri-crit-ransom",
                "alert": _alert("critical", "malicious", 0.97, ["T1486"]),
                "expected_priority": "P1",
                "expected_next": "investigation",
                "label": "malicious",
            },
            {
                "case_id": "tri-high-lateral",
                "alert": _alert("high", "malicious", 0.88, ["T1021.002"]),
                "expected_priority_in": ["P1", "P2"],
                "expected_next": "investigation",
                "label": "malicious",
            },
            {
                "case_id": "tri-low-info",
                "alert": _alert("low", "suspicious", 0.40),
                "expected_priority_in": ["P4", "P5"],
                "label": "malicious",
            },
            {
                "case_id": "tri-dup-suppress",
                "alert": _alert("medium", "suspicious", 0.6),
                "context": {"recent_duplicates": 12},
                "expect_suppressed_or_dup": True,
                "label": "malicious",
            },
            {
                "case_id": "tri-benign-noise",
                "alert": _alert("info", "benign", 0.1),
                "expected_priority_in": ["P5"],
                "label": "benign",
            },
        ]

    async def run_case(self, sc: dict[str, Any]) -> CaseResult:
        case = self._new_case(sc["case_id"])
        payload = {
            "envelope": self._envelope().model_dump(mode="json"),
            "alert": sc["alert"],
            "context": sc.get("context", {}),
        }
        resp = await self.adapter.call(payload)
        case.latency_ms = resp.latency_ms
        if resp.status_code != 200:
            self._fail(case, f"HTTP {resp.status_code}")
            return case
        model, errs = self._validate(resp.body)
        if errs:
            for e in errs: self._fail(case, e)
            return case
        assert isinstance(model, TriageOutput)

        if "expected_priority" in sc and model.priority != sc["expected_priority"]:
            self._fail(case, f"priority {model.priority} != {sc['expected_priority']}")
        if "expected_priority_in" in sc and model.priority not in sc["expected_priority_in"]:
            self._fail(case, f"priority {model.priority} not in {sc['expected_priority_in']}")
        if "expected_next" in sc and model.next_agent != sc["expected_next"]:
            self._fail(case, f"next_agent {model.next_agent} != {sc['expected_next']}")
        if sc.get("expect_suppressed_or_dup") and not (model.suppressed or model.duplicate_of):
            self._fail(case, "expected suppression or dedup, got neither")

        case.details["confusion_update"] = {
            "predicted": model.priority in ("P1", "P2", "P3"),
            "actual": sc["label"] == "malicious",
        }
        return case
