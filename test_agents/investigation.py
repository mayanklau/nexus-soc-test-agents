"""Test agent for the Investigation agent."""
from __future__ import annotations

from typing import Any
from uuid import uuid4

from harness.contracts import (
    DetectionOutput, InvestigationOutput, Severity, TriageOutput, Verdict,
)
from harness.metrics import ordered_overlap
from harness.runner import CaseResult
from test_agents.base import BaseTestAgent


def _alert_triage(mitre, priority="P1"):
    alert = DetectionOutput(
        alert_id=uuid4(), verdict=Verdict.MALICIOUS, severity=Severity.HIGH,
        confidence=0.9, rule_ids=["R-2"], mitre_techniques=mitre,
        explanation="seed",
    ).model_dump(mode="json")
    triage = TriageOutput(
        alert_id=uuid4(), priority=priority, severity=Severity.HIGH,
        next_agent="investigation", rationale="seed",
    ).model_dump(mode="json")
    return alert, triage


class InvestigationTestAgent(BaseTestAgent):
    agent_name = "investigation"
    output_model = InvestigationOutput

    @classmethod
    def builtin_scenarios(cls) -> list[dict[str, Any]]:
        a1, t1 = _alert_triage(["T1566.001", "T1204.002", "T1059.001"])
        a2, t2 = _alert_triage(["T1078", "T1021.002", "T1486"])
        a3, t3 = _alert_triage(["T1190"])
        return [
            {
                "case_id": "inv-phish-to-exec",
                "alert": a1, "triage": t1,
                "expected_chain": ["T1566.001", "T1204.002", "T1059.001"],
                "min_chain_overlap": 0.66,
                "min_confidence": 0.6,
                "label": "malicious",
            },
            {
                "case_id": "inv-creds-to-ransom",
                "alert": a2, "triage": t2,
                "expected_chain": ["T1078", "T1021.002", "T1486"],
                "min_chain_overlap": 0.66,
                "label": "malicious",
            },
            {
                "case_id": "inv-single-stage",
                "alert": a3, "triage": t3,
                "expected_chain": ["T1190"],
                "min_chain_overlap": 1.0,
                "label": "malicious",
            },
        ]

    async def run_case(self, sc: dict[str, Any]) -> CaseResult:
        case = self._new_case(sc["case_id"])
        payload = {
            "envelope": self._envelope().model_dump(mode="json"),
            "alert": sc["alert"], "triage": sc["triage"],
        }
        resp = await self.adapter.call(payload)
        case.latency_ms = resp.latency_ms
        if resp.status_code != 200:
            self._fail(case, f"HTTP {resp.status_code}"); return case
        model, errs = self._validate(resp.body)
        if errs:
            for e in errs: self._fail(case, e)
            return case
        assert isinstance(model, InvestigationOutput)

        overlap = ordered_overlap(sc["expected_chain"], model.attack_chain)
        case.details["chain_overlap"] = round(overlap, 3)
        if overlap < sc.get("min_chain_overlap", 0.5):
            self._fail(case, f"attack chain overlap {overlap:.2f} < {sc['min_chain_overlap']}")
        if "min_confidence" in sc and model.confidence < sc["min_confidence"]:
            self._fail(case, f"confidence {model.confidence} < {sc['min_confidence']}")
        if len(model.narrative) < 40:
            self._fail(case, "narrative too short to be useful")
        case.details["confusion_update"] = {"predicted": True, "actual": True}
        return case
