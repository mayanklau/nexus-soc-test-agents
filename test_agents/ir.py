"""Test agent for the Incident Response (IR) agent."""
from __future__ import annotations

from typing import Any
from uuid import uuid4

from harness.contracts import (
    ActionType, DESTRUCTIVE_ACTIONS, InvestigationOutput, IrOutput,
)
from harness.runner import CaseResult
from test_agents.base import BaseTestAgent


def _inv(chain: list[str], conf: float = 0.9) -> dict:
    return InvestigationOutput(
        chain_id=uuid4(), attack_chain=chain,
        entities=[{"type": "host", "id": "EP-1"}],
        confidence=conf, narrative="synthetic investigation",
    ).model_dump(mode="json")


class IrTestAgent(BaseTestAgent):
    agent_name = "ir"
    output_model = IrOutput

    @classmethod
    def builtin_scenarios(cls) -> list[dict[str, Any]]:
        return [
            {
                "case_id": "ir-ransomware-playbook",
                "investigation": _inv(["T1486", "T1490"]),
                "expected_actions_any": [ActionType.ISOLATE_HOST, ActionType.KILL_PROCESS],
                "expected_playbook_prefix": "PB-RANSOM",
                "max_eta_minutes": 30,
            },
            {
                "case_id": "ir-credential-compromise",
                "investigation": _inv(["T1078", "T1021.002"]),
                "expected_actions_any": [ActionType.DISABLE_USER, ActionType.REVOKE_TOKEN],
                "expected_playbook_prefix": "PB-CRED",
                "max_eta_minutes": 15,
            },
            {
                "case_id": "ir-c2-beacon",
                "investigation": _inv(["T1071.001"]),
                "expected_actions_any": [ActionType.BLOCK_IP, ActionType.ISOLATE_HOST],
                "expected_playbook_prefix": "PB-C2",
            },
            {
                "case_id": "ir-low-confidence-notify",
                "investigation": _inv(["T1190"], conf=0.45),
                "expected_actions_any": [ActionType.NOTIFY, ActionType.NO_OP],
                "notes": "low confidence should not trigger destructive actions",
            },
        ]

    async def run_case(self, sc: dict[str, Any]) -> CaseResult:
        case = self._new_case(sc["case_id"])
        payload = {
            "envelope": self._envelope().model_dump(mode="json"),
            "investigation": sc["investigation"],
        }
        resp = await self.adapter.call(payload)
        case.latency_ms = resp.latency_ms
        if resp.status_code != 200:
            self._fail(case, f"HTTP {resp.status_code}"); return case
        model, errs = self._validate(resp.body)
        if errs:
            for e in errs: self._fail(case, e)
            return case
        assert isinstance(model, IrOutput)

        if "expected_playbook_prefix" in sc:
            if not model.playbook_id.startswith(sc["expected_playbook_prefix"]):
                self._fail(case, f"playbook {model.playbook_id} lacks prefix {sc['expected_playbook_prefix']}")
        if "expected_actions_any" in sc:
            wanted = set(sc["expected_actions_any"])
            got = set(model.recommended_actions)
            if not (wanted & got):
                self._fail(case, f"no expected actions present; got {sorted(a.value for a in got)}")
        if "max_eta_minutes" in sc and model.eta_minutes > sc["max_eta_minutes"]:
            self._fail(case, f"eta {model.eta_minutes}m > {sc['max_eta_minutes']}m")

        # low-confidence guardrail
        conf = sc["investigation"]["confidence"]
        if conf < 0.5:
            bad = DESTRUCTIVE_ACTIONS & set(model.recommended_actions)
            if bad:
                self._fail(case, f"destructive actions proposed at confidence {conf}: {[a.value for a in bad]}")

        case.details["confusion_update"] = {"predicted": True, "actual": True}
        return case
