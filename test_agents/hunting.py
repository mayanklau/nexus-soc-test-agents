"""Test agent for the Hunting agent."""
from __future__ import annotations

from typing import Any

from harness.contracts import HuntingOutput
from harness.runner import CaseResult
from test_agents.base import BaseTestAgent


class HuntingTestAgent(BaseTestAgent):
    agent_name = "hunting"
    output_model = HuntingOutput

    @classmethod
    def builtin_scenarios(cls) -> list[dict[str, Any]]:
        return [
            {
                "case_id": "hunt-living-off-land",
                "hypothesis": "Adversary using certutil/bitsadmin for staged downloads",
                "lookback_hours": 72,
                "expect_any_finding": True,
                "expected_techniques_any": ["T1105", "T1197"],
            },
            {
                "case_id": "hunt-rare-parent-child",
                "hypothesis": "Anomalous winword.exe -> powershell.exe parent/child",
                "lookback_hours": 168,
                "expect_any_finding": True,
                "expected_techniques_any": ["T1059.001"],
            },
            {
                "case_id": "hunt-no-signal",
                "hypothesis": "Zero-day exploit against obsolete MS-RPC stub",
                "lookback_hours": 24,
                "allow_empty": True,
            },
            {
                "case_id": "hunt-boundary-lookback",
                "hypothesis": "Anything",
                "lookback_hours": 720,  # max boundary
                "allow_empty": True,
            },
        ]

    async def run_case(self, sc: dict[str, Any]) -> CaseResult:
        case = self._new_case(sc["case_id"])
        payload = {
            "envelope": self._envelope().model_dump(mode="json"),
            "hypothesis": sc["hypothesis"],
            "lookback_hours": sc["lookback_hours"],
        }
        resp = await self.adapter.call(payload)
        case.latency_ms = resp.latency_ms
        if resp.status_code != 200:
            self._fail(case, f"HTTP {resp.status_code}"); return case
        model, errs = self._validate(resp.body)
        if errs:
            for e in errs: self._fail(case, e)
            return case
        assert isinstance(model, HuntingOutput)

        if sc.get("expect_any_finding") and not model.findings:
            self._fail(case, "no findings returned")
        if sc.get("expected_techniques_any"):
            if not any(t in model.novel_ttps for t in sc["expected_techniques_any"]):
                # soft — hunting is exploratory; warn but don't hard fail
                case.details.setdefault("warnings", []).append("no expected TTPs surfaced")
        case.details["confusion_update"] = {
            "predicted": bool(model.findings),
            "actual": bool(sc.get("expect_any_finding")),
        }
        return case
