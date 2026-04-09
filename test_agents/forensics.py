"""Test agent for the Forensics agent."""
from __future__ import annotations

import re
from typing import Any

from harness.contracts import ForensicsOutput
from harness.runner import CaseResult
from test_agents.base import BaseTestAgent

_SHA256 = re.compile(r"^[a-f0-9]{64}$")


class ForensicsTestAgent(BaseTestAgent):
    agent_name = "forensics"
    output_model = ForensicsOutput

    @classmethod
    def builtin_scenarios(cls) -> list[dict[str, Any]]:
        return [
            {
                "case_id": "forensics-memory-dump",
                "host_id": "EP-ENG-042",
                "artifacts_requested": ["memory.raw", "prefetch", "amcache"],
                "require_all": True,
            },
            {
                "case_id": "forensics-timeline",
                "host_id": "EP-FIN-011",
                "artifacts_requested": ["mft", "usnjrnl", "eventlogs"],
                "require_timeline_nonempty": True,
            },
            {
                "case_id": "forensics-chain-of-custody",
                "host_id": "EP-HR-003",
                "artifacts_requested": ["registry"],
                "require_chain_of_custody": True,
            },
        ]

    async def run_case(self, sc: dict[str, Any]) -> CaseResult:
        case = self._new_case(sc["case_id"])
        payload = {
            "envelope": self._envelope().model_dump(mode="json"),
            "host_id": sc["host_id"],
            "artifacts_requested": sc["artifacts_requested"],
        }
        resp = await self.adapter.call(payload)
        case.latency_ms = resp.latency_ms
        if resp.status_code != 200:
            self._fail(case, f"HTTP {resp.status_code}"); return case
        model, errs = self._validate(resp.body)
        if errs:
            for e in errs: self._fail(case, e)
            return case
        assert isinstance(model, ForensicsOutput)

        returned_names = {a.name for a in model.artifacts}
        if sc.get("require_all"):
            missing = set(sc["artifacts_requested"]) - returned_names
            if missing:
                self._fail(case, f"missing artifacts: {sorted(missing)}")
        if sc.get("require_timeline_nonempty") and not model.timeline:
            self._fail(case, "timeline empty")
        if sc.get("require_chain_of_custody"):
            for a in model.artifacts:
                if not a.chain_of_custody:
                    self._fail(case, f"artifact {a.name} has empty chain_of_custody")

        # artifact integrity: hash format + nonzero size
        for a in model.artifacts:
            if not _SHA256.match(a.sha256):
                self._fail(case, f"{a.name} invalid sha256")
            if a.size_bytes <= 0:
                self._fail(case, f"{a.name} zero size")

        case.details["confusion_update"] = {"predicted": True, "actual": True}
        return case
