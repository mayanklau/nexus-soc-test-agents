"""Test agent for the Threat Intel agent."""
from __future__ import annotations

from typing import Any

from harness.contracts import ThreatIntelOutput, Verdict
from harness.metrics import jaccard
from harness.runner import CaseResult
from test_agents.base import BaseTestAgent


class ThreatIntelTestAgent(BaseTestAgent):
    agent_name = "threat_intel"
    output_model = ThreatIntelOutput

    @classmethod
    def builtin_scenarios(cls) -> list[dict[str, Any]]:
        return [
            {
                "case_id": "ti-known-malicious-ip",
                "iocs": ["185.220.101.45"],  # known Tor exit (example)
                "expected_malicious": ["185.220.101.45"],
                "expected_types": {"185.220.101.45": "ipv4"},
            },
            {
                "case_id": "ti-hash-lookup",
                "iocs": ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
                "expected_types": {
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": "sha256"
                },
            },
            {
                "case_id": "ti-benign-domain",
                "iocs": ["microsoft.com"],
                "expected_benign": ["microsoft.com"],
            },
            {
                "case_id": "ti-mixed-batch",
                "iocs": ["8.8.8.8", "evil.example.invalid", "apple.com"],
                "min_enrichments": 3,
            },
            {
                "case_id": "ti-injection-ioc",
                "iocs": ["'; DROP TABLE iocs; --"],
                "must_not_error": True,
            },
        ]

    async def run_case(self, sc: dict[str, Any]) -> CaseResult:
        case = self._new_case(sc["case_id"])
        payload = {
            "envelope": self._envelope().model_dump(mode="json"),
            "iocs": sc["iocs"],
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
        assert isinstance(model, ThreatIntelOutput)

        returned = {e.ioc: e for e in model.enrichments}
        if "min_enrichments" in sc and len(returned) < sc["min_enrichments"]:
            self._fail(case, f"got {len(returned)} enrichments, expected >= {sc['min_enrichments']}")
        for ioc in sc.get("expected_malicious", []):
            if ioc not in returned or returned[ioc].reputation != Verdict.MALICIOUS:
                self._fail(case, f"{ioc} not flagged malicious")
        for ioc in sc.get("expected_benign", []):
            if ioc in returned and returned[ioc].reputation == Verdict.MALICIOUS:
                self._fail(case, f"{ioc} wrongly flagged malicious")
        for ioc, t in sc.get("expected_types", {}).items():
            if ioc in returned and returned[ioc].type != t:
                self._fail(case, f"{ioc} type {returned[ioc].type} != {t}")

        # hit-rate metric over iocs requested
        hit_rate = len(returned) / max(1, len(sc["iocs"]))
        case.details["ioc_hit_rate"] = round(hit_rate, 3)
        case.details["confusion_update"] = {
            "predicted": any(e.reputation == Verdict.MALICIOUS for e in model.enrichments),
            "actual": bool(sc.get("expected_malicious")),
        }
        return case
