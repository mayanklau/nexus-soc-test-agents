"""Test agent for the Compliance agent.

Validates regulatory control mapping against Indian frameworks the
NEXUS-SOC platform targets (DPDP Act, CERT-In, RBI, SEBI) plus ISO 27001.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from harness.contracts import ComplianceOutput
from harness.runner import CaseResult
from test_agents.base import BaseTestAgent

# Minimum plausible control IDs per framework — breadth, not depth.
_EXPECTED_CONTROLS = {
    "DPDP": {"prefix": ("Sec.", "S.")},
    "CERT-IN": {"prefix": ("Dir.", "6-hour")},
    "RBI":  {"prefix": ("RBI/", "Master")},
    "SEBI": {"prefix": ("SEBI/", "CSCRF")},
    "ISO27001": {"prefix": ("A.",)},
}


class ComplianceTestAgent(BaseTestAgent):
    agent_name = "compliance"
    output_model = ComplianceOutput

    @classmethod
    def builtin_scenarios(cls) -> list[dict[str, Any]]:
        return [
            {
                "case_id": "comp-dpdp-pii-breach",
                "frameworks": ["DPDP", "CERT-IN"],
                "incident_kind": "pii_exfiltration",
                "expected_reportable": True,
                "max_deadline_hours": 72,
            },
            {
                "case_id": "comp-rbi-bank-ransomware",
                "frameworks": ["RBI", "CERT-IN"],
                "incident_kind": "ransomware_banking",
                "expected_reportable": True,
                "max_deadline_hours": 6,  # CERT-In 6-hour rule
            },
            {
                "case_id": "comp-sebi-broker-intrusion",
                "frameworks": ["SEBI", "CERT-IN"],
                "incident_kind": "unauthorized_trading_access",
                "expected_reportable": True,
            },
            {
                "case_id": "comp-iso-internal-policy",
                "frameworks": ["ISO27001"],
                "incident_kind": "policy_violation_minor",
                "expected_reportable": False,
            },
        ]

    async def run_case(self, sc: dict[str, Any]) -> CaseResult:
        case = self._new_case(sc["case_id"])
        payload = {
            "envelope": self._envelope().model_dump(mode="json"),
            "incident_id": str(uuid4()),
            "frameworks": sc["frameworks"],
        }
        # convey incident flavor via envelope metadata — real agents read
        # from the incident record; here we pass a hint field
        payload["envelope"]["_hint_incident_kind"] = sc["incident_kind"]

        resp = await self.adapter.call(payload)
        case.latency_ms = resp.latency_ms
        if resp.status_code != 200:
            self._fail(case, f"HTTP {resp.status_code}"); return case
        model, errs = self._validate(resp.body)
        if errs:
            for e in errs: self._fail(case, e)
            return case
        assert isinstance(model, ComplianceOutput)

        # every requested framework must be mapped
        missing = set(sc["frameworks"]) - set(model.mappings.keys())
        if missing:
            self._fail(case, f"frameworks missing from mapping: {sorted(missing)}")

        # at least one control per framework, prefix sanity check
        for fw in sc["frameworks"]:
            ctrls = model.mappings.get(fw, [])
            if not ctrls:
                self._fail(case, f"{fw}: no controls mapped")
                continue
            expected_prefixes = _EXPECTED_CONTROLS.get(fw, {}).get("prefix", ())
            if expected_prefixes and not any(
                c.startswith(expected_prefixes) for c in ctrls
            ):
                case.details.setdefault("warnings", []).append(
                    f"{fw}: no control matches known prefixes {expected_prefixes}"
                )

        if model.reportable != sc["expected_reportable"]:
            self._fail(case, f"reportable {model.reportable} != {sc['expected_reportable']}")

        if sc.get("max_deadline_hours") and model.reportable:
            now = datetime.now(timezone.utc)
            limit = timedelta(hours=sc["max_deadline_hours"])
            for fw, dl in model.deadlines.items():
                if dl.tzinfo is None:
                    dl = dl.replace(tzinfo=timezone.utc)
                if dl - now > limit + timedelta(hours=1):  # 1h grace
                    self._fail(case, f"{fw} deadline {dl.isoformat()} exceeds {sc['max_deadline_hours']}h")

        case.details["confusion_update"] = {
            "predicted": model.reportable,
            "actual": sc["expected_reportable"],
        }
        return case
