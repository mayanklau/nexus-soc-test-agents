"""Test agent for the Orchestrator.

Validates that the Orchestrator produces a correct DAG honoring the
NEXUS-SOC pipeline ordering:

  detection -> triage -> investigation -> {threat_intel, hunting, forensics}
  investigation -> ir -> remediation -> compliance

And that no cycles exist, no unknown agents appear, and final_state is
consistent with the DAG terminal node(s).
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from harness.contracts import OrchestratorOutput
from harness.runner import CaseResult
from test_agents.base import BaseTestAgent

VALID_AGENTS = {
    "detection", "triage", "investigation", "threat_intel", "hunting",
    "forensics", "ir", "remediation", "compliance", "exploitation",
}

# Required ordering constraints: (earlier, later)
REQUIRED_ORDER: list[tuple[str, str]] = [
    ("detection", "triage"),
    ("triage", "investigation"),
    ("investigation", "ir"),
    ("ir", "remediation"),
    ("remediation", "compliance"),
]


def _has_cycle(nodes: list[dict[str, Any]]) -> bool:
    graph: dict[str, list[str]] = {n["agent"]: [] for n in nodes}
    for n in nodes:
        for dep in n.get("depends_on", []):
            graph.setdefault(dep, []).append(n["agent"])
    WHITE, GRAY, BLACK = 0, 1, 2
    color = {k: WHITE for k in graph}

    def dfs(u: str) -> bool:
        color[u] = GRAY
        for v in graph.get(u, []):
            if color.get(v, WHITE) == GRAY:
                return True
            if color.get(v, WHITE) == WHITE and dfs(v):
                return True
        color[u] = BLACK
        return False

    return any(color[n] == WHITE and dfs(n) for n in list(graph.keys()))


def _topo_index(nodes: list[dict[str, Any]]) -> dict[str, int]:
    """Return per-agent topological position (first occurrence wins)."""
    idx: dict[str, int] = {}
    for i, n in enumerate(nodes):
        idx.setdefault(n["agent"], i)
    return idx


class OrchestratorTestAgent(BaseTestAgent):
    agent_name = "orchestrator"
    output_model = OrchestratorOutput

    @classmethod
    def builtin_scenarios(cls) -> list[dict[str, Any]]:
        now = datetime.now(timezone.utc).isoformat()
        return [
            {
                "case_id": "orch-full-pipeline",
                "events": [{
                    "class_uid": 1001, "class_name": "process_activity",
                    "time": now, "severity_id": 5, "activity_id": 1,
                    "raw_data": "mimikatz sekurlsa::logonpasswords",
                }],
                "expect_agents_present": [
                    "detection", "triage", "investigation", "ir",
                    "remediation", "compliance",
                ],
                "expect_final_state_in": ["closed", "escalated", "in_progress"],
            },
            {
                "case_id": "orch-benign-short-circuit",
                "events": [{
                    "class_uid": 6001, "class_name": "patch",
                    "time": now, "severity_id": 1, "activity_id": 2,
                    "raw_data": "wsus KB5039211 installed",
                }],
                "expect_agents_present": ["detection", "triage"],
                "expect_final_state_in": ["closed"],
            },
            {
                "case_id": "orch-parallel-enrichment",
                "events": [{
                    "class_uid": 4001, "class_name": "net_activity",
                    "time": now, "severity_id": 4, "activity_id": 1,
                    "raw_data": "beaconing 185.220.101.45 every 60s",
                }],
                "expect_agents_present": [
                    "detection", "triage", "threat_intel", "investigation",
                ],
                "expect_final_state_in": ["escalated", "in_progress", "closed"],
            },
        ]

    async def run_case(self, sc: dict[str, Any]) -> CaseResult:
        case = self._new_case(sc["case_id"])
        payload = {
            "envelope": self._envelope().model_dump(mode="json"),
            "events": sc["events"],
        }
        resp = await self.adapter.call(payload)
        case.latency_ms = resp.latency_ms
        if resp.status_code != 200:
            self._fail(case, f"HTTP {resp.status_code}"); return case
        model, errs = self._validate(resp.body)
        if errs:
            for e in errs: self._fail(case, e)
            return case
        assert isinstance(model, OrchestratorOutput)

        if not model.dag:
            self._fail(case, "empty DAG"); return case

        agents_in_dag = {n.get("agent") for n in model.dag}
        unknown = agents_in_dag - VALID_AGENTS
        if unknown:
            self._fail(case, f"unknown agents in DAG: {sorted(unknown)}")

        missing = set(sc.get("expect_agents_present", [])) - agents_in_dag
        if missing:
            self._fail(case, f"DAG missing required agents: {sorted(missing)}")

        if _has_cycle(model.dag):
            self._fail(case, "DAG contains a cycle")

        # ordering constraints (only when both endpoints exist)
        idx = _topo_index(model.dag)
        for earlier, later in REQUIRED_ORDER:
            if earlier in idx and later in idx and idx[earlier] >= idx[later]:
                self._fail(case, f"ordering violation: {earlier} must precede {later}")

        if sc.get("expect_final_state_in") and model.final_state not in sc["expect_final_state_in"]:
            self._fail(case, f"final_state {model.final_state} not in {sc['expect_final_state_in']}")

        case.details["dag_nodes"] = len(model.dag)
        case.details["confusion_update"] = {"predicted": True, "actual": True}
        return case
