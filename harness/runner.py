"""Test runner: loads scenarios, drives test agents, aggregates results."""
from __future__ import annotations

import asyncio
import json
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

from harness.adapters import AgentAdapter, build_adapter
from harness.metrics import ConfusionMatrix, LatencySketch


@dataclass
class CaseResult:
    case_id: str
    passed: bool
    reasons: list[str] = field(default_factory=list)
    latency_ms: float = 0.0
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class AgentReport:
    agent: str
    total: int = 0
    passed: int = 0
    failed: int = 0
    cases: list[CaseResult] = field(default_factory=list)
    confusion: ConfusionMatrix = field(default_factory=ConfusionMatrix)
    latency: LatencySketch = field(default_factory=LatencySketch)
    slo_breaches: list[str] = field(default_factory=list)
    started_at: float = 0.0
    finished_at: float = 0.0

    def summary(self) -> dict[str, Any]:
        return {
            "agent": self.agent,
            "total": self.total,
            "passed": self.passed,
            "failed": self.failed,
            "pass_rate": round(self.passed / self.total, 4) if self.total else 0.0,
            "confusion": self.confusion.as_dict(),
            "latency": self.latency.as_dict(),
            "slo_breaches": self.slo_breaches,
            "duration_s": round(self.finished_at - self.started_at, 3),
        }


@dataclass
class RunReport:
    run_id: str
    config_path: str
    agent_reports: list[AgentReport] = field(default_factory=list)
    started_at: float = 0.0
    finished_at: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "config_path": self.config_path,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_s": round(self.finished_at - self.started_at, 3),
            "agents": [
                {
                    "summary": ar.summary(),
                    "cases": [asdict(c) for c in ar.cases],
                }
                for ar in self.agent_reports
            ],
        }


def load_config(path: str) -> dict[str, Any]:
    with open(path) as f:
        return yaml.safe_load(f)


def load_scenarios(scenario_dir: Path, agent: str) -> list[dict[str, Any]]:
    target = scenario_dir / agent
    if not target.exists():
        return []
    out: list[dict[str, Any]] = []
    for p in sorted(target.glob("*.yaml")):
        with open(p) as f:
            doc = yaml.safe_load(f)
        if isinstance(doc, list):
            out.extend(doc)
        elif doc:
            out.append(doc)
    return out


class Runner:
    def __init__(self, config: dict[str, Any]):
        self.config = config
        self.run_id = f"run-{int(time.time())}-{uuid.uuid4().hex[:6]}"

    async def run_agent(self, agent_name: str, test_agent_cls, scenarios: list[dict]) -> AgentReport:
        agent_cfg = self.config["agents"][agent_name]
        adapter: AgentAdapter = build_adapter(
            agent_cfg, self.config.get("adapter_defaults", {})
        )
        report = AgentReport(agent=agent_name)
        report.started_at = time.time()
        try:
            test_agent = test_agent_cls(
                adapter=adapter,
                slo=agent_cfg.get("slo", {}),
                config=self.config,
            )
            await test_agent.setup()
            for sc in scenarios:
                result = await test_agent.run_case(sc)
                report.cases.append(result)
                report.total += 1
                report.latency.add(result.latency_ms)
                if result.passed:
                    report.passed += 1
                else:
                    report.failed += 1
                # let the test agent update confusion if applicable
                if "confusion_update" in result.details:
                    cu = result.details["confusion_update"]
                    report.confusion.update(cu["predicted"], cu["actual"])
            # SLO checks
            slo = agent_cfg.get("slo", {})
            lat = report.latency.as_dict()
            if "p95_latency_ms" in slo and lat.get("p95_ms", 0) > slo["p95_latency_ms"]:
                report.slo_breaches.append(
                    f"p95 latency {lat['p95_ms']}ms > {slo['p95_latency_ms']}ms"
                )
            if "min_recall" in slo and report.confusion.recall < slo["min_recall"]:
                report.slo_breaches.append(
                    f"recall {report.confusion.recall:.3f} < {slo['min_recall']}"
                )
            if "max_fpr" in slo and report.confusion.fpr > slo["max_fpr"]:
                report.slo_breaches.append(
                    f"fpr {report.confusion.fpr:.3f} > {slo['max_fpr']}"
                )
            await test_agent.teardown()
        finally:
            await adapter.aclose()
            report.finished_at = time.time()
        return report

    async def run(self, agent_filter: str | None, scenario_dir: Path) -> RunReport:
        from test_agents import REGISTRY

        run_report = RunReport(run_id=self.run_id, config_path="config.yaml")
        run_report.started_at = time.time()

        targets = (
            list(REGISTRY.items())
            if agent_filter in (None, "all")
            else [(agent_filter, REGISTRY[agent_filter])]
        )
        parallel = self.config.get("run", {}).get("parallel", 4)
        sem = asyncio.Semaphore(parallel)

        async def _one(name: str, cls):
            async with sem:
                scenarios = load_scenarios(scenario_dir, name)
                if not scenarios:
                    # fall back to the test agent's built-in golden set
                    scenarios = cls.builtin_scenarios()
                return await self.run_agent(name, cls, scenarios)

        results = await asyncio.gather(*[_one(n, c) for n, c in targets])
        run_report.agent_reports = list(results)
        run_report.finished_at = time.time()
        return run_report


def save_json(report: RunReport, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{report.run_id}.json"
    path.write_text(json.dumps(report.to_dict(), indent=2, default=str))
    return path
