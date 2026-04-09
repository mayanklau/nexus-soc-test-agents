# NEXUS-SOC Test Agent Suite

Production-grade test agents for validating the NEXUS-SOC agent fleet. Each test
agent is an adversarial / conformance harness that exercises a real SOC agent
through its public contract (HTTP, gRPC, Kafka, or in-process) and scores it
against golden datasets, MITRE ATT&CK coverage, OCSF schema conformance, and
per-agent SLOs.

## Fleet covered

| # | Agent under test | Test agent module |
|---|---|---|
| 1 | Detection        | `test_agents.detection` |
| 2 | Triage           | `test_agents.triage` |
| 3 | Threat Intel     | `test_agents.threat_intel` |
| 4 | Investigation    | `test_agents.investigation` |
| 5 | Hunting          | `test_agents.hunting` |
| 6 | Forensics        | `test_agents.forensics` |
| 7 | Incident Response| `test_agents.ir` |
| 8 | Exploitation     | `test_agents.exploitation` |
| 9 | Remediation      | `test_agents.remediation` |
| 10| Compliance       | `test_agents.compliance` |
| 11| Orchestrator     | `test_agents.orchestrator` |

## Pipeline ordering assumed

`Ingestion → Detection → Triage → Investigation → (Threat Intel / Hunting / Forensics) → IR → Remediation → Compliance`,
with the Orchestrator owning the DAG and HITL gates.

## Quickstart

```bash
pip install -r requirements.txt
cp config.example.yaml config.yaml   # point at your agent endpoints
python -m harness.cli run --agent all --report reports/
python -m harness.cli run --agent detection --scenario scenarios/detection/
```

Reports are emitted as JSON + HTML under `reports/<run_id>/`.

## What "production grade" means here

- **Contract tests** — every agent I/O is validated against Pydantic models
  aligned with OCSF 1.3 and the internal NEXUS-SOC event envelope.
- **Golden datasets** — labelled scenarios covering true positives, false
  positives, benign noise, and adversarial evasion cases.
- **Adversarial probes** — prompt-injection, log-poisoning, tool-abuse, and
  RBAC-bypass attempts per agent.
- **Metrics** — precision, recall, F1, MTTD/MTTR, P50/P95/P99 latency, token
  cost, and HITL-escalation accuracy.
- **Adapters** — HTTP, gRPC, Kafka, and in-process. Swap via config.
- **Determinism** — seeds, frozen clocks, and replayable scenario IDs.
- **HITL checks** — verifies that destructive actions require an approval
  token and that audit trails are emitted.

See `harness/` for the runner, contracts, adapters, metrics, and reporters.
