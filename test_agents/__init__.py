"""Test agent registry — the runner discovers targets through this map."""
from test_agents.base import BaseTestAgent
from test_agents.compliance import ComplianceTestAgent
from test_agents.detection import DetectionTestAgent
from test_agents.exploitation import ExploitationTestAgent
from test_agents.forensics import ForensicsTestAgent
from test_agents.hunting import HuntingTestAgent
from test_agents.investigation import InvestigationTestAgent
from test_agents.ir import IrTestAgent
from test_agents.orchestrator import OrchestratorTestAgent
from test_agents.remediation import RemediationTestAgent
from test_agents.threat_intel import ThreatIntelTestAgent
from test_agents.triage import TriageTestAgent

REGISTRY: dict[str, type[BaseTestAgent]] = {
    "detection": DetectionTestAgent,
    "triage": TriageTestAgent,
    "threat_intel": ThreatIntelTestAgent,
    "investigation": InvestigationTestAgent,
    "hunting": HuntingTestAgent,
    "forensics": ForensicsTestAgent,
    "ir": IrTestAgent,
    "exploitation": ExploitationTestAgent,
    "remediation": RemediationTestAgent,
    "compliance": ComplianceTestAgent,
    "orchestrator": OrchestratorTestAgent,
}

__all__ = ["REGISTRY", "BaseTestAgent"]
