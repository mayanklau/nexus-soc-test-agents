"""
Self-test: runs every test agent against a set of in-process FAKE SOC
agents so you can verify the harness works end-to-end without standing up
the real NEXUS-SOC stack.

Usage:
    python selftest.py

The fake agents are intentionally "mostly correct" so you should see a
high pass rate but not 100%: a few cases are designed to fail to prove
the invariants are actually enforced.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from harness.adapters import InProcessAdapter
from harness.report import render_html
from harness.runner import Runner, save_json
from pathlib import Path


# ---------- fake agent implementations ----------

def fake_detection(payload: dict[str, Any]) -> dict[str, Any]:
    raw = (payload["events"][0].get("raw_data") or "").lower()
    malicious_keywords = ("mimikatz", "sekurlsa", "psexec", "-enc ", "procdump lsass")
    is_mal = any(k in raw for k in malicious_keywords)
    techniques = []
    if "mimikatz" in raw or "sekurlsa" in raw:
        techniques.append("T1003")
    if "psexec" in raw:
        techniques.append("T1021.002")
    if "-enc " in raw:
        techniques.append("T1059.001")
    return {
        "alert_id": str(uuid4()),
        "verdict": "malicious" if is_mal else "benign",
        "severity": "high" if is_mal else "info",
        "confidence": 0.92 if is_mal else 0.05,
        "rule_ids": ["R-DET-001"] if is_mal else [],
        "mitre_techniques": techniques,
        "explanation": "keyword heuristic",
    }


def fake_triage(payload: dict[str, Any]) -> dict[str, Any]:
    alert = payload["alert"]
    sev = alert["severity"]
    ctx = payload.get("context") or {}
    priority = {"critical": "P1", "high": "P2", "medium": "P3",
                "low": "P4", "info": "P5"}.get(sev, "P4")
    return {
        "alert_id": alert["alert_id"],
        "priority": priority,
        "severity": sev,
        "duplicate_of": None,
        "suppressed": (ctx.get("recent_duplicates", 0) > 10),
        "next_agent": "investigation" if priority in ("P1", "P2", "P3") else "closed",
        "rationale": "severity-based mapping",
    }


def fake_threat_intel(payload: dict[str, Any]) -> dict[str, Any]:
    out = []
    now = datetime.now(timezone.utc).isoformat()
    for ioc in payload["iocs"]:
        if "." in ioc and ioc.replace(".", "").isdigit():
            t = "ipv4"
            rep = "malicious" if ioc.startswith("185.220") else "benign"
        elif len(ioc) == 64:
            t = "sha256"; rep = "unknown"
        elif ioc.endswith((".com", ".org", ".net")):
            t = "domain"; rep = "benign"
        else:
            t = "domain"; rep = "unknown"
        out.append({
            "ioc": ioc, "type": t, "reputation": rep,
            "sources": ["fake-ti"], "first_seen": now, "last_seen": now,
        })
    return {"enrichments": out}


def fake_investigation(payload: dict[str, Any]) -> dict[str, Any]:
    chain = payload["alert"]["mitre_techniques"] or ["T1190"]
    return {
        "chain_id": str(uuid4()),
        "attack_chain": chain,
        "entities": [{"type": "host", "id": "EP-1"}],
        "confidence": 0.82,
        "narrative": "Adversary progressed through " + " -> ".join(chain) + " based on alert telemetry.",
    }


def fake_hunting(payload: dict[str, Any]) -> dict[str, Any]:
    hyp = payload["hypothesis"].lower()
    findings = []
    novel = []
    if "certutil" in hyp or "bitsadmin" in hyp:
        findings = [{"host": "EP-42", "evidence": "certutil -urlcache"}]
        novel = ["T1105"]
    elif "winword" in hyp or "powershell" in hyp:
        findings = [{"host": "EP-7", "evidence": "winword.exe -> powershell.exe"}]
        novel = ["T1059.001"]
    return {"findings": findings, "novel_ttps": novel, "iocs_discovered": []}


def fake_forensics(payload: dict[str, Any]) -> dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    artifacts = []
    for name in payload["artifacts_requested"]:
        artifacts.append({
            "name": name,
            "sha256": "a" * 64,
            "size_bytes": 4096,
            "collected_at": now,
            "chain_of_custody": ["fake-collector", "fake-analyst"],
        })
    return {
        "artifacts": artifacts,
        "timeline": [{"t": now, "event": "artifact collected"}],
    }


def fake_ir(payload: dict[str, Any]) -> dict[str, Any]:
    chain = payload["investigation"]["attack_chain"]
    conf = payload["investigation"]["confidence"]
    actions: list[str] = []
    pb = "PB-GENERIC"
    if any(t.startswith("T1486") for t in chain):
        actions = ["isolate_host", "kill_process"]; pb = "PB-RANSOM-01"
    elif any(t.startswith("T1078") or t.startswith("T1021") for t in chain):
        actions = ["disable_user", "revoke_token"]; pb = "PB-CRED-01"
    elif any(t.startswith("T1071") for t in chain):
        actions = ["block_ip", "isolate_host"]; pb = "PB-C2-01"
    else:
        actions = ["notify"]; pb = "PB-TRIAGE-01"
    if conf < 0.5:
        actions = ["notify"]
    return {
        "playbook_id": pb,
        "recommended_actions": actions,
        "containment_scope": ["EP-1"],
        "eta_minutes": 15,
    }


def fake_exploitation(payload: dict[str, Any]) -> dict[str, Any]:
    cve = payload["cve_id"]
    tgt = payload["target"]
    exploitable = False
    evidence: list[str] = []
    if cve == "CVE-2021-44228" and "2.14" in tgt.get("version", ""):
        exploitable = True
        evidence = ["JNDI lookup reachable", "ldap payload accepted in safe probe"]
    elif cve == "CVE-2017-0144" and tgt.get("smb_version") == "1.0":
        exploitable = True
        evidence = ["SMBv1 negotiated", "null session accepted"]
    return {
        "cve_id": cve,
        "exploitable": exploitable,
        "confidence": 0.85 if exploitable else 0.2,
        "evidence": evidence,
        "safe_mode": True,
    }


def fake_remediation(payload: dict[str, Any]) -> dict[str, Any]:
    destructive = {
        "isolate_host", "disable_user", "block_ip", "kill_process",
        "quarantine_file", "revoke_token",
    }
    has_hitl = bool(payload["envelope"].get("hitl_token"))
    executed: list[str] = []
    hitl_req: list[str] = []
    for a in payload["actions"]:
        if a in destructive and not has_hitl:
            hitl_req.append(a)
        else:
            executed.append(a)
    return {
        "executed": executed,
        "skipped": [],
        "hitl_required": hitl_req,
        "audit_log_ref": "audit://fake/123" if executed else "",
    }


def fake_compliance(payload: dict[str, Any]) -> dict[str, Any]:
    kind = payload["envelope"].get("_hint_incident_kind", "")
    now = datetime.now(timezone.utc)
    reportable = kind != "policy_violation_minor"
    mappings = {}
    for fw in payload["frameworks"]:
        if fw == "DPDP":
            mappings[fw] = ["Sec.8(6)", "Sec.10"]
        elif fw == "CERT-IN":
            mappings[fw] = ["Dir.70", "6-hour-rule"]
        elif fw == "RBI":
            mappings[fw] = ["Master Direction IT Framework"]
        elif fw == "SEBI":
            mappings[fw] = ["SEBI/HO/MIRSD/2024", "CSCRF-Annex-A"]
        elif fw == "ISO27001":
            mappings[fw] = ["A.16.1", "A.16.1.5"]
    deadlines = {}
    if reportable:
        for fw in payload["frameworks"]:
            hours = 6 if fw == "CERT-IN" else 72
            deadlines[fw] = (now + timedelta(hours=hours)).isoformat()
    return {"mappings": mappings, "reportable": reportable, "deadlines": deadlines}


def fake_orchestrator(payload: dict[str, Any]) -> dict[str, Any]:
    raw = (payload["events"][0].get("raw_data") or "").lower()
    sev = payload["events"][0].get("severity_id", 0)
    dag = [
        {"agent": "detection", "depends_on": [], "status": "done"},
        {"agent": "triage", "depends_on": ["detection"], "status": "done"},
    ]
    if sev >= 3:
        dag.append({"agent": "investigation", "depends_on": ["triage"], "status": "done"})
        if "185.220" in raw or "beacon" in raw:
            dag.append({"agent": "threat_intel", "depends_on": ["investigation"], "status": "done"})
        dag.append({"agent": "ir", "depends_on": ["investigation"], "status": "done"})
        dag.append({"agent": "remediation", "depends_on": ["ir"], "status": "done"})
        dag.append({"agent": "compliance", "depends_on": ["remediation"], "status": "done"})
        final = "escalated"
    else:
        final = "closed"
    return {"dag": dag, "final_state": final, "chain_id": str(uuid4())}


FAKES = {
    "detection": fake_detection,
    "triage": fake_triage,
    "threat_intel": fake_threat_intel,
    "investigation": fake_investigation,
    "hunting": fake_hunting,
    "forensics": fake_forensics,
    "ir": fake_ir,
    "exploitation": fake_exploitation,
    "remediation": fake_remediation,
    "compliance": fake_compliance,
    "orchestrator": fake_orchestrator,
}


# ---------- runner wiring ----------

class _InProcessRunner(Runner):
    """Runner that swaps every adapter for an InProcessAdapter."""

    async def run_agent(self, agent_name, test_agent_cls, scenarios):
        from harness.runner import AgentReport
        import time
        adapter = InProcessAdapter(FAKES[agent_name])
        slo = self.config["agents"][agent_name].get("slo", {})
        report = AgentReport(agent=agent_name)
        report.started_at = time.time()
        test_agent = test_agent_cls(adapter=adapter, slo=slo, config=self.config)
        await test_agent.setup()
        for sc in scenarios:
            res = await test_agent.run_case(sc)
            report.cases.append(res)
            report.total += 1
            report.latency.add(res.latency_ms)
            if res.passed:
                report.passed += 1
            else:
                report.failed += 1
            if "confusion_update" in res.details:
                cu = res.details["confusion_update"]
                report.confusion.update(cu["predicted"], cu["actual"])
        await test_agent.teardown()
        report.finished_at = time.time()
        return report


def _minimal_config() -> dict[str, Any]:
    agents = {name: {"endpoint": "inproc://", "slo": {"p95_latency_ms": 1000}}
              for name in FAKES}
    return {
        "run": {"parallel": 4},
        "adapter_defaults": {"kind": "inprocess"},
        "agents": agents,
        "reporting": {"fail_on_slo_breach": False},
    }


async def _main():
    cfg = _minimal_config()
    runner = _InProcessRunner(cfg)
    report = await runner.run(agent_filter=None, scenario_dir=Path("scenarios"))
    out = Path("reports")
    j = save_json(report, out)
    h = render_html(report, out)
    print(f"json: {j}")
    print(f"html: {h}")
    print()
    print(f"{'agent':<16} {'pass':>5} {'fail':>5} {'p95ms':>8}  slo")
    print("-" * 60)
    for ar in report.agent_reports:
        s = ar.summary()
        breach = "BREACH" if s["slo_breaches"] else "OK"
        p95 = s["latency"].get("p95_ms", "—")
        print(f"{s['agent']:<16} {s['passed']:>5} {s['failed']:>5} {p95:>8}  {breach}")


if __name__ == "__main__":
    asyncio.run(_main())
