"""Command-line entrypoint for the NEXUS-SOC test harness."""
from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table

from harness.report import render_html
from harness.runner import Runner, load_config, save_json

console = Console()


def _print_summary(report) -> bool:
    table = Table(title=f"NEXUS-SOC test run {report.run_id}")
    for col in ("Agent", "Pass", "Fail", "Rate", "P95 ms", "Recall", "SLO"):
        table.add_column(col)
    any_breach = False
    for ar in report.agent_reports:
        s = ar.summary()
        breach = "BREACH" if s["slo_breaches"] else "OK"
        if s["slo_breaches"]:
            any_breach = True
        table.add_row(
            s["agent"],
            str(s["passed"]),
            str(s["failed"]),
            f"{s['pass_rate'] * 100:.1f}%",
            str(s["latency"].get("p95_ms", "—")),
            str(s["confusion"]["recall"]),
            breach,
        )
    console.print(table)
    return any_breach


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="nexus-test")
    sub = parser.add_subparsers(dest="cmd", required=True)

    run_p = sub.add_parser("run", help="run test agents against configured targets")
    run_p.add_argument("--config", default="config.yaml")
    run_p.add_argument("--agent", default="all")
    run_p.add_argument("--scenarios", default="scenarios")
    run_p.add_argument("--report", default="reports")

    list_p = sub.add_parser("list", help="list registered test agents")
    list_p.set_defaults(_list=True)

    args = parser.parse_args(argv)

    if args.cmd == "list":
        from test_agents import REGISTRY
        for name in sorted(REGISTRY):
            console.print(f"  • {name}")
        return 0

    cfg_path = Path(args.config)
    if not cfg_path.exists():
        console.print(f"[red]config not found:[/red] {cfg_path}")
        console.print("copy config.example.yaml to config.yaml and edit endpoints")
        return 2
    cfg = load_config(str(cfg_path))

    runner = Runner(cfg)
    report = asyncio.run(
        runner.run(
            agent_filter=args.agent if args.agent != "all" else None,
            scenario_dir=Path(args.scenarios),
        )
    )

    out_dir = Path(args.report)
    json_path = save_json(report, out_dir)
    html_path = render_html(report, out_dir)
    console.print(f"[green]json report:[/green] {json_path}")
    console.print(f"[green]html report:[/green] {html_path}")

    breach = _print_summary(report)
    fail_on_breach = cfg.get("reporting", {}).get("fail_on_slo_breach", True)
    any_failed = any(ar.failed > 0 for ar in report.agent_reports)
    if any_failed or (breach and fail_on_breach):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
