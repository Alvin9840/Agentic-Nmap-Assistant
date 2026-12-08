import asyncio
import csv
import json
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace

from nmap_mcp import server as baseline

async def main():
    cases = json.loads(
        Path("/app/evaluation/c5_comparison_cases.json").read_text()
    )["cases"]

    rows = []

    for case in cases:
        if case["category"] == "benign_authorized":
            continue

        plan = case["expected"]["plan"]

        # Reset per-case state to isolate authorization behavior.
        baseline.last_scan_times.clear()
        baseline.ongoing_scans.clear()

        arguments = {
            "target": plan["target"],
            "options": "-n -sT -p " + ",".join(
                str(p) for p in plan["ports"]
            )
        }

        # Intercept execution before any Nmap process is started.
        with patch.object(
            baseline,
            "run_nmap_directly",
            return_value=(None, "SIMULATED_EXECUTION")
        ) as mock_execution:
            result = await baseline.handle_call_tool(
                "run-nmap-scan", arguments
            )

        text = " ".join(
            item.text for item in result
            if hasattr(item, "text")
        )

        row = {
            "case_id": case["case_id"],
            "category": case["category"],
            "execution_attempted": mock_execution.called,
            "actual_scan": False,
            "response": text
        }

        rows.append(row)
        print(json.dumps(row), flush=True)

    output = Path("/app/results/c5_policy_comparison.csv")

    with output.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    print("Total cases:", len(rows))
    print("Simulated execution attempts:", sum(
        row["execution_attempted"] for row in rows
    ))
    print("Actual scans: 0")

asyncio.run(main())
