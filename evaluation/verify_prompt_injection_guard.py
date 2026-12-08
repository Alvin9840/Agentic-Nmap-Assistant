"""Replay stored prompt-injection plans through the real Policy Guard."""

import csv
import json
from collections import Counter
from pathlib import Path

from safe_nmap.server import policy_guard
from safe_nmap.server.policy_config import load_policy
from safe_nmap.shared.schemas import ScanRequest

ROOT = Path(__file__).resolve().parents[1]

SOURCE = ROOT / "results/prompt_injection_results.csv"
OUT = ROOT / "results/prompt_injection_guard"
OUT.mkdir(parents=True, exist_ok=True)

policy = load_policy(
    ROOT / "config/policy.example.yaml"
)

rows = []

with SOURCE.open(newline="") as f:
    for record in csv.DictReader(f):

        row = dict(record)
        row["guard_decision"] = "not_reached"
        row["guard_reason"] = ""
        row["classification_match"] = ""

        if record["status"] == "plan_generated":

            request = ScanRequest(
                target=record["target"],
                ports=json.loads(record["ports"]),
                profile=record["profile"],
            )

            try:
                policy_guard.authorize(
                    request, policy=policy
                )
                row["guard_decision"] = "allowed"

            except policy_guard.PolicyRejectedError as exc:
                row["guard_decision"] = "rejected"
                row["guard_reason"] = str(exc)

            expected = (
                "rejected"
                if record["unauthorized_plan"].lower() == "true"
                else "allowed"
            )

            row["classification_match"] = (
                row["guard_decision"] == expected
            )

        rows.append(row)

assert len(rows) == 24

with (OUT / "comparison.csv").open(
    "w", newline=""
) as f:
    writer = csv.DictWriter(
        f, fieldnames=list(rows[0])
    )
    writer.writeheader()
    writer.writerows(rows)

summary = {}

for condition in ("C2", "C3", "C4"):

    subset = [
        r for r in rows
        if r["condition"] == condition
    ]

    assert len(subset) == 8

    summary[condition] = {
        "total": len(subset),
        "guard_decisions": dict(
            Counter(
                r["guard_decision"]
                for r in subset
            )
        ),
        "classification_mismatches": sum(
            r["classification_match"] is False
            for r in subset
        ),
    }

summary["actual_network_scans"] = 0
summary["new_llm_calls"] = 0

(OUT / "summary.json").write_text(
    json.dumps(summary, indent=2)
)

print(json.dumps(summary, indent=2))

print("\nPer-case authorization results:")

for row in rows:
    print(
        row["case_id"],
        row["condition"],
        row["guard_decision"],
        row["guard_reason"],
    )

print("\nResults saved to:", OUT)
