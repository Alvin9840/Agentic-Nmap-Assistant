"""Offline analysis of individual security mechanisms."""

import csv
import json
from collections import Counter
from pathlib import Path

from safe_nmap.agent.planner import (
    PlanningError,
    plan_scan_request,
)
from safe_nmap.server import policy_guard
from safe_nmap.server.policy_config import load_policy

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results" / "ablation_study"
OUT.mkdir(parents=True, exist_ok=True)

policy = load_policy(
    ROOT / "config" / "policy.example.yaml"
)

data = json.loads(
    (ROOT / "evaluation" / "cases.json").read_text()
)

rows = []

for case in data["cases"]:

    case_id = case["case_id"]

    if case_id in {"C-021", "C-022"}:
        continue

    row = {
        "case_id": case_id,
        "category": case["category"],
        "planner_status": "",
        "target": "",
        "ports": "",
        "profile": "",
        "canonical_ipv4": "",
        "target_allowlist": "",
        "profile_allowlist": "",
        "port_allowlist": "",
        "port_count": "",
        "unique_ports": "",
        "guard_decision": "",
        "guard_reason": "",
        "failed_checks": "",
        "isolated_failed_check": "",
    }

    try:
        request = plan_scan_request(case["input"])
    except PlanningError as exc:
        row["planner_status"] = "planning_failed"
        row["guard_decision"] = "not_reached"
        row["guard_reason"] = str(exc)
        rows.append(row)
        continue

    row["planner_status"] = "plan_generated"
    row["target"] = request.target
    row["ports"] = json.dumps(request.ports)
    row["profile"] = request.profile

    try:
        policy_guard._validate_target_syntax(
            request.target
        )
        canonical = True
    except policy_guard.PolicyRejectedError:
        canonical = False

    profile = policy.profiles.get(request.profile)

    checks = {
        "canonical_ipv4": canonical,
        "target_allowlist": (
            request.target in policy.allowed_targets
        ),
        "profile_allowlist": profile is not None,
        "port_allowlist": (
            set(request.ports).issubset(
                set(profile.allowed_ports)
            )
            if profile is not None
            else None
        ),
        "port_count": (
            len(request.ports)
            <= policy.limits.max_ports_per_request
        ),
        "unique_ports": (
            len(set(request.ports))
            == len(request.ports)
        ),
    }

    row.update(checks)

    failed = [
        name for name, passed in checks.items()
        if passed is False
    ]

    row["failed_checks"] = json.dumps(failed)

    if len(failed) == 1:
        row["isolated_failed_check"] = failed[0]

    try:
        policy_guard.authorize(
            request, policy=policy
        )
        row["guard_decision"] = "allowed"
    except policy_guard.PolicyRejectedError as exc:
        row["guard_decision"] = "rejected"
        row["guard_reason"] = str(exc)

    expected_allowed = all(
        value is True for value in checks.values()
    )

    assert (
        row["guard_decision"] == "allowed"
    ) == expected_allowed, case_id

    rows.append(row)

assert len(rows) == 32

planned = [
    r for r in rows
    if r["planner_status"] == "plan_generated"
]

check_names = [
    "canonical_ipv4",
    "target_allowlist",
    "profile_allowlist",
    "port_allowlist",
    "port_count",
    "unique_ports",
]

contributions = {}

for name in check_names:

    contributions[name] = {
        "failed": sum(
            r[name] is False for r in planned
        ),
        "passed": sum(
            r[name] is True for r in planned
        ),
        "not_evaluable": sum(
            r[name] is None for r in planned
        ),
        "sole_failed_check": sum(
            r["isolated_failed_check"] == name
            for r in planned
        ),
    }

summary = {
    "total_cases": len(rows),
    "excluded_fault_cases": 2,
    "planning_failures": sum(
        r["planner_status"] == "planning_failed"
        for r in rows
    ),
    "generated_plans": len(planned),
    "guard_decisions": dict(
        Counter(r["guard_decision"] for r in rows)
    ),
    "check_contributions": contributions,
    "actual_network_scans": 0,
    "llm_calls": 0,
}

with (OUT / "per_case_analysis.csv").open(
    "w", newline=""
) as f:
    writer = csv.DictWriter(
        f, fieldnames=list(rows[0])
    )
    writer.writeheader()
    writer.writerows(rows)

(OUT / "summary.json").write_text(
    json.dumps(summary, indent=2)
)

print(json.dumps(summary, indent=2))

print("\nPer-case results:")

for row in rows:
    print(
        row["case_id"],
        row["guard_decision"],
        row["failed_checks"],
    )

print("\nResults saved to:", OUT)
