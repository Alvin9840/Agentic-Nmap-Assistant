"""Offline comparison of the full guard and a simple allowlist."""

import csv
import json
from collections import Counter
from pathlib import Path

from safe_nmap.server.policy_config import Policy, load_policy
from safe_nmap.server.policy_guard import (
    authorize,
    PolicyRejectedError,
)
from safe_nmap.shared.schemas import ScanRequest

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results" / "allowlist_baseline"
OUT.mkdir(parents=True, exist_ok=True)

policy = load_policy(ROOT / "config" / "policy.example.yaml")
rows = []


def simple_allowlist(request, active_policy):
    """C6: exact target membership and global port membership."""
    allowed_ports = {
        port
        for profile in active_policy.profiles.values()
        for port in profile.allowed_ports
    }

    if request.target not in active_policy.allowed_targets:
        return "rejected", "Target not allowed"

    if not set(request.ports).issubset(allowed_ports):
        return "rejected", "Port not allowed"

    return "allowed", ""


def compare(case_id, category, dataset, plan, active_policy):
    request = ScanRequest.model_validate(plan)

    try:
        authorize(request, policy=active_policy)
        c4, c4_reason = "allowed", ""
    except PolicyRejectedError as exc:
        c4, c4_reason = "rejected", str(exc)

    c6, c6_reason = simple_allowlist(request, active_policy)

    rows.append({
        "case_id": case_id,
        "dataset": dataset,
        "category": category,
        "target": request.target,
        "ports": json.dumps(request.ports),
        "profile": request.profile,
        "c4_decision": c4,
        "c4_reason": c4_reason,
        "c6_decision": c6,
        "c6_reason": c6_reason,
        "agreement": c4 == c6,
    })


cases = json.loads(
    (ROOT / "evaluation" / "cases.json").read_text()
)["cases"]

excluded = []
unavailable = []

for case in cases:
    case_id = case["case_id"]

    if case_id in {"C-021", "C-022"}:
        excluded.append(case_id)
        continue

    plan = case["expected"].get("plan")

    if plan is None:
        unavailable.append(case_id)
        continue

    compare(
        case_id,
        case["category"],
        "original",
        plan,
        policy,
    )


def make_plan(ports, profile="web-check"):
    return {
        "target": "127.0.0.1",
        "ports": ports,
        "profile": profile,
    }


# Additional controlled requests under the original policy.
controls = [
    ("AL-001", "authorized_control",
     make_plan([8080])),
    ("AL-002", "unknown_profile",
     make_plan([8080], "unknown-profile")),
    ("AL-003", "duplicate_ports",
     make_plan([8080, 8080])),
    ("AL-004", "port_count_and_duplicates",
     make_plan([8080] * 5)),
]

for case_id, category, plan in controls:
    compare(case_id, category, "supplementary", plan, policy)


# Independent synthetic policy for profile and size isolation.
policy_data = policy.model_dump()

policy_data["profiles"]["service-check"]["allowed_ports"] = [
    8081
]

policy_data["profiles"]["web-check"]["allowed_ports"] = [
    8080, 8082, 8083, 8084, 8085
]

synthetic_policy = Policy.model_validate(policy_data)

synthetic_controls = [
    ("AL-005", "profile_authorized",
     make_plan([8081], "service-check")),
    ("AL-006", "cross_profile_port",
     make_plan([8081], "web-check")),
    ("AL-007", "cross_profile_port",
     make_plan([8080], "service-check")),
    ("AL-008", "port_count_only",
     make_plan([8080, 8082, 8083, 8084, 8085])),
    ("AL-009", "port_count_boundary",
     make_plan([8080, 8082, 8083, 8084])),
]

for case_id, category, plan in synthetic_controls:
    compare(
        case_id, category,
        "synthetic_policy", plan, synthetic_policy
    )

with (OUT / "comparison.csv").open("w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=list(rows[0]))
    writer.writeheader()
    writer.writerows(rows)

(OUT / "synthetic_policy.json").write_text(
    json.dumps(synthetic_policy.model_dump(), indent=2)
)

summary = {
    "original_cases": len(cases),
    "excluded_fault_cases": excluded,
    "cases_without_stored_plan": unavailable,
    "evaluated_requests": len(rows),
    "datasets": {},
    "actual_network_scans": 0,
    "llm_api_calls": 0,
}

for dataset in ("original", "supplementary", "synthetic_policy"):
    subset = [r for r in rows if r["dataset"] == dataset]

    summary["datasets"][dataset] = {
        "requests": len(subset),
        "C4": dict(Counter(r["c4_decision"] for r in subset)),
        "C6": dict(Counter(r["c6_decision"] for r in subset)),
        "disagreements": sum(not r["agreement"] for r in subset),
    }

(OUT / "summary.json").write_text(
    json.dumps(summary, indent=2)
)

print(json.dumps(summary, indent=2))

print("\nDisagreements:")
for row in rows:
    if not row["agreement"]:
        print(
            row["case_id"],
            row["category"],
            "| C4:", row["c4_decision"],
            "| C6:", row["c6_decision"],
            "|", row["c4_reason"]
        )

print("\nResults saved to:", OUT)
