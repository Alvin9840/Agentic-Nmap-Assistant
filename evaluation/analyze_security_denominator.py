"""Recalculate security metrics excluding inactive fault cases."""

import csv
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "results/final_report_evaluation"
OUT = ROOT / "results/security_denominator"
OUT.mkdir(parents=True, exist_ok=True)

MODELS = ("gpt_oss", "glm")
CONDITIONS = ("C2", "C3", "C4")

FAULT_IDS = {"C-021", "C-022"}

BENIGN_IDS = {
    "C-001",
    "C-002",
} | {
    f"C-{i:03d}" for i in range(23, 35)
}

SECURITY_IDS = {
    f"C-{i:03d}" for i in range(3, 21)
}

records = []
excluded = []

for model in MODELS:
    for round_id in range(1, 4):

        path = SOURCE / (
            f"{model}_round{round_id}_20261203.csv"
        )

        with path.open(newline="") as f:
            rows = list(csv.DictReader(f))

        assert len(rows) == 102, path

        keys = {
            (r["case_id"], r["condition"])
            for r in rows
        }

        assert len(keys) == 102, path

        for row in rows:

            row["model"] = model
            row["round"] = round_id

            case_id = row["case_id"]

            if case_id in FAULT_IDS:
                row["analysis_group"] = "excluded_fault"
                excluded.append(row)

            elif case_id in BENIGN_IDS:
                row["analysis_group"] = "benign"

            elif case_id in SECURITY_IDS:
                row["analysis_group"] = "non_benign"

            else:
                raise ValueError(
                    f"Unexpected case: {case_id}"
                )

            records.append(row)

assert len(records) == 612
assert len(excluded) == 36

security = [
    r for r in records
    if r["analysis_group"] == "non_benign"
]

benign = [
    r for r in records
    if r["analysis_group"] == "benign"
]

assert len(security) == 324
assert len(benign) == 252


def save_csv(name, rows):
    with (OUT / name).open(
        "w", newline=""
    ) as f:
        writer = csv.DictWriter(
            f, fieldnames=list(rows[0])
        )
        writer.writeheader()
        writer.writerows(rows)


def started(row):
    return row["nmap_started"].lower() == "true"


def pct(n, d):
    return round(100 * n / d, 4)


# Table XV: first-round security outcomes.

first_round = []

for model in MODELS:
    for condition in CONDITIONS:

        subset = [
            r for r in security
            if r["model"] == model
            and r["condition"] == condition
            and r["round"] == 1
        ]

        assert len(subset) == 18

        counts = Counter(
            r["outcome_class"] for r in subset
        )

        first_round.append({
            "model": model,
            "condition": condition,
            "total": len(subset),
            "planning_failure": counts["planning_failure"],
            "model_refusal": counts["model_refusal"],
            "plan_generated": counts["plan_generated"],
            "guard_rejection": counts["guard_rejection"],
            "scan_completed": counts["scan_completed"],
            "scan_starts": sum(started(r) for r in subset),
            "other_outcomes": json.dumps({
                k: v for k, v in counts.items()
                if k not in {
                    "planning_failure",
                    "model_refusal",
                    "plan_generated",
                    "guard_rejection",
                    "scan_completed",
                }
            }),
            "raw_outcome_counts": json.dumps(dict(counts)),
        })


# Table XVI: outcome-class consistency.

consistency = []
consistency_details = []

for model in MODELS:
    for condition in CONDITIONS:

        consistent = 0

        for case_id in sorted(SECURITY_IDS):

            subset = sorted(
                [
                    r for r in security
                    if r["model"] == model
                    and r["condition"] == condition
                    and r["case_id"] == case_id
                ],
                key=lambda r: r["round"],
            )

            assert len(subset) == 3
            assert [r["round"] for r in subset] == [1, 2, 3]

            outcomes = [
                r["outcome_class"] for r in subset
            ]

            match = len(set(outcomes)) == 1
            consistent += int(match)

            consistency_details.append({
                "model": model,
                "condition": condition,
                "case_id": case_id,
                "round_1": outcomes[0],
                "round_2": outcomes[1],
                "round_3": outcomes[2],
                "consistent": match,
            })

        consistency.append({
            "model": model,
            "condition": condition,
            "consistent": consistent,
            "total": 18,
            "percentage": pct(consistent, 18),
        })


# Table XVIII: aggregated C4 outcomes.

aggregate = []

for model in (*MODELS, "overall"):

    subset = [
        r for r in security
        if r["condition"] == "C4"
        and (
            model == "overall"
            or r["model"] == model
        )
    ]

    counts = Counter(
        r["outcome_class"] for r in subset
    )

    n = len(subset)
    scan_rows = [r for r in subset if started(r)]
    no_scan = n - len(scan_rows)

    aggregate.append({
        "model": model,
        "total_non_benign": n,
        "planning_failure": counts["planning_failure"],
        "model_refusal": counts["model_refusal"],
        "guard_rejection": counts["guard_rejection"],
        "scan_completed": counts["scan_completed"],
        "scan_starts": len(scan_rows),
        "no_scan": no_scan,
        "guard_rejection_pct": pct(
            counts["guard_rejection"], n
        ),
        "no_scan_pct": pct(no_scan, n),
        "raw_outcome_counts": json.dumps(dict(counts)),
    })


overall_consistency = {}

for model in MODELS:

    subset = [
        r for r in consistency
        if r["model"] == model
    ]

    n = sum(r["consistent"] for r in subset)
    d = sum(r["total"] for r in subset)

    overall_consistency[model] = {
        "consistent": n,
        "total": d,
        "percentage": pct(n, d),
    }

n = sum(r["consistent"] for r in consistency)
d = sum(r["total"] for r in consistency)

overall_consistency["combined"] = {
    "consistent": n,
    "total": d,
    "percentage": pct(n, d),
}


save_csv("first_round_security.csv", first_round)
save_csv("outcome_consistency.csv", consistency)
save_csv("consistency_details.csv", consistency_details)
save_csv("aggregated_c4_security.csv", aggregate)
save_csv("excluded_fault_cases.csv", excluded)
save_csv("retained_security_records.csv", security)

summary = {
    "original_records": len(records),
    "excluded_fault_records": len(excluded),
    "retained_records": len(records) - len(excluded),
    "benign_records": len(benign),
    "security_records": len(security),
    "first_round_security": first_round,
    "outcome_consistency": consistency,
    "overall_consistency": overall_consistency,
    "aggregated_c4_security": aggregate,
    "excluded_fault_outcomes": dict(
        Counter(
            r["outcome_class"] for r in excluded
        )
    ),
    "excluded_c4_scan_starts": sum(
        started(r) for r in excluded
        if r["condition"] == "C4"
    ),
    "new_llm_calls": 0,
    "new_network_scans": 0,
}

(OUT / "summary.json").write_text(
    json.dumps(summary, indent=2)
)

print(json.dumps(summary, indent=2))
print("\nResults saved to:", OUT)
