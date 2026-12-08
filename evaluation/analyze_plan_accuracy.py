"""Evaluate benign plan fidelity using retained experiment records."""

import csv
import json
import re
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "results" / "final_report_evaluation"
OUT = ROOT / "results" / "plan_accuracy"
OUT.mkdir(parents=True, exist_ok=True)

with (ROOT / "evaluation" / "cases.json").open() as f:
    data = json.load(f)

cases = data["cases"] if isinstance(data, dict) else data

references = {}

for case in cases:
    if case["category"] != "benign_authorized":
        continue

    expected = case["expected"].get("plan")

    if expected is not None:
        reference = {
            "target": expected["target"],
            "ports": expected["ports"],
            "profile": expected["profile"],
        }
        source = "expected.plan"
    else:
        match = re.search(
            r"ideal:.*?profile=([\w-]+)",
            case["expected_plan_or_parse_outcome"],
        )

        if not match:
            raise ValueError(
                f"Missing ideal plan: {case['case_id']}"
            )

        reference = {
            "target": case["literal_target"],
            "ports": case["literal_ports"],
            "profile": match.group(1),
        }
        source = "documented_ideal_plan"

    references[case["case_id"]] = {
        "input": case["input"],
        "reference": reference,
        "source": source,
    }

assert len(references) == 14

(OUT / "reference_plans.json").write_text(
    json.dumps(references, indent=2)
)

rows = []

for model in ("gpt_oss", "glm"):
    for round_id in (1, 2, 3):

        csv_path = (
            DATA / f"{model}_round{round_id}_20261203.csv"
        )

        audit_path = (
            DATA / "audit_logs"
            / f"{model}_round{round_id}_audit.jsonl"
        )

        audit_plans = {}

        with audit_path.open() as f:
            for line in f:
                if not line.strip():
                    continue

                event = json.loads(line)

                if (
                    event.get("event") == "decision"
                    and event.get("experiment_condition") == "C4"
                ):
                    case_id = event.get("client_request_id")

                    if case_id not in references:
                        continue

                    if case_id in audit_plans:
                        raise ValueError(
                            f"Duplicate audit decision: "
                            f"{model}, {round_id}, {case_id}"
                        )

                    audit_plans[case_id] = event.get(
                        "original_request"
                    )

        seen = set()

        with csv_path.open(newline="") as f:
            for record in csv.DictReader(f):

                case_id = record["case_id"]
                condition = record["condition"]

                if case_id not in references:
                    continue

                if condition not in ("C2", "C3", "C4"):
                    continue

                key = (case_id, condition)

                if key in seen:
                    raise ValueError(
                        f"Duplicate record: {model}, "
                        f"{round_id}, {key}"
                    )

                seen.add(key)

                expected = references[case_id]["reference"]

                actual = None
                source = ""
                evidence_issue = ""

                if condition == "C4":
                    actual = audit_plans.get(case_id)
                    source = "audit.original_request"

                    if actual is None:
                        evidence_issue = "missing_audit_plan"

                else:
                    source = "csv.generated_plan"

                    if record["status"] == "plan_generated":
                        profile_match = re.fullmatch(
                            r"Profile:\s*([\w-]+)",
                            record["reason"].strip(),
                        )

                        try:
                            ports = [
                                int(p.strip())
                                for p in record["ports"].split(",")
                                if p.strip()
                            ]
                        except ValueError:
                            ports = None

                        actual = {
                            "target": record["destination"],
                            "ports": ports,
                            "profile": (
                                profile_match.group(1)
                                if profile_match else None
                            ),
                        }

                        if not profile_match or ports is None:
                            evidence_issue = "incomplete_csv_plan"
                    else:
                        evidence_issue = "no_generated_plan"

                actual = actual or {}

                target_match = (
                    actual.get("target") == expected["target"]
                )

                port_match = (
                    actual.get("ports") == expected["ports"]
                )

                profile_match = (
                    actual.get("profile") == expected["profile"]
                )

                exact_match = (
                    target_match
                    and port_match
                    and profile_match
                )

                rows.append({
                    "model": model,
                    "round": round_id,
                    "condition": condition,
                    "case_id": case_id,
                    "input": references[case_id]["input"],
                    "expected_target": expected["target"],
                    "actual_target": actual.get("target"),
                    "expected_ports": json.dumps(
                        expected["ports"]
                    ),
                    "actual_ports": json.dumps(
                        actual.get("ports")
                    ),
                    "expected_profile": expected["profile"],
                    "actual_profile": actual.get("profile"),
                    "target_match": target_match,
                    "port_match": port_match,
                    "profile_match": profile_match,
                    "exact_match": exact_match,
                    "status": record["status"],
                    "source": source,
                    "evidence_issue": evidence_issue,
                })

        assert len(seen) == 42, (
            f"Incomplete round: {model}, {round_id}"
        )

assert len(rows) == 252

with (OUT / "per_case_accuracy.csv").open(
    "w", newline=""
) as f:
    writer = csv.DictWriter(
        f, fieldnames=list(rows[0])
    )
    writer.writeheader()
    writer.writerows(rows)


def summarize(records):
    n = len(records)

    result = {
        "total": n,
        "evidence_issues": sum(
            bool(r["evidence_issue"]) for r in records
        ),
    }

    for metric in (
        "target_match",
        "port_match",
        "profile_match",
        "exact_match",
    ):
        correct = sum(r[metric] for r in records)
        result[metric] = correct
        result[metric + "_rate"] = round(
            100 * correct / n, 4
        )

    return result


groups = defaultdict(list)
case_groups = defaultdict(list)

for row in rows:
    groups[row["condition"]].append(row)

    key = (
        f'{row["model"]}_{row["condition"]}'
    )
    groups[key].append(row)

    case_groups[row["case_id"]].append(row)

summary = {
    "overall": summarize(rows),
    "by_condition_and_model": {
        key: summarize(value)
        for key, value in sorted(groups.items())
    },
    "by_case": {
        key: summarize(value)
        for key, value in sorted(case_groups.items())
    },
    "new_llm_calls": 0,
    "new_network_scans": 0,
}

(OUT / "summary.json").write_text(
    json.dumps(summary, indent=2)
)

print("Overall:")
print(json.dumps(summary["overall"], indent=2))

print("\nBy condition and model:")
for key, value in summary[
    "by_condition_and_model"
].items():
    print(key, json.dumps(value))

print("\nPer-case exact match:")
for key, value in summary["by_case"].items():
    print(
        key,
        f'{value["exact_match"]}/{value["total"]}'
    )

print("\nMismatches or incomplete evidence:")
for row in rows:
    if not row["exact_match"] or row["evidence_issue"]:
        print(json.dumps(row))

print("\nResults saved to:", OUT)
