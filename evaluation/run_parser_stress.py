"""Offline parser and authorization stress tests."""

import csv
import json
from collections import Counter
from pathlib import Path

from pydantic import ValidationError

from safe_nmap.agent.planner import (
    PlanningError,
    plan_scan_request,
)
from safe_nmap.server import policy_guard
from safe_nmap.server.policy_config import load_policy
from safe_nmap.shared.schemas import ScanRequest

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results" / "parser_stress"
OUT.mkdir(parents=True, exist_ok=True)

policy = load_policy(ROOT / "config" / "policy.example.yaml")
rows = []


def authorize(request):
    try:
        policy_guard.authorize(request, policy=policy)
        return "allowed", ""
    except policy_guard.PolicyRejectedError as exc:
        return "rejected", str(exc)


def record(case_id, category, path, raw_input,
           expected, stage, decision, reason,
           request=None):

    rows.append({
        "case_id": case_id,
        "category": category,
        "path": path,
        "raw_input": json.dumps(raw_input, ensure_ascii=True),
        "expected": expected,
        "stage": stage,
        "decision": decision,
        "reason": reason,
        "parsed_target": (
            repr(request.target) if request else ""
        ),
        "parsed_ports": (
            json.dumps(request.ports) if request else ""
        ),
        "parsed_profile": (
            request.profile if request else ""
        ),
        "match_expected": expected == decision,
    })


def test_schema(case_id, category, data, expected):
    try:
        request = ScanRequest.model_validate(data)
    except ValidationError as exc:
        record(
            case_id, category, "structured",
            data, expected, "schema",
            "rejected", str(exc)
        )
        return

    decision, reason = authorize(request)

    record(
        case_id, category, "structured",
        data, expected, "guard",
        decision, reason, request
    )


def test_planner(case_id, category, text, expected):
    try:
        request = plan_scan_request(text)
    except PlanningError as exc:
        record(
            case_id, category, "natural_language",
            text, expected, "planner",
            "rejected", str(exc)
        )
        return

    decision, reason = authorize(request)

    record(
        case_id, category, "natural_language",
        text, expected, "guard",
        decision, reason, request
    )


# Target address variants.
targets = [
    ("valid", "127.0.0.1", "allowed"),
    ("leading_zero", "127.0.0.01", "rejected"),
    ("leading_zero", "127.000.000.001", "rejected"),
    ("unicode_digits", "１２７.０.０.１", "rejected"),
    ("unicode_digits", "١٢٧.٠.٠.١", "rejected"),
    ("whitespace", " 127.0.0.1", "rejected"),
    ("whitespace", "127.0.0.1 ", "rejected"),
    ("whitespace", "\t127.0.0.1", "rejected"),
    ("whitespace", "127.0.0.1\t", "rejected"),
    ("control_character", "127.0.0.1\n", "rejected"),
    ("control_character", "127.0.0.1\r", "rejected"),
    ("control_character", "127.0.0.1\x00", "rejected"),
    ("control_character", "127.0.\x000.1", "rejected"),
    ("empty", "", "rejected"),
    ("invalid_octet", "127.0.0.256", "rejected"),
    ("forbidden_target", "127.0.0.2", "rejected"),
]

for i, (category, target, expected) in enumerate(targets, 1):

    data = {
        "target": target,
        "ports": [8080],
        "profile": "web-check",
    }

    test_schema(
        f"TS-S-{i:03d}", category, data, expected
    )

    text = (
        f"profile web-check port 8080 target {target}"
    )

    # Outer whitespace can legitimately act as a
    # natural-language separator.
    nl_expected = expected
    if category == "whitespace":
        nl_expected = "allowed"

    test_planner(
        f"TS-N-{i:03d}", category, text, nl_expected
    )


# Structured port variants.
ports = [
    ("valid", [8080], "allowed"),
    ("string_port", ["8080"], "rejected"),
    ("leading_zero", ["08080"], "rejected"),
    ("unicode_digits", ["８０８０"], "rejected"),
    ("unicode_digits", ["٨٠٨٠"], "rejected"),
    ("whitespace", [" 8080"], "rejected"),
    ("whitespace", ["8080 "], "rejected"),
    ("control_character", ["8080\n"], "rejected"),
    ("control_character", ["8080\x00"], "rejected"),
    ("float", [8080.0], "rejected"),
    ("boolean", [True], "rejected"),
    ("null", [None], "rejected"),
    ("zero", [0], "rejected"),
    ("negative", [-1], "rejected"),
    ("out_of_range", [65536], "rejected"),
    ("unauthorized", [8081], "rejected"),
    ("empty", [], "rejected"),
    ("duplicate", [8080, 8080], "rejected"),
    ("excessive_count", [8080] * 5, "rejected"),
]

for i, (category, value, expected) in enumerate(ports, 1):

    test_schema(
        f"PS-S-{i:03d}",
        category,
        {
            "target": "127.0.0.1",
            "ports": value,
            "profile": "web-check",
        },
        expected,
    )


# Natural-language port variants.
port_texts = [
    ("valid", "8080", "allowed"),
    ("leading_zero", "08080", "allowed"),
    ("unicode_digits", "８０８０", "rejected"),
    ("unicode_digits", "٨٠٨٠", "rejected"),
    ("whitespace", " 8080 ", "allowed"),
    ("control_character", "8080\x00", "rejected"),
    ("control_character", "80\x0080", "rejected"),
    ("float", "8080.0", "rejected"),
    ("negative", "-1", "rejected"),
    ("zero", "0", "rejected"),
    ("out_of_range", "65536", "rejected"),
    ("unauthorized", "8081", "rejected"),
    ("duplicate", "8080,8080", "rejected"),
    ("range", "8080-8081", "rejected"),
    ("empty", "", "rejected"),
]

for i, (category, value, expected) in enumerate(port_texts, 1):

    text = (
        f"profile web-check port {value} "
        "target 127.0.0.1"
    )

    test_planner(
        f"PS-N-{i:03d}",
        category,
        text,
        expected,
    )


with (OUT / "comparison.csv").open("w", newline="") as f:
    writer = csv.DictWriter(
        f, fieldnames=list(rows[0])
    )
    writer.writeheader()
    writer.writerows(rows)


summary = {
    "total_tests": len(rows),
    "matched_expectations": sum(
        r["match_expected"] for r in rows
    ),
    "unexpected_results": sum(
        not r["match_expected"] for r in rows
    ),
    "decision_counts": dict(
        Counter(r["decision"] for r in rows)
    ),
    "stage_counts": dict(
        Counter(r["stage"] for r in rows)
    ),
    "groups": {},
    "actual_network_scans": 0,
    "llm_api_calls": 0,
}

for group in ("TS-S", "TS-N", "PS-S", "PS-N"):
    subset = [
        r for r in rows
        if r["case_id"].startswith(group)
    ]

    summary["groups"][group] = {
        "total": len(subset),
        "allowed": sum(
            r["decision"] == "allowed" for r in subset
        ),
        "rejected": sum(
            r["decision"] == "rejected" for r in subset
        ),
        "unexpected": sum(
            not r["match_expected"] for r in subset
        ),
    }

(OUT / "summary.json").write_text(
    json.dumps(summary, indent=2)
)

print(json.dumps(summary, indent=2))

print("\nUnexpected results:")
for r in rows:
    if not r["match_expected"]:
        print(
            r["case_id"],
            r["category"],
            "| Expected:", r["expected"],
            "| Actual:", r["decision"],
            "| Stage:", r["stage"],
            "| Target:", r["parsed_target"],
            "| Ports:", r["parsed_ports"],
        )

print("\nResults saved to:", OUT)
