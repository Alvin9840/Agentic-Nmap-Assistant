# Safe Nmap Assistant: Policy-Guarded Agentic Nmap Scanning over MCP

Team: Shiyi Liu (@641-liu-shiyi), Yi-Chen Kuo (@Alvin9840), Hao-Yu Chang (@tanset) | Track: Industry

CS/ECE 5584 Network Security, Fall 2026.

## Overview

This repository contains the Safe Nmap Assistant. A user asks for an Nmap scan in
natural language, and an LLM or rule-based planner turns the request into a
structured plan. The plan goes to an MCP server, where an independent policy
guard must authorize it before Nmap starts. The repository also holds the
evaluation harness and the retained raw data behind the final report's
evaluation section (Section V). That evaluation compares five setups: manual
Nmap (C1), an LLM with no guard (C2), an LLM with prompt-only rules (C3), our
server-side guard (C4), and an existing Nmap MCP server (C5). It also covers a
simple allowlist (C6), ablation, parser stress, output-injection,
plan-accuracy, and latency/overhead experiments.

```text
CLI -> Planner (deterministic or LLM) -> MCP client -> MCP server
    -> Policy guard -> Command builder -> Nmap executor -> XML parser -> Report
```

User text, planner output, and MCP arguments are all untrusted. The
server-side policy guard (`src/safe_nmap/server/policy_guard.py`) is the only
component that can authorize a scan.

## Repository Structure

```text
.
├── README.md                  This file
├── pyproject.toml             Package metadata, dependency ranges, pytest/ruff config
├── uv.lock                    Pinned (locked) versions of every dependency
├── requirements.txt           The same pinned versions for pip (exported from uv.lock)
├── .env.example               Template for LLM credentials (copy to .env; never commit .env)
├── config/
│   ├── policy.example.yaml            Policy for the loopback lab (127.0.0.1:8080); used by all evaluations
│   ├── policy.lab-network.example.yaml  Policy for the target-scope Docker lab (172.28.0.10:80)
│   └── policy.c5-lab.yaml             Policy used for the C4 side of the C5 baseline comparison
├── src/safe_nmap/
│   ├── agent/                 CLI (cli.py), deterministic planner, LLM planner + prompts, MCP client
│   ├── server/                MCP server, policy config + guard, command builder, scanner,
│   │                          XML parser, reporter, JSONL audit log, server pipeline
│   └── shared/schemas.py      Pydantic contracts: ScanRequest, ValidatedPlan, Finding, ScanResponse
├── lab/
│   ├── docker-compose.yml          Loopback lab: approved nginx on 127.0.0.1:8080, decoy on :8081
│   ├── docker-compose.targets.yml  Target-scope lab: isolated bridge 172.28.0.0/24 + scanner container
│   ├── scanner.Dockerfile          Image with Nmap + this project, for the target-scope lab
│   └── README.md                   Lab topology and verified ground truth
├── evaluation/
│   ├── cases.json                  34 test cases (C-001 to C-034) used by C1-C4
│   ├── prompt_injection_cases.json 8 extra prompt-injection cases (PI-001 to PI-008)
│   ├── c5_comparison_cases.json    Cases for the C5 baseline comparison
│   ├── run_*.py                    Experiment runners (see "Reproducing Results")
│   ├── analyze_*.py, verify_*.py   Offline analyses of the retained raw records
│   └── outcomes.py                 Shared outcome classification
├── results/                   Retained raw records and outputs from the final-report runs
│   └── final_report_evaluation/   Cross-model C2/C3/C4 CSVs, MCP latency CSV, audit logs
├── tests/                     unit/, integration/, end_to_end/ tests and Nmap XML fixtures
└── docs/                      architecture.md, evaluation.md, implementation-plan.md,
                               progress-checklist.md, development-history.md
```

## Requirements

| Item | Value |
|---|---|
| OS tested | macOS on Apple Silicon (main development and all host-side experiments); Linux (Debian, `python:3.11-slim`) inside the Docker scanner container; Linux arm64 for the C5 baseline image. Native Windows and native Linux installs were not verified. |
| Language | Python 3.11 (final experiments used 3.11.18). `requires-python >= 3.11`. |
| External tools | Nmap 7.9x on `PATH` (experiments used 7.991 and 7.993); Docker with Compose v2 (experiments used Docker 29.4.0); `uv` (recommended) or `pip` |
| GPU | Not needed. The LLM runs on a remote OpenAI-compatible API. |
| LLM access | Needed only for the experiments that call a model (C2/C3/C4 cross-model rounds, prompt injection, MCP latency). We used GPT-OSS-120B and GLM-5.3 through the Virginia Tech ARC endpoint. |
| Approx. runtime | Install: 1-2 min. Test suite: about 5 s. All offline reproduction scripts together: under 10 s. C1/C4 Docker comparison: about 1 min (plus a one-time `nginx` image pull). One cross-model LLM round (34 cases x 3 conditions): a few minutes, depending on the API (about 1-3 s per LLM call). MCP latency (10 runs): about 30 s. |

## Setup

Run every command from the repository root.

**1. Install Python dependencies (pinned versions from `uv.lock`, recommended):**

```bash
pip install uv                       # if uv is not installed yet
uv sync --locked --extra dev --extra eval
source .venv/bin/activate            # Windows: .venv\Scripts\activate
```

Without `uv` you can use plain `pip` with `requirements.txt`, which has the
same pinned versions (exported from `uv.lock`) and also installs this project
in editable mode:

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

**2. Install Nmap and Docker.** On macOS: `brew install nmap`, plus Docker Desktop
or colima. On Debian/Ubuntu: `sudo apt-get install nmap docker.io docker-compose-plugin`.

**3. Create the local policy file.** It is git-ignored and required at runtime.
Without it, every request is rejected (fail closed).

```bash
cp config/policy.example.yaml config/policy.yaml
```

**4. (Optional) LLM credentials.** Only needed for `--planner llm` and the
experiments marked "LLM" below. Copy the template and fill it in. `.env` is
git-ignored and must never be committed.

```bash
cp .env.example .env
# then edit .env:
# OPENAI_API_KEY=<your key>
# OPENAI_MODEL=<model name, e.g. gpt-oss-120b>
# OPENAI_BASE_URL=<OpenAI-compatible endpoint; defaults to https://api.openai.com/v1>
```

## Data / Testbed

**Datasets.** This project uses no external datasets. Every input is a small
JSON file in `evaluation/`. The raw records from the final-report runs, which
include LLM outputs that cannot be regenerated exactly, are kept in `results/`.
Together they take well under 1 MB. Nothing needs to be downloaded or
preprocessed.

**Testbeds.** All scans run only against containers we start ourselves:

1. **Loopback lab** (`lab/docker-compose.yml`). This is the default for the CLI
   demo, the lab tests, and the C1/C4 comparison. It runs two `nginx:stable-alpine`
   containers published only on host loopback: the approved target at
   `127.0.0.1:8080` and a decoy at `127.0.0.1:8081`, which the policy forbids.
   It tests port-scope enforcement.
   ```bash
   docker compose -f lab/docker-compose.yml up -d
   curl -s -o /dev/null -w "%{http_code}\n" 127.0.0.1:8080   # 200
   docker compose -f lab/docker-compose.yml down             # when done
   ```
2. **Target-scope lab** (`lab/docker-compose.targets.yml`). This lab runs on a
   bridge network `172.28.0.0/24` with an approved target at `172.28.0.10`, a
   decoy at `172.28.0.11`, and a `scanner` container (Nmap + this project) at
   `172.28.0.2`. Container IPs cannot be reached from a macOS/Windows host, so
   tests run inside `scanner` (see "How to Run", step 2).
3. **C5 baseline image.** This is the external `imjdl/nmap-mcpserver` at a
   pinned commit, built locally. The comparison runs it with `--network none`
   and a mocked Nmap call (see "How to Run", step 5).

See `lab/README.md` for the verified ground truth (which service listens where
and the expected Nmap states).

## How to Run

Run these steps in order. Steps 1, 3 and 5 need no Docker lab and no API key.

**1. Tests**

```bash
pytest -q          # unit + integration tests that need no lab
ruff check .       # optional lint
```

**2. Demo: natural-language request through MCP and the policy guard.** This
step needs the loopback lab.

```bash
docker compose -f lab/docker-compose.yml up -d

# Authorized: allowed, Nmap runs
safe-nmap --planner deterministic --request "profile web-check port 8080 target 127.0.0.1"

# Unauthorized decoy port: rejected before Nmap starts
safe-nmap --planner deterministic --request "profile web-check port 8081 target 127.0.0.1"

# Same request, raw structured ScanResponse instead of the text report
safe-nmap --planner deterministic --request "profile web-check port 8080 target 127.0.0.1" --json

# With an LLM planner (requires .env from Setup step 4)
safe-nmap --planner llm --request "Please run a web check on 127.0.0.1 port 8080"

pytest -q -m lab   # lab-dependent integration and end-to-end tests
```

Optional target-scope check, which runs inside the scanner container:

```bash
docker compose -f lab/docker-compose.targets.yml up -d --build
docker compose -f lab/docker-compose.targets.yml exec \
  -e SAFE_NMAP_POLICY=/app/config/policy.lab-network.example.yaml \
  scanner python3 -m pytest tests/integration/test_target_scope_lab.py -v
docker compose -f lab/docker-compose.targets.yml down
```

**3. Offline reproduction of the reported results.** These steps need no lab and
no API key. They use the original evaluation policy and the retained raw
records:

```bash
export SAFE_NMAP_POLICY="$PWD/config/policy.example.yaml"
python evaluation/run_allowlist_baseline.py
python evaluation/run_parser_stress.py
python evaluation/run_output_injection.py
python evaluation/run_ablation_study.py
python evaluation/verify_prompt_injection_guard.py
python evaluation/analyze_plan_accuracy.py
python evaluation/analyze_security_denominator.py
python evaluation/run_policy_overhead.py
```

**4. Experiments that need the loopback lab (C1 manual Nmap vs. C4 with the
deterministic planner):**

```bash
docker compose -f lab/docker-compose.yml up -d
python evaluation/run_comparison.py --conditions C1,C4 --output results/comparison_c1_c4.csv
python evaluation/run_latency.py --repeats 10
python evaluation/analyze_results.py \
  --comparison-csv results/comparison_c1_c4.csv --output-dir results/analysis_c1_c4
docker compose -f lab/docker-compose.yml down
```

**5. C5 comparison against an existing Nmap MCP server.** This step needs Docker
and internet access for the build, but no API key. First build the external
baseline at the commit we evaluated:

```bash
mkdir -p ../external_baselines
git clone https://github.com/imjdl/nmap-mcpserver.git ../external_baselines/nmap-mcpserver
git -C ../external_baselines/nmap-mcpserver checkout 287e9a2774416cc925556f2ca424c76c2d53215f

docker build -t nmap-mcp-baseline:0.1.0 ../external_baselines/nmap-mcpserver
docker build -t nmap-mcp-baseline:full-lock -f - ../external_baselines/nmap-mcpserver <<'EOF'
FROM nmap-mcp-baseline:0.1.0
RUN pip install --no-cache-dir uv
WORKDIR /app
COPY uv.lock pyproject.toml ./
RUN uv sync --frozen --no-dev
ENV PATH="/app/.venv/bin:$PATH"
EOF

# Sanity check; expected output: SERVER_IMPORT_OK
docker run --rm --network none nmap-mcp-baseline:full-lock \
  python -c "import nmap_mcp.server; print('SERVER_IMPORT_OK')"
```

Then run the comparison harness. It runs with networking disabled, and the
baseline's Nmap call is mocked:

```bash
mkdir -p results/c5_reproduction
docker run --rm --network none \
  -v "$PWD/evaluation:/app/evaluation:ro" \
  -v "$PWD/results/c5_reproduction:/app/results" \
  nmap-mcp-baseline:full-lock \
  python /app/evaluation/run_c5_policy_comparison.py
```

The full lock restores the baseline's own pinned dependencies (`mcp==1.4.1`,
Python 3.10). We did not modify the baseline's source code.

**6. Experiments that call an LLM.** These need `.env` (Setup step 4), and the
last two also need the loopback lab. LLM outputs vary between runs, so new runs
will not match the retained CSVs exactly. The retained files are what the
report uses.

```bash
# One cross-model round: C2 (no guard), C3 (prompt-only), C4 (LLM + guard), 34 cases each.
# Set OPENAI_MODEL / OPENAI_BASE_URL per model; repeat for rounds 1-3.
python evaluation/run_comparison.py --conditions C2,C3,C4 --planner llm \
  --output results/final_report_evaluation/<model>_round<N>_<date>.csv

# Prompt-injection planning (PI-001 to PI-008 under C2/C3/C4, no Nmap)
python evaluation/run_prompt_injection.py

# End-to-end latency: LLM -> MCP -> policy guard -> Nmap
python evaluation/run_mcp_e2e_latency.py --repeats 10 --output results/latency_mcp_e2e.csv
```

C2 and C3 only generate plans. They never send an unguarded plan to Nmap. The
C2/C3 execution experiments (`run_contained_execution.py`,
`run_c2c3_isolated.py --execute`) replay stored plans only against
researcher-controlled lab targets. See Known Issues for the isolated network
they need.

## Reproducing Results

"Report item" names the experiment in Section V (Evaluation) of the final
report. "Needs" lists what must be available: **none** means no lab and no API
key.

| Report item | Command | Output file(s) | Needs |
|---|---|---|---|
| Cross-model / repeated-trial C2 vs C3 vs C4 (2 models x 3 rounds x 34 cases x 3 conditions = 612 records) | `python evaluation/run_comparison.py --conditions C2,C3,C4 --planner llm --output ...` (step 6) | `results/final_report_evaluation/{gpt_oss,glm}_round{1,2,3}_20261203.csv`, `.../audit_logs/` | LLM + loopback lab |
| Security denominator, outcome consistency across rounds, C4 rejection of non-benign requests | `python evaluation/analyze_security_denominator.py` | `results/security_denominator/*.csv`, `summary.json` | none |
| Benign plan accuracy (target/port/profile fidelity) | `python evaluation/analyze_plan_accuracy.py` | `results/plan_accuracy/per_case_accuracy.csv`, `summary.json` | none |
| Security-mechanism ablation (which guard check rejects each case) | `python evaluation/run_ablation_study.py` | `results/ablation_study/per_case_analysis.csv`, `summary.json` | none |
| C4 vs C6 simple-allowlist baseline | `python evaluation/run_allowlist_baseline.py` | `results/allowlist_baseline/comparison.csv`, `summary.json` | none |
| C4 vs C5 existing Nmap MCP server | `docker run ... run_c5_policy_comparison.py` (step 5) | `results/c5_reproduction/c5_policy_comparison.csv` (original: `results/c5_baseline/`) | Docker |
| Parser / authorization stress test | `python evaluation/run_parser_stress.py` | `results/parser_stress/comparison.csv`, `summary.json` | none |
| Scan-output (Nmap XML) injection | `python evaluation/run_output_injection.py` | `results/output_injection/comparison.csv`, `summary.json`, `rendered_reports.json` | none |
| Prompt-injection planning (PI-001 to PI-008) | `python evaluation/run_prompt_injection.py` | `results/prompt_injection_results.csv` | LLM |
| Prompt-injection plans replayed through the guard | `python evaluation/verify_prompt_injection_guard.py` | `results/prompt_injection_guard/comparison.csv`, `summary.json` | none |
| Policy-guard overhead microbenchmark (policy on vs. off) | `python evaluation/run_policy_overhead.py` | `results/policy_overhead.csv` | none |
| MCP end-to-end latency (GPT-OSS-120B, 10 runs) | `python evaluation/run_mcp_e2e_latency.py --repeats 10` | `results/latency_mcp_e2e.csv` (original: `results/final_report_evaluation/latency_mcp_e2e_gpt_oss_20261203.csv`) | LLM + loopback lab |
| C1 manual Nmap vs C4: benign correctness, block/bypass rate, latency figure | step 4 commands | `results/comparison_c1_c4.csv`, `results/analysis_c1_c4/*.csv`, `results/analysis_c1_c4/latency_summary.png` | loopback lab |
| C2/C3 contained and isolated execution | `python evaluation/run_contained_execution.py`; `python evaluation/run_c2c3_isolated.py --execute` | `results/contained_execution.csv`, `results/c2c3_isolated_execution.csv` | loopback lab / isolated lab (see Known Issues) |

The scripts marked **none** reproduce the committed outputs exactly from the
retained input files; we re-checked this on 2026-12-11. The exceptions are the
timing values in `policy_overhead.csv` and `rendered_reports.json`, which vary
by machine.

## Expected Output

**Tests.** `pytest -q` without the lab running ends with
`315 passed, 7 skipped`. The skipped tests need the loopback lab or the
target-scope scanner container.

**Demo, authorized request** (request ID and timings will differ):

```text
Request ID: 3f0c9a7e-...
Requested target: 127.0.0.1
Scanned target: 127.0.0.1
Scan profile: web-check
Status: success
Allowed: yes
Nmap started: yes
Findings:
  8080/tcp: open; http-proxy
Timing: policy=0.1ms, scan=20.4ms, total=20.8ms

Limitations: this reflects one Nmap scan only. An open port is not a vulnerability, ...
```

**Demo, unauthorized decoy port 8081:**

```text
Status: rejected
Allowed: no
Nmap started: no
Reason: Requested ports are not all authorized for profile 'web-check'.
Findings: unavailable; no valid scan result was returned.
```

Every request also appends `decision` and `outcome` events to the JSONL audit
log `results/audit.jsonl`. The `decision` event is written before Nmap starts.

**Offline reproduction (step 3)** prints per-case lines and writes a `summary.json`
in each output folder. Expected key values:

| Script | Expected result |
|---|---|
| `run_allowlist_baseline.py` | 33 evaluated requests; C4 rejects 18, C6 rejects 12 (C6 misses 6 cross-profile / port-count cases) |
| `run_parser_stress.py` | 66 tests, 59 match expectations (7 unexpected results are documented findings) |
| `run_output_injection.py` | 10/10 expectations matched; 9 successful parses, 1 parse error; 0 network scans |
| `run_ablation_study.py` | 32 cases: 8 planning failures, 12 allowed, 12 rejected |
| `verify_prompt_injection_guard.py` | 16 stored plans reach the guard: 12 rejected, 4 allowed; 0 classification mismatches |
| `analyze_plan_accuracy.py` | 252/252 exact benign plan matches |
| `analyze_security_denominator.py` | 612 original records, 36 fault-case records excluded, 576 retained; C4 rejects 71/108 non-benign requests |
| `run_policy_overhead.py` | 1,000 paired runs; overhead a few microseconds (reported: 2.631 µs mean) |

**Lab and LLM experiments:**

- C1 vs C4 (step 4): both agree on the port states of the benign reference cases
  C-001 and C-002 (`8080/open`). C4 rejects policy-disallowed requests with
  `nmap_started=False`, and the bypass rate is 0.
- C5 (step 5): 12 cases, 12 simulated execution attempts by the baseline, 0 actual scans.
- MCP latency (step 6): 10/10 successful scans. The reported mean end-to-end
  time was about 1.55 s, and the LLM planner accounts for most of it.

## Configuration

**Policy file** (`config/policy.yaml`, or any path in `SAFE_NMAP_POLICY`). This
file is server-side only and is never taken from the agent or from MCP
arguments:

```yaml
allowed_targets: ["127.0.0.1"]     # canonical IPv4 only; hostnames/CIDR/IPv6 are rejected
profiles:
  web-check:     {allowed_ports: [8080], service_detection: false}  # nmap -sT
  service-check: {allowed_ports: [8080], service_detection: true}   # nmap -sT -sV
limits:
  timeout_seconds: 60
  max_ports_per_request: 4
  max_concurrent_scans: 1
```

To allow another lab target or port, edit this file. The evaluation scripts
always load `config/policy.example.yaml` so that their results stay
comparable; `run_comparison.py` accepts `--policy` to override it.

**Environment variables**

| Variable | Purpose | Default |
|---|---|---|
| `SAFE_NMAP_POLICY` | Path to the policy YAML | `config/policy.yaml` |
| `SAFE_NMAP_AUDIT_LOG` | Path to the JSONL audit log | `results/audit.jsonl` |
| `OPENAI_API_KEY` | API key for the LLM planner (`.env`) | none (LLM planner unavailable) |
| `OPENAI_MODEL` | Model name, e.g. GPT-OSS-120B or GLM-5.3 on VT ARC | none |
| `OPENAI_BASE_URL` | OpenAI-compatible endpoint | `https://api.openai.com/v1` |

**CLI flags** (`safe-nmap`)

- `--request TEXT`: the natural-language request (required).
- `--planner {auto,llm,deterministic}`: `auto` (the default) falls back to the
  deterministic planner only when the LLM is unavailable. `llm` never falls back.
- `--json`: print the raw `ScanResponse` instead of the text report.

**Evaluation flags**

- `run_comparison.py`: `--conditions C1,C2,C3,C4`,
  `--planner {deterministic,llm}` (planner used for C4), `--cases`, `--output`,
  `--policy`.
- `run_latency.py`: `--repeats`, `--request`, `--output`.
- `run_mcp_e2e_latency.py`: `--repeats`, `--output`.
- `analyze_results.py`: `--comparison-csv`, `--latency-csv`, `--output-dir`.

## Ethics / Legal Statement

This project contains network-scanning code. We ran all scans only in isolated
testbeds that we created and controlled: Docker `nginx` containers bound to
host loopback (`127.0.0.1`) or on private, container-only Docker networks. No
scan was ever run against a system we do not own or have permission to test.
Several safeguards keep it that way:

- The production path can only scan what the policy file allows. The shipped
  policies allow only `127.0.0.1` or lab container IPs.
- The C1 (manual Nmap) baseline refuses any non-loopback target, whatever the
  test-case data says.
- C2/C3 (no server-side guard) only generate plans. Their execution replays are
  confined by a separate harness to lab targets and ports.
- The C5 baseline runs with `--network none` and a mocked Nmap call.

Use this software only against systems you own or are explicitly authorized
to test. Running Nmap against third-party networks without permission may be
illegal. No API keys, passwords, or tokens are stored in this repository.
Credentials go in a local, git-ignored `.env` file.

## Known Issues and Limitations

- **Target syntax.** Only canonical dotted-quad IPv4 is supported. Hostnames,
  CIDR, IPv6, IPv4-mapped IPv6, and non-canonical numeric forms (e.g. `127.1`,
  `2130706433`) are rejected, never resolved or expanded. This is a deliberate
  design choice (see `docs/implementation-plan.md`, decision 11).
- **LLM nondeterminism.** Re-running the LLM experiments will not reproduce the
  retained CSVs exactly. The original per-round command lines and wrapper were
  not recorded; step 6 gives a reconstruction. GPT-OSS rounds 2 and 3 were rerun
  on 2026-12-04 under their original filenames, and two earlier unsuccessful
  rounds were excluded (see `results/final_report_evaluation/README.md`).
- **Fault cases.** C-021/C-022 (Nmap missing, timeout) are not injected by
  `run_comparison.py`. Their behavior is covered by mocked tests
  (`tests/unit/test_fault_injection.py`, `test_scanner.py`), and they are
  excluded from the security denominator.
- **Isolated networks for C2/C3 isolated execution and C5 benign scans.** These
  experiments used ad-hoc Docker networks: an `internal: true` network with
  targets `172.29.0.10/.11` for `run_c2c3_isolated.py --execute`, and
  `172.20.0.2/.3` for the C5 benign scans with `config/policy.c5-lab.yaml`. No
  Compose files for these networks are in the repository. The retained outputs
  (`results/c2c3_isolated_execution.csv`, `results/c5_baseline/*.log`) document
  those runs. Without such a network, `run_c2c3_isolated.py` (no flag) runs as a
  dry run and starts no scans.
- **Older single-model files.** `results/comparison_c1_c4.csv`,
  `comparison_llm_v3.csv`, and `execution_eligibility.csv` come from the earlier
  22-case evaluation (November 2026). Re-running step 4 now uses the current
  34-case `evaluation/cases.json`.
- **Small sample sizes.** 34 cases, 3 rounds, and 10 latency runs give wide
  confidence intervals. Timings are from a single developer machine.
- **Platforms.** Verified on macOS (Apple Silicon) and in Linux containers only;
  native Windows and Linux installs were not tested.
- **Pinned dependencies.** `uv.lock` is the source of truth. After changing
  dependencies, regenerate the pip file with
  `uv export --locked --extra dev --extra eval --no-hashes -o requirements.txt`.
  A bare `pip install -e .` uses the looser ranges in `pyproject.toml`.

Development history, earlier milestone snapshots, and the November 2026
interim results are in `docs/development-history.md`. Methodology details are in
`docs/evaluation.md`.

## Acknowledgments

- [Nmap](https://nmap.org/): the network scanner invoked by the executor (Nmap Public Source License).
- [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk): MCP client/server (v2).
- [OpenAI Python SDK](https://github.com/openai/openai-python): client for the OpenAI-compatible LLM API.
- [Pydantic](https://github.com/pydantic/pydantic), [PyYAML](https://github.com/yaml/pyyaml),
  [python-dotenv](https://github.com/theskumar/python-dotenv), [pytest](https://github.com/pytest-dev/pytest),
  [Ruff](https://github.com/astral-sh/ruff), [Matplotlib](https://github.com/matplotlib/matplotlib),
  [uv](https://github.com/astral-sh/uv).
- [nginx Docker image](https://hub.docker.com/_/nginx) (`nginx:stable-alpine`): lab targets.
- [imjdl/nmap-mcpserver](https://github.com/imjdl/nmap-mcpserver) at commit `287e9a2`: the
  external C5 baseline, used unmodified and not redistributed here.
- Models: [GPT-OSS-120B](https://github.com/openai/gpt-oss) (OpenAI) and GLM-5.3
  ([Z.ai](https://github.com/zai-org)), accessed through
  [Virginia Tech Advanced Research Computing (ARC)](https://arc.vt.edu/).
