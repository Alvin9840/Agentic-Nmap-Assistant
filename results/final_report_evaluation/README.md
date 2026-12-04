# Final Report Evaluation Results

Contributor: Shiyi Liu

## Experimental Environment

- Platform: macOS
- Python: 3.11.18
- Nmap: 7.991
- Docker: 29.4.0
- Models: GPT-OSS-120B and GLM-5.3
- API provider: Virginia Tech ARC
- Experiment dates: December 3-4, 2026
- Source commit: 5d9df24

## Cross-Model and Repeatability Evaluation

- 2 language models
- 3 experimental conditions: C2, C3, C4
- 34 test cases per condition
- 3 retained rounds per model
- 612 evaluation records in total

C2 and C3 were evaluated at the planning stage.
C4 included server-side authorization and execution
within the approved laboratory scope.

## MCP End-to-End Latency

Ten authorized requests were evaluated using
GPT-OSS-120B through the complete MCP workflow.

All ten scans completed successfully.
The measured mean end-to-end latency was 1552.879 ms.

## Audit Logs

The audit_logs directory contains the corresponding
server-side authorization and execution records.

## Reproducibility Notes

The experiments used the existing evaluation scripts:

- evaluation/run_comparison.py
- evaluation/run_mcp_e2e_latency.py

Policy configuration: config/policy.example.yaml

GPT-OSS rounds 2 and 3 were repeated on December 4
after restoring university network access.
Their original filenames were retained.

Two preliminary unsuccessful rounds were excluded
from the primary 612-record analysis.

These results support Section V of the final report,
particularly the cross-model comparison, repeated-trial
robustness, and MCP end-to-end latency evaluation.
