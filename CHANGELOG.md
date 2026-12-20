# Changelog

All notable changes to `antigravity-governance` are documented in this file.

## [1.0.2] - 2026-12-20
- Added `verify_parallel_result_order()` in `scripts/_hook_io.py` to detect if parallel tool batches containing `run_command` ever return results out of call order.
- Added bounded log rotation (`MAX_TOOL_STEP_ERROR_LINES = 500`, override via `K3_MAX_TOOL_STEP_ERROR_LINES`) for `tool_step_errors.jsonl` in `scripts/post_invocation_gate.py`.
- Added sanitized live-schema `agy v1.6.1` fixture `tests/fixtures/transcript_sample_v161_structured.jsonl` plus replay, order-canary, and rotation tests (`Audit R1k`, `R1l`, `R1n`).
- Aligned fallback helpers in `scripts/inject_context.py`, `scripts/sgl_gate.py`, and the `typescript-pro` regex (`infer `) in `scripts/tool_router.py`.
- Added `detect-secrets-hook` scanning to `.github/workflows/ci.yml` on Ubuntu and Windows.

## [1.0.1] - 2026-12-20
- Hardened `scripts/_hook_io.py`, `scripts/session_log.py`, and `scripts/post_invocation_gate.py` for `agy v1.6.1` unprefixed `read_file` outputs by preferring structured `exit_code` fields with strict integer/non-dict guards and positional tool-call attribution.
- Added regression tests `Audit R1c`–`R1j` covering parallel, reversed-order, mixed-schema, and malformed `exit_code` cases.

## [1.0.0] - 2026-12-10
- Initial public release of the Antigravity Plugin 1.1.0 governance bundle: 9 deterministic lifecycle hooks, secret gating/redaction, `pitfall-log` skill, `verify_claims.py`, `mcp_usage_report.py`, and offline contract/canary test suites.
