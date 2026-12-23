# Changelog

All notable changes to `antigravity-governance` are documented in this file.

## [1.0.3] - 2026-12-22
- **Security**: Multi-line and JSON-escaped PEM private key body redaction in `secret_gate.py`; prefixed env-var assignment matching (`GEMINI_API_KEY=`, `DB_PASSWORD=`, etc.) and tightened `$` exemption; recursive dict/list redaction with `respect_allowlist=False` in `secret_output_guard.py` (expanded `hooks.json` `PostToolUse` matcher); hardened `clean_prompt_text()` against tag-wrapping and spoofed `</SYSTEM_MESSAGE>`.
- **SGL Safety Gate**: Exact `/` workspace boundary + `posixpath.normpath` depth checks, shell wrapper unwrapping (`bash -c`, `pwsh -Command`, `cmd /c`, `sudo`, `env`, `xargs`, `find -delete`), `git -c` / `+HEAD` / `--delete` force-push coverage, broadened `SOUL-LOCK`, `run_workflow`, inline Python/Node, and credential guards, bounded God Node transcript checks, and locked `god_node_ack.json`.
- **Concurrency & Telemetry**: Per-path `RLock` + fsync atomic writes (no in-place truncation) + `append_jsonl_bounded()` with `ensure_ascii=True` and `\n`-safe splitting across `post_invocation_gate.py`, `session_log.py`, `tool_router.py`, `mcp_redirect.py`, `skill_open_logger.py`, and `inject_pitfalls.py`; fixed `K3_MAX_TOOL_STEP_ERROR_LINES<=0` fallback, out-of-order structured exit attribution, artifact traversal, and newline trivial-command bypass; secret redaction before logging; URL hostname loopback validation.
- **Privacy, Tests & CI**: Scrubbed personal medical terms from `tool_router.py`, replaced live Oct 23 fixtures with synthetic anonymized fixtures (removed unused duplicate `transcript_sample_ide_main_turn.jsonl`), synced strict protojson validator across all 9 hooks, hardened `verify_claims.py` (section lookup, word-boundary version check, `<10`-char exempt check, exit `2` config errors), added `derive` + `coverage` examples, and pinned GitHub Actions SHAs + `numpy==2.5.5` + `detect-secrets==1.5.0` + chunked secret scan + manifest/claims checks in CI.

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
