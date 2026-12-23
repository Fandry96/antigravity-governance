# Antigravity Governance (`antigravity-governance`)

**9 deterministic lifecycle hooks, secret gating & redaction, self-accumulating pitfall memory, and a cross-platform offline contract test suite (`v1.0.3`, native Antigravity `hooks.json` named-map schema).**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Antigravity Plugin 1.1.0](https://img.shields.io/badge/Antigravity-Plugin%201.1.0-blue.svg)]()

---

## Why This Exists (Real Agent Failure Modes Prevented)

1. **Secrets entering the prompt (`secret_gate.py`)**: Terminates Turn-0 prompts before model egress when API keys, private PEM headers, unquoted `.env` secrets, or DB URIs are pasted (even past spoofed `</USER_REQUEST>` tags).
2. **Secrets leaking via tool output (`secret_output_guard.py`)**: Uses `PostToolUse` `overwriteResult` to redact credentials from file reads or command stdout **before the LLM sees them**.
3. **Edit-to-test hallucination (`session_log.py` + `post_invocation_gate.py`)**: Blocks conversation Stop when source files were edited without a passing verification command—preferring structured `exit_code` fields and positional tool-call attribution so even `agy v1.6.1+` unprefixed `read_file` outputs quoting `"Command exited with code 0."` cannot spoof a passing test run.
4. **Silently failing hooks (`test_hooks.py`)**: Under Antigravity `agy v1.5.25+` / App `v2.39.0`, crashing or returning `{}` from `PreToolUse` fails open. Every gate enforces strict protojson schemas (`allow` / `deny` / `ask` / `force_ask`) verified on Ubuntu & Windows CI.
5. **Amnesia across sessions (`inject_context.py` + `pitfall-log`)**: Injects recent `.agents/pitfalls.md` entries into Turn 0 plus hook health/staleness/tool-drift alerts.
6. **Tool router latency & overfitting (`tool_router.py`)**: Combines local GPU EmbeddingGemma 2 (`127.0.0.1:8082`, ~150ms/turn, zero cloud API key needed) + dense-gated Okapi BM25 + O(1) subagent short-circuiting.

---

## Architecture

| Hook Event | Hook Name | Script | Role |
|---|---|---|---|
| `PreToolUse` | `sgl-safety-gate` | [`scripts/sgl_gate.py`](scripts/sgl_gate.py) | Denies lock-file & unverified AST God Node edits; prompts on shallow `rm -rf`, git resets, and credential reads |
| `PreToolUse` | `mcp-redirect` | [`scripts/mcp_redirect.py`](scripts/mcp_redirect.py) | Soft-nudges raw shell port/zombie/worktree/PDF commands toward structured MCP tools |
| `PreToolUse` | `skill-open-logger` | [`scripts/skill_open_logger.py`](scripts/skill_open_logger.py) | Logs `SKILL.md` opens to `.agents/logs/skill_opens.jsonl` |
| `PreInvocation` | `secret-prompt-gate` | [`scripts/secret_gate.py`](scripts/secret_gate.py) | Terminates prompts carrying credentials prior to model egress |
| `PreInvocation` | `defensive-memory` | [`scripts/inject_context.py`](scripts/inject_context.py) | Injects `.agents/pitfalls.md` + hook health notices on Turn 0 |
| `PreInvocation` | `tool-router` | [`scripts/tool_router.py`](scripts/tool_router.py) | Hybrid EmbeddingGemma 2 + Okapi BM25 tool/skill recommender |
| `PostToolUse` | `secret-output-guard` | [`scripts/secret_output_guard.py`](scripts/secret_output_guard.py) | Redacts secrets in tool results via `overwriteResult` |
| `PostInvocation` | `task-completion-gate` | [`scripts/post_invocation_gate.py`](scripts/post_invocation_gate.py) | Enforces pending checklist completion (loop-capped & `continuationActive`-aware) |
| `Stop` | `session-logger` | [`scripts/session_log.py`](scripts/session_log.py) | Enforces edit-to-test verification, checks tool-name drift, writes daily log |

Also included in `scripts/` (`12` total Python modules):
- [`_hook_io.py`](scripts/_hook_io.py) — Shared per-path `RLock` + cross-process locking, fsync'd atomic writes, bounded JSONL appender, strict exit-code parser, and parallel-order canary.
- [`verify_claims.py`](scripts/verify_claims.py) — Zero-dependency source-grounded documentation & rule drift CI verifier (`claims`, `forbid`, `derive`, `coverage`; see `examples/sample.claims.json`).
- [`mcp_usage_report.py`](scripts/mcp_usage_report.py) — Telemetry analyzer across transcripts for MCP & skill ROI.

> **Schema note**: `hooks.json` uses the native Antigravity named-map hook schema (validated by `agy plugin validate --strict` and CI). CI runs `detect-secrets-hook` (chunked), manifest/hooks validation, and positive+negative `verify_claims.py` checks on Ubuntu & Windows.

---

## Install & Verify

### Install as an Antigravity Plugin
```bash
agy plugin install https://github.com/Fandry96/antigravity-governance.git
# Or validate locally:
agy plugin validate ./antigravity-governance
```

### Run Offline Test Suites
```bash
pip install numpy==2.5.5 detect-secrets==1.5.0
python tests/test_hooks.py
python tests/test_hooks.py --canary
python scripts/verify_claims.py examples/sample.claims.json
```

### Environment Variables
| Variable | Default | Purpose |
|---|---|---|
| `AGY_WORKSPACE_ROOT` | Auto-detected (`.agents` / `cwd`) | Override target workspace root |
| `K3_TOOL_ROUTER` | `active` (`off` \| `probe` \| `active`) | Control Turn-0 tool router injection |
| `K3_EMBED_URL` | `http://127.0.0.1:8082/v1/embeddings` | Local EmbeddingGemma 2 endpoint |

---

## License

MIT License — see [LICENSE](LICENSE).
