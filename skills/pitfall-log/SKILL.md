---
name: pitfall-log
description: "Self-accumulating failure log. When an operation fails 2+ times with the same error signature, auto-append the lesson to the project's pitfalls.md. On session start, inject pitfalls as context to prevent repeat failures. Use when: repeated failures, extraction errors, API blocks, tool crashes, debugging loops."
risk: low
source: antigravity-governance
date_added: "2026-05-15"
origin: "Self-accumulating failure memory pattern"
---

# Pitfall Log — Self-Accumulating Failure Memory

## Overview

Agents forget their mistakes between sessions. The Pitfall Log fixes this by persisting failure lessons directly into the project workspace. When a tool call, API request, or pipeline step fails **twice or more** with the same error signature, the fix is auto-appended to a project-local `pitfalls.md` file. On every subsequent session start, that file is read as pre-loaded context.

**Core principle:** Fail once, learn. Fail twice, write it down. Never fail the same way a third time.

## The Protocol

### Step 1: Detect Repeat Failure

A "repeat failure" is defined as:
- Same tool or API endpoint
- Same error class (e.g., `SAFETY_BLOCK`, `TOKEN_LIMIT`, `400 Bad Request`, `ECONNREFUSED`)
- Occurring 2+ times in the same session

### Step 2: Extract Lesson

When a repeat failure is detected, extract:

```
- Tool/API: {name of the tool or endpoint}
- Error: {error type and message}
- Root Cause: {what actually caused it}
- Fix: {what resolved it, or "UNSOLVED" if not yet fixed}
- Context: {any relevant details — model, file, input size, etc.}
```

### Step 3: Append to Pitfalls File

Append the lesson to `{project_root}/.agents/pitfalls.md`:

```markdown
### [{YYYY-MM-DD}] {Tool/API} — {Error Type}
- **Root Cause**: {description}
- **Fix**: {what worked}
- **Context**: {model, file, input size, etc.}
- **Source**: conversation {conversation_id}
```

If the file does not exist, create it with the header:

```markdown
# Pitfall Log
> Auto-accumulated failure lessons. Read on session start. Append on repeat failure.
> Pattern: 踩坑经验 (pit-stepping experience)

---
```

### Step 4: Session Start Injection

On every session start, if `{project_root}/.agents/pitfalls.md` exists:

1. Read the file
2. Include its contents as high-priority context
3. Use it to pre-emptively avoid known failure patterns

## File Location

```
{project_root}/.agents/pitfalls.md
```

For workspace-wide pitfalls:
```
{workspace_root}/.agents/pitfalls.md
```

## Rules

1. **Never delete entries.** Pitfalls are append-only. Even if you think a fix is no longer relevant, leave it — future agents may hit the same edge case.
2. **Never edit previous entries.** If a previous fix turns out to be wrong, append a new entry referencing the old one: `Supersedes: [{date}] {tool}`.
3. **Max 50 entries per file.** If a pitfalls file exceeds 50 entries, distill the oldest 25 into a summary block at the top and archive the raw entries to `pitfalls_archive.md`.
4. **Cross-reference when possible.** If a pitfall relates to a known issue in AGENTS.md or a skill, link to it.

## Example Entries

```markdown
# Pitfall Log
> Auto-accumulated failure lessons. Read on session start. Append on repeat failure.
> Pattern: 踩坑经验 (pit-stepping experience)

---

### [2026-11-08] PreToolUse Hooks — protojson Unknown-Field Rejection
- **Root Cause**: Returning `{}` or unknown keys (`additionalContext`) from `PreToolUse` hooks causes strict harness parsers to reject output or fail open.
- **Fix**: Return only `{"decision": "allow"|"deny"|"ask"|"force_ask", "reason": ...}` and enforce per-event schema tests in CI.
- **Context**: `tests/test_hooks.py` contract suite

### [2026-05-04] Gemini Batch API — SDK `.result` accessor fails
- **Root Cause**: `inlinedResponses` are nested in metadata JSON, not accessible via standard SDK job result
- **Fix**: Use REST API GET on the batch job URL, navigate `metadata.output.inlinedResponses` hierarchy
- **Context**: batch_parse.py, REST vs SDK divergence
- **Source**: conversation 4cd673cc

### [2026-05-15] MCP Server — ECONNREFUSED on port 3000
- **Root Cause**: 90+ zombie Node.js processes holding ports from previous sessions
- **Fix**: `taskkill /f /im node.exe` then restart. See `zombie_mitigation.md` KI.
- **Context**: Windows, all MCP servers affected
- **Source**: conversation 5cac54e7
```

## Integration Points

| System | How Pitfalls Help |
|---|---|
| **Extraction pipeline** (`batch_extract_v3.py`) | Pre-load known safety filter patterns before batch submission |
| **ADK Forge** (`forge_orchestrator.py`) | Avoid known API error patterns (thinking_config 400s, etc.) |
| **MCP servers** | Pre-check port availability before startup |
| **Jules tasks** | Include pitfalls in task context to prevent repeating known CI failures |

## When to Use

This skill should be invoked:
- **Automatically**: When any tool call fails 2+ times with the same error class
- **Manually**: When the user says "log this", "remember this failure", or "add to pitfalls"
- **On session start**: Always check for and read `pitfalls.md` if it exists

## Anti-Patterns

| Don't | Do Instead |
|---|---|
| Log every single failure | Only log repeat failures (2+ same error) |
| Write vague entries ("API broke") | Write specific: tool, error, root cause, fix |
| Edit old entries | Append superseding entries |
| Put pitfalls in conversation artifacts | Put them in the project workspace where future sessions can find them |
