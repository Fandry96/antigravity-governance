#!/usr/bin/env python3
"""
PreToolUse Soft MCP Redirect Hook

On run_command invocations, checks if the shell command matches a pattern better
served by a K3 MCP tool (port checks, zombie process termination, git worktrees,
PDF/DOCX extraction). Logs redirect candidates to .agents/logs/mcp_redirect.jsonl
and always returns {"decision": "allow"} (with a non-blocking reason hint when matched).
IMPORTANT: PreToolUse hooks in Antigravity MUST return {"decision": "allow"} explicitly (never {});
under agy v1.5.25 / App v2.39.0 an empty or invalid JSON object is treated as a hook error and fails open.
"""

import datetime
import io
import json
import os
import re
import sys
from pathlib import Path

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

try:
    from _hook_io import REPO_ROOT, append_jsonl_bounded, get_plugin_log_dir, log_hook_error, record_heartbeat
except Exception:  # broken (not just missing) _hook_io must not crash the hook
    REPO_ROOT = (Path(os.environ["AGY_WORKSPACE_ROOT"].strip()).resolve() if os.environ.get("AGY_WORKSPACE_ROOT", "").strip() and Path(os.environ["AGY_WORKSPACE_ROOT"].strip()).exists() else Path.cwd())
    def get_plugin_log_dir(repo_root: Path | None = None) -> Path:
        return (repo_root or REPO_ROOT) / ".agents" / "logs"
    def append_jsonl_bounded(path: Path | str, record: dict, max_lines: int = 1000, *, log_errors: bool = True) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(record, ensure_ascii=True) + "\n")
    def log_hook_error(hook_name: str, exc: Exception, context: str = "") -> None:
        pass
    def record_heartbeat(hook_name: str, event: str, **kwargs) -> dict:
        return {}

try:
    from secret_gate import redact_secrets_in_text
except Exception:
    redact_secrets_in_text = None

LOG_FILE = REPO_ROOT / ".agents" / "logs" / "mcp_redirect.jsonl"
ALLOW = {"decision": "allow"}

# Destructive patterns handled by sgl_gate.py — yield immediately without logging a redirect.
SGL_GUARDED_RE = re.compile(
    r"(\brm\s+-[^\n]*r|\bRemove-Item\b[^\n]*-Recurse|\bgit\s+reset\s+--hard\b"
    r"|\bgit\s+clean\s+-[^\n]*f|\bformat\s+[a-zA-Z]:|\bmkfs\b)",
    re.I,
)

REDIRECT_RULES = [
    (
        re.compile(r"\b(netstat\s+-[a-z]*n[a-z]*o|Get-NetTCPConnection|lsof\s+-i)\b", re.I),
        "k3-agent-ops.ops_check_ports",
        'call_mcp_tool {"ServerName": "k3-agent-ops", "ToolName": "ops_check_ports", "Arguments": {"ports": [3000, 5173, 8000, 8080]}}',
    ),
    (
        re.compile(r"\btaskkill\b[^\n]*/im\s+(chromedriver|msedgedriver|geckodriver)", re.I),
        "k3-agent-ops.ops_kill_zombies",
        'call_mcp_tool {"ServerName": "k3-agent-ops", "ToolName": "ops_kill_zombies", "Arguments": {"dry_run": false}}',
    ),
    (
        re.compile(
            r"\b(taskkill\b[^\n]*(/pid\s+\d+|/im\s+(node|python))|Stop-Process\b[^\n]*-Name\s+['\"]?(node|python)\b)",
            re.I,
        ),
        "k3-agent-ops.ops_free_port",
        'call_mcp_tool {"ServerName": "k3-agent-ops", "ToolName": "ops_free_port", "Arguments": {"port": 3000}}',
    ),
    (
        re.compile(r"\bgit\s+worktree\s+add\b", re.I),
        "k3-worktree-ops.worktree_create",
        'call_mcp_tool {"ServerName": "k3-worktree-ops", "ToolName": "worktree_create", "Arguments": {"branch_name": "<branch>"}}',
    ),
    (
        re.compile(r"\bgit\s+worktree\s+(remove|prune)\b", re.I),
        "k3-worktree-ops.worktree_cleanup",
        'call_mcp_tool {"ServerName": "k3-worktree-ops", "ToolName": "worktree_cleanup", "Arguments": {"branch_name": "<branch>"}}',
    ),
    (
        re.compile(r"\bgit\s+worktree\s+list\b", re.I),
        "k3-worktree-ops.worktree_list",
        'call_mcp_tool {"ServerName": "k3-worktree-ops", "ToolName": "worktree_list", "Arguments": {}}',
    ),
    (
        re.compile(r"\b(pdftotext|pdfplumber|pypdf|pymupdf|fitz\b|docx2txt|python-docx)\b", re.I),
        "k3-doc-intel.doc_extract_text",
        'call_mcp_tool {"ServerName": "k3-doc-intel", "ToolName": "doc_extract_text", "Arguments": {"file_path": "<path>"}}',
    ),
    (
        re.compile(r"\b(llama-server(?:\.exe)?|llama-cli(?:\.exe)?|ollama\s+(?:run|serve|list)|127\.0\.0\.1:8081|localhost:8081)\b", re.I),
        "k3-local-llm.local_server_start",
        'call_mcp_tool {"ServerName": "k3-local-llm", "ToolName": "local_server_start", "Arguments": {"model_name": "gemma-4-12b", "embedding_mode": false}}',
    ),
]


def extract_command(payload: dict) -> str:
    tc = payload.get("toolCall") or {}
    params = (
        tc.get("args")
        or tc.get("arguments")
        or tc.get("parameters")
        or payload.get("toolParameters")
        or payload.get("tool_input")
        or payload.get("parameters")
        or payload.get("arguments")
        or payload.get("input")
        or {}
    )
    if isinstance(params, str):
        params = params.lstrip("\ufeff").strip().lstrip("\ufeff").strip()
        if not params:
            return ""
        try:
            params = json.loads(params)
        except Exception as exc:
            log_hook_error("mcp_redirect", exc, "extract_command_json")
            return ""
    if not isinstance(params, dict):
        return ""
    return str(
        params.get("CommandLine")
        or params.get("command")
        or params.get("cmd")
        or ""
    ).strip()


def match_redirect(command: str) -> tuple[str, str] | None:
    if not command or SGL_GUARDED_RE.search(command):
        return None
    for rx, tool_name, call_json in REDIRECT_RULES:
        if rx.search(command):
            return tool_name, call_json
    return None


def evaluate_redirect(payload: dict, log_file: Path | None = None) -> dict:
    if log_file is None:
        log_file = get_plugin_log_dir() / "mcp_redirect.jsonl"
    cmd = extract_command(payload)
    hit = match_redirect(cmd)
    if not hit:
        return dict(ALLOW)
    tool_name, call_json = hit
    conv_id = str(payload.get("conversationId") or payload.get("session_id") or "")
    if not conv_id:
        tp = str(payload.get("transcriptPath") or payload.get("transcript_path") or "")
        m = re.search(r"brain[/\\]([0-9a-fA-F-]{36})", tp)
        if m:
            conv_id = m.group(1)
    safe_cmd = cmd[:500]
    if redact_secrets_in_text is not None:
        try:
            safe_cmd, _ = redact_secrets_in_text(safe_cmd, respect_allowlist=False)
        except Exception:
            safe_cmd = "[REDACTED:ERROR]"
    rec = {
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "conv": conv_id,
        "root_conv": str(payload.get("rootConversationId") or ""),
        "command": safe_cmd,
        "suggested_tool": tool_name,
        "call_json": call_json,
    }
    try:
        append_jsonl_bounded(log_file, rec, max_lines=1000)
    except Exception as exc:
        log_hook_error("mcp_redirect", exc, "write_redirect_log")
    hint = f"[K3 MCP REDIRECT] Prefer {tool_name} over raw shell: {call_json}"
    return {
        "decision": "allow",
        "reason": hint,
        # hooks.md §1 PreToolUse protojson contract: emit decision + reason only (never additionalContext)
    }


evaluate = evaluate_redirect


def main() -> None:
    if hasattr(sys.stdin, "buffer"):
        sys.stdin = io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8-sig", errors="replace")
    if hasattr(sys.stdout, "buffer"):
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    record_heartbeat("mcp_redirect", "PreToolUse")
    try:
        raw = sys.stdin.read().lstrip("\ufeff").strip().lstrip("\ufeff").strip()
        if not raw:
            sys.stdout.write(json.dumps(ALLOW) + "\n")
            sys.stdout.flush()
            return
        payload = json.loads(raw)
        out = evaluate_redirect(payload if isinstance(payload, dict) else {})
    except Exception as exc:
        log_hook_error("mcp_redirect", exc, "main")
        out = dict(ALLOW)
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()


if __name__ == "__main__":
    main()
