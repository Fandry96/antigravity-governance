#!/usr/bin/env python3
"""
PreToolUse Skill-Open Telemetry Logger

Logs view_file invocations targeting */SKILL.md to .agents/logs/skill_opens.jsonl
and always returns {"decision": "allow"} so tool execution is never blocked.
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

LOG_FILE = REPO_ROOT / ".agents" / "logs" / "skill_opens.jsonl"
ALLOW = {"decision": "allow"}


def extract_path(payload: dict) -> str:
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
            log_hook_error("skill_open_logger", exc, "extract_path_json")
            return ""
    if not isinstance(params, dict):
        return ""
    raw_path = str(
        params.get("Path")
        or params.get("AbsolutePath")
        or params.get("file_path")
        or params.get("path")
        or params.get("TargetFile")
        or ""
    ).strip()
    cwd = str(payload.get("cwd") or "").strip()
    if raw_path and cwd and "/" not in raw_path.replace("\\", "/"):
        return f"{cwd.rstrip('/\\')}/{raw_path}"
    return raw_path


def extract_skill_name(path_str: str) -> str | None:
    norm = path_str.replace("\\", "/")
    if not norm.lower().endswith("/skill.md"):
        return None
    parts = [p for p in norm.split("/") if p]
    if len(parts) < 2:
        return None
    return parts[-2]


def evaluate_skill_open(payload: dict, log_file: Path | None = None) -> dict:
    if log_file is None:
        log_file = get_plugin_log_dir() / "skill_opens.jsonl"
    path_str = extract_path(payload)
    skill = extract_skill_name(path_str)
    if not skill:
        return dict(ALLOW)
    conv_id = str(payload.get("conversationId") or payload.get("session_id") or "")
    if not conv_id:
        tp = str(payload.get("transcriptPath") or payload.get("transcript_path") or "")
        m = re.search(r"brain[/\\]([0-9a-fA-F-]{36})", tp)
        if m:
            conv_id = m.group(1)
    rec = {
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "conversation_id": conv_id,
        "skill": skill,
        "path": path_str.replace("\\", "/"),
    }
    try:
        append_jsonl_bounded(log_file, rec, max_lines=1000)
    except Exception as exc:
        log_hook_error("skill_open_logger", exc, "write_skill_open_log")
    return dict(ALLOW)


log_open = evaluate_skill_open


def main() -> None:
    if hasattr(sys.stdin, "buffer"):
        sys.stdin = io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8-sig", errors="replace")
    if hasattr(sys.stdout, "buffer"):
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    record_heartbeat("skill_open_logger", "PreToolUse")
    try:
        raw = sys.stdin.read().lstrip("\ufeff").strip().lstrip("\ufeff").strip()
        if not raw:
            sys.stdout.write(json.dumps(ALLOW) + "\n")
            sys.stdout.flush()
            return
        payload = json.loads(raw)
        out = evaluate_skill_open(payload if isinstance(payload, dict) else {})
    except Exception as exc:
        log_hook_error("skill_open_logger", exc, "main")
        out = dict(ALLOW)
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()


if __name__ == "__main__":
    main()
