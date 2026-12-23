#!/usr/bin/env python3
"""
Stop hook for Antigravity: Session Termination Logger & Edit-to-Test Gate.

When an agent conversation terminates cleanly with fullyIdle=True and
terminationReason="NO_TOOL_CALL", inspects the turn transcript:
- Ensures code files modified in the turn have a subsequent successful
  run_command verification step (status: "DONE").
- Enforces a 1-shot circuit breaker per edit step in edit_test_gate_ack.json.
- If verified or circuit breaker open, appends a timestamped session entry
  to .agents/logs/YYYY-MM-DD.md and returns {}.

Input (stdin): JSON with conversationId, workspacePaths, terminationReason, fullyIdle,
               transcriptPath, artifactDirectoryPath.
Output (stdout): JSON with empty dict {} or {"decision": "continue", "reason": "..."}.
"""

import contextlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

# Add script directory to sys.path if needed
_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

try:
    from _hook_io import _iter_step_tool_calls, _extract_target_path, log_hook_error, record_heartbeat
except Exception:  # broken (not just missing) _hook_io must not crash the hook
    def log_hook_error(hook_name: str, exc: Exception, context: str = "") -> None:
        pass
    def record_heartbeat(hook_name: str, event: str, **kwargs) -> dict:
        return {}
    def _iter_step_tool_calls(step: dict):
        if not isinstance(step, dict): return
        tcs = step.get("tool_calls")
        if isinstance(tcs, list):
            for tc in tcs:
                if isinstance(tc, dict):
                    name = str(tc.get("name") or tc.get("tool") or "")
                    if not name: continue
                    args = tc.get("args") or tc.get("arguments") or tc.get("parameters") or {}
                    if isinstance(args, str):
                        try: args = json.loads(args)
                        except Exception: args = {}
                    yield name, (args if isinstance(args, dict) else {})
        tc = step.get("toolCall") or step.get("tool_call")
        if isinstance(tc, dict):
            name = str(tc.get("name") or tc.get("tool") or "")
            if name:
                args = tc.get("args") or tc.get("arguments") or tc.get("parameters") or {}
                if isinstance(args, str):
                    try: args = json.loads(args)
                    except Exception: args = {}
                yield name, (args if isinstance(args, dict) else {})
        name = step.get("toolName") or step.get("tool") or step.get("name")
        if name and not tcs and not tc:
            args = step.get("args") or step.get("arguments") or step.get("parameters") or {}
            if isinstance(args, str):
                try: args = json.loads(args)
                except Exception: args = {}
            yield str(name), (args if isinstance(args, dict) else {})
    def _extract_target_path(args: dict) -> str:
        if not isinstance(args, dict): return ""
        target = (args.get("Path") or args.get("path") or args.get("TargetFile") or args.get("target_file") or args.get("AbsolutePath") or "")
        return str(target).strip().strip("'\"")

try:
    from _hook_io import (
        atomic_write_json,
        extract_command_exit_code,
        find_unknown_tool_names,
        get_heartbeat_path,
        get_plugin_log_dir,
        heartbeat_lock,
        merge_heartbeat_fields,
        step_exit_code,
        transcript_has_structured_exit_codes,
    )
except Exception:  # broken (not just missing) _hook_io must not crash the hook
    @contextlib.contextmanager
    def heartbeat_lock(hb_path: Path | str, max_retries: int = 60, retry_delay: float = 0.004):
        yield True

    _EXIT_LINE_FALLBACK_RE = re.compile(r"(?aim)^[ \t]*(?:the[ \t]+)?command exited with code (-?\d+)\.?[ \t]*\r?$")
    _STRICT_INT_FALLBACK_RE = re.compile(r"^[+-]?\d+$", re.ASCII)

    def extract_command_exit_code(content: str) -> int | None:
        m = _EXIT_LINE_FALLBACK_RE.search(str(content or ""))
        if not m:
            return None
        try:
            return int(m.group(1))
        except ValueError:
            return None

    def step_exit_code(step: dict, *, structured_transcript: bool = False) -> int | None:
        if not isinstance(step, dict):
            return None
        tr = step.get("toolResult")
        has_explicit_key = "exit_code" in step or (isinstance(tr, dict) and "exit_code" in tr)
        raw = step.get("exit_code")
        if raw is None and isinstance(tr, dict):
            raw = tr.get("exit_code")
        if not isinstance(raw, bool) and raw is not None:
            if isinstance(raw, int):
                return raw
            if isinstance(raw, str) and _STRICT_INT_FALLBACK_RE.fullmatch(raw.strip()):
                try:
                    return int(raw.strip())
                except ValueError:
                    return None
        if structured_transcript or has_explicit_key:
            return None
        tr_content = tr.get("content") if isinstance(tr, dict) else ""
        content = str(step.get("content") or tr_content or "")
        return extract_command_exit_code(content)

    def transcript_has_structured_exit_codes(steps: list) -> bool:
        return any(step_exit_code(s, structured_transcript=True) is not None for s in (steps or []))

    def find_unknown_tool_names(steps: list) -> list[str]:
        return []

    def get_heartbeat_path(repo_root: Path | None = None) -> Path:
        return (repo_root or (Path(os.environ["AGY_WORKSPACE_ROOT"].strip()).resolve() if os.environ.get("AGY_WORKSPACE_ROOT", "").strip() and Path(os.environ["AGY_WORKSPACE_ROOT"].strip()).exists() else Path.cwd())) / ".agents" / "state" / "hook_heartbeat.json"

    def get_plugin_log_dir(repo_root: Path | None = None) -> Path:
        return (repo_root or (Path(os.environ["AGY_WORKSPACE_ROOT"].strip()).resolve() if os.environ.get("AGY_WORKSPACE_ROOT", "").strip() and Path(os.environ["AGY_WORKSPACE_ROOT"].strip()).exists() else Path.cwd())) / ".agents" / "logs"

    def merge_heartbeat_fields(hb_path: Path | str, updates: dict, defaults: dict | None = None, max_retries: int = 60) -> dict:
        return {}

    def atomic_write_json(path: Path | str, data: dict) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(f".{os.getpid()}.tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        try:
            tmp.replace(path)
        except Exception:
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            tmp.unlink(missing_ok=True)

CODE_EXTENSIONS = {
    ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".rs", ".ps1", ".sh",
    ".cpp", ".cc", ".cxx", ".c", ".h", ".hpp", ".hh", ".java", ".kt", ".cs",
}
EDIT_TOOLS = {
    "write_to_file", "replace_file_content", "multi_replace_file_content", "write_file", "edit_file"
}


def _is_artifact_file(target: str, artifact_dir: str) -> bool:
    if not target:
        return False
    norm_target = target.replace("\\", "/").lower()
    if ".gemini/antigravity/artifacts" in norm_target and "/../" not in norm_target:
        return True
    if artifact_dir:
        try:
            art_p = Path(artifact_dir).resolve()
            tgt_p = Path(target).resolve()
            if art_p == tgt_p or tgt_p.is_relative_to(art_p):
                return True
        except Exception:
            pass
    return False


_TRIVIAL_CMD_SEG_RE = re.compile(
    r"^\s*(?:"
    r"git\s+(?:status|diff|log|branch|show|rev-parse|remote)\b"
    r"|echo\b|Write-Host\b|Write-Output\b"
    r"|pwd\b|Get-Location\b"
    r"|ls\b|dir\b|Get-ChildItem\b"
    r"|cat\b|type\b|Get-Content\b"
    r")",
    re.IGNORECASE,
)


def _is_trivial_readonly_command(cmd: str) -> bool:
    """Returns True if a command is purely status/inspection and cannot verify code edits."""
    if not cmd or not cmd.strip():
        return False
    segments = [seg.strip() for seg in re.split(r"&&|\|\||;|\r?\n", cmd) if seg.strip()]
    if not segments:
        return False
    return all(bool(_TRIVIAL_CMD_SEG_RE.search(seg)) for seg in segments)


def _check_subsequent_verification(subsequent_steps: list[dict], *, structured_hint: bool | None = None) -> bool:
    """
    Returns True if subsequent steps contain a successful non-trivial run_command verification.
    Prefers structured `exit_code` on GENERIC run_command results (immune to agy v1.6.1
    unprefixed read_file output); on legacy unstructured transcripts, attributes exit lines
    positionally to the matching tool call in the preceding PLANNER_RESPONSE.
    Trivial inspection commands (git status/diff/log, ls, echo) neither verify an edit nor clear a prior failure.
    """
    last_outcome = None
    structured = transcript_has_structured_exit_codes(subsequent_steps) if structured_hint is None else structured_hint
    pending_cmds: list[str] = []
    pending_tools: list[tuple[str, str]] = []
    batch_all_run_cmd = False

    for s in subsequent_steps:
        if not isinstance(s, dict):
            continue

        stype = s.get("type")
        if stype in ("PLANNER_RESPONSE", "CORTEX_STEP_TYPE_PLANNER_RESPONSE"):
            pending_tools = []
            pending_cmds = []
            for tname, targs in _iter_step_tool_calls(s):
                cmd = str(targs.get("CommandLine") or targs.get("command") or targs.get("cmd") or "")
                pending_tools.append((tname, cmd))
                if tname == "run_command":
                    pending_cmds.append(cmd)
            batch_all_run_cmd = bool(pending_tools) and all(t == "run_command" for t, _ in pending_tools)
            continue

        if stype in ("GENERIC", "CORTEX_STEP_TYPE_GENERIC"):
            struct_code = step_exit_code(s, structured_transcript=True)
            tr = s.get("toolResult")
            status = str(s.get("status") or (tr.get("status") if isinstance(tr, dict) else "") or "").strip().upper()
            tname, pos_cmd = pending_tools.pop(0) if pending_tools else ("", "")

            if struct_code is not None:
                cmd_for_result = pending_cmds.pop(0) if pending_cmds else pos_cmd
                if struct_code == 0:
                    if cmd_for_result and not _is_trivial_readonly_command(cmd_for_result):
                        last_outcome = True
                else:
                    last_outcome = False
            elif tname == "run_command":
                allow_unstruct = (not structured) or batch_all_run_cmd
                if allow_unstruct and pending_cmds:
                    pending_cmds.pop(0)
                if status in ("FAILED", "ERROR"):
                    last_outcome = False
                elif allow_unstruct:
                    txt_code = step_exit_code(s, structured_transcript=False)
                    if txt_code is not None:
                        if txt_code == 0:
                            if not structured and pos_cmd and not _is_trivial_readonly_command(pos_cmd):
                                last_outcome = True
                        else:
                            last_outcome = False
            continue

        tool_name = ""
        cmd_str = ""
        tc = s.get("toolCall") or s.get("tool_call")
        if isinstance(tc, dict):
            tool_name = str(tc.get("name") or tc.get("tool") or "")
            args = tc.get("args") or tc.get("arguments") or {}
            if isinstance(args, dict):
                cmd_str = str(args.get("CommandLine") or args.get("command") or "")
        if not tool_name:
            tr = s.get("toolResult")
            if isinstance(tr, dict) and tr.get("name") == "run_command":
                tool_name = "run_command"
            elif s.get("toolName") == "run_command" or s.get("name") == "run_command":
                tool_name = "run_command"
                args = s.get("args") or {}
                if isinstance(args, dict):
                    cmd_str = str(args.get("CommandLine") or args.get("command") or "")

        if tool_name == "run_command":
            tr_obj = s.get("toolResult")
            status = str(
                s.get("status")
                or (tr_obj.get("status") if isinstance(tr_obj, dict) else "")
                or s.get("toolStatus")
                or ""
            ).strip().upper()
            if status in ("FAILED", "ERROR"):
                last_outcome = False
            elif status == "DONE" and not _is_trivial_readonly_command(cmd_str):
                last_outcome = True

    return last_outcome is True


def _extract_turn_steps(transcript_path: str | Path | None) -> list[dict]:
    if not transcript_path:
        return []
    p = Path(transcript_path)
    if not p.is_file():
        return []

    steps = []
    try:
        with p.open("r", encoding="utf-8", errors="replace") as f:
            for idx, line in enumerate(f):
                line = line.strip().lstrip("\ufeff")
                if not line:
                    continue
                try:
                    s = json.loads(line)
                    if isinstance(s, dict):
                        s["_global_step_idx"] = idx
                        steps.append(s)
                except json.JSONDecodeError:
                    continue
    except Exception as e:
        log_hook_error("session_log", e, "read_transcript")
        return []

    # Find the latest USER_INPUT index
    last_user_idx = -1
    for i, s in enumerate(steps):
        stype = s.get("type", "")
        if stype in ("USER_INPUT", "CORTEX_STEP_TYPE_USER_INPUT") or "userInput" in s:
            last_user_idx = i

    if last_user_idx == -1:
        # Fallback: if no USER_INPUT step exists in transcript (e.g. subagent transcripts), evaluate all steps
        return steps

    return steps[last_user_idx + 1 :]


def _evaluate_edit_to_test_gate(
    payload: dict,
    ws_root: Path,
    ack_file: Path | str | None = None
) -> tuple[dict, bool]:
    """
    Evaluates the turn-scoped edit-to-test invariant.
    Returns (result_dict, should_block).
    """
    try:
        if payload.get("continuation_active") is True or payload.get("continuationActive") is True:
            return {}, False
        transcript_path = payload.get("transcriptPath", "")
        if not transcript_path:
            return {}, False

        turn_steps = _extract_turn_steps(transcript_path)
        if not turn_steps:
            return {}, False

        artifact_dir = payload.get("artifactDirectoryPath", "")

        # Identify all code edits in this turn across v2.24.0 and legacy tool calls
        code_edits = []
        for idx, step in enumerate(turn_steps):
            for tool_name, args in _iter_step_tool_calls(step):
                if tool_name in EDIT_TOOLS:
                    target = _extract_target_path(args)
                    if not target:
                        continue

                    ext = Path(target).suffix.lower()
                    if ext in CODE_EXTENSIONS and not _is_artifact_file(target, artifact_dir):
                        step_idx = step.get(
                            "stepIdx",
                            step.get("step_idx", step.get("id", step.get("_global_step_idx", idx)))
                        )
                        code_edits.append({
                            "target": target,
                            "step_idx": step_idx,
                            "turn_step_index": idx,
                        })

        if not code_edits:
            # No code edits or only exempt files/artifacts modified
            return {}, False

        last_edit = code_edits[-1]
        last_edit_idx = last_edit["turn_step_index"]

        # Check if a subsequent run_command completed with verified success
        subsequent_steps = turn_steps[last_edit_idx + 1 :]
        has_subsequent_test = _check_subsequent_verification(
            subsequent_steps,
            structured_hint=transcript_has_structured_exit_codes(turn_steps),
        )

        if has_subsequent_test:
            return {}, False

        # Unverified code edit detected — evaluate 1-shot circuit breaker
        conversation_id = str(payload.get("conversationId") or "unknown")
        step_edit = last_edit["step_idx"]
        cb_key = f"{conversation_id}:{step_edit}"

        ack_file_arg = ack_file or payload.get("ackFilePath") or payload.get("ack_file")
        ack_path = Path(ack_file_arg) if ack_file_arg else (get_plugin_log_dir(ws_root) / "edit_test_gate_ack.json")

        with heartbeat_lock(ack_path) as acquired:
            if not acquired:
                log_hook_error("session_log", TimeoutError("heartbeat_lock contention"), f"edit_test_gate_ack:{ack_path}")
                return {}, False
            acks = {}
            if ack_path.exists():
                try:
                    content = ack_path.read_text(encoding="utf-8")
                    if content.strip():
                        loaded = json.loads(content)
                        if isinstance(loaded, dict):
                            acks = loaded
                except Exception as e:
                    log_hook_error("session_log", e, "load_ack_file")
                    acks = {}

            if cb_key in acks:
                # Circuit breaker open: 1-shot warning already fired for this edit step -> allow termination
                return {}, False

            # First encounter of this unverified edit step -> persist key (bounded to 200) and block stop
            acks[cb_key] = {
                "target": last_edit["target"],
                "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }
            if len(acks) > 200:
                items = sorted(
                    acks.items(),
                    key=lambda kv: kv[1].get("timestamp", "") if isinstance(kv[1], dict) else "",
                )[-200:]
                acks = dict(items)
            try:
                atomic_write_json(ack_path, acks)
            except Exception as e:
                log_hook_error("session_log", e, "save_ack_file")

        target = last_edit["target"]
        reason = (
            f"K3 STOP-GATE INVARIANT: Code file '{target}' was modified in this turn "
            f"without a subsequent successful run_command verification step (status: 'DONE'). "
            f"Run automated test or verification commands before ending turn."
        )
        return {"decision": "continue", "reason": reason}, True
    except Exception as exc:
        log_hook_error("session_log", exc, "evaluate_edit_to_test_gate")
        return {}, False


def _record_tool_name_drift(payload: dict, ws_root: Path) -> None:
    """Merges unknown tool names from this turn into hook_heartbeat.json['tool_name_drift']."""
    try:
        turn_steps = _extract_turn_steps(payload.get("transcriptPath", ""))
        unknown = find_unknown_tool_names(turn_steps)
        if not unknown:
            return
        hb_path = get_heartbeat_path(ws_root)
        with heartbeat_lock(hb_path) as acquired:
            if not acquired:
                log_hook_error("session_log", TimeoutError("heartbeat_lock contention"), f"record_tool_name_drift:{hb_path}")
                return
            loaded: dict = {}
            if hb_path.is_file():
                try:
                    raw = json.loads(hb_path.read_text(encoding="utf-8"))
                    loaded = raw if isinstance(raw, dict) else {}
                except Exception:
                    return
            raw_drift = loaded.get("tool_name_drift")
            if isinstance(raw_drift, dict):
                existing = raw_drift
            elif isinstance(raw_drift, list):
                existing = {"names": raw_drift}
            else:
                existing = {}
            names = sorted(set(existing.get("names") or []) | set(unknown))
            now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
            loaded["tool_name_drift"] = {
                "names": names,
                "first_seen": existing.get("first_seen") or now_iso,
                "last_seen": now_iso,
                "conversation_id": str(payload.get("conversationId") or "unknown"),
            }
            atomic_write_json(hb_path, loaded)
    except Exception as exc:
        log_hook_error("session_log", exc, "record_tool_name_drift")


def log_session(payload: dict, ack_file: Path | str | None = None) -> dict:
    fully_idle = payload.get("fullyIdle", True)
    termination_reason = payload.get("terminationReason", "normal")
    conversation_id = payload.get("conversationId", "unknown")
    root_conversation_id = str(payload.get("rootConversationId") or "")
    workspace_paths = list(payload.get("workspacePaths") or ([payload["cwd"]] if payload.get("cwd") else []))

    # Determine workspace root
    ws_root = None
    for ws in workspace_paths:
        p = Path(ws)
        if (p / ".agents").exists() or (p / ".git").exists():
            ws_root = p
            break
    if not ws_root and workspace_paths:
        p0 = Path(workspace_paths[0])
        if p0.exists() and p0.is_dir():
            ws_root = p0
    if not ws_root:
        ws_root = (Path(os.environ["AGY_WORKSPACE_ROOT"].strip()).resolve() if os.environ.get("AGY_WORKSPACE_ROOT", "").strip() and Path(os.environ["AGY_WORKSPACE_ROOT"].strip()).exists() else Path.cwd())

    # Layer A2.1: Update per-hook heartbeat and last_stop_ts in hook_heartbeat.json
    record_heartbeat("session_log", "Stop", repo_root=ws_root)

    if not fully_idle:
        # Subagents or background processes still active — do not log completion yet
        return {}

    # Live tool-name drift check: a tool name never seen in the local baseline means the
    # runtime changed (the frozen-capture canary cannot detect this on its own).
    _record_tool_name_drift(payload, ws_root)

    # Turn-Scoped Edit-to-Test Stop Gate Invariant
    if termination_reason == "NO_TOOL_CALL":
        gate_res, should_block = _evaluate_edit_to_test_gate(payload, ws_root, ack_file=ack_file)
        if should_block:
            # Do not append normal session log yet
            return gate_res

    logs_dir = get_plugin_log_dir(ws_root)
    try:
        logs_dir.mkdir(parents=True, exist_ok=True)
        now = datetime.now()
        date_str = now.strftime("%Y-%m-%d")
        time_str = now.strftime("%H:%M")
        log_file = logs_dir / f"{date_str}.md"

        with heartbeat_lock(log_file):
            if not log_file.exists():
                log_file.write_text(f"# Daily Log — {date_str}\n\n", encoding="utf-8")

            cid_short = str(conversation_id or "unknown")[:8]
            root_suffix = f", root: {root_conversation_id[:8]}" if root_conversation_id and root_conversation_id != str(conversation_id) else ""
            entry = f"- [{time_str}] session ended: {termination_reason} (id: {cid_short}{root_suffix})\n"

            with open(log_file, "a", encoding="utf-8", newline="\n") as f:
                f.write(entry)
    except Exception as exc:
        log_hook_error("session_log", exc, "append_daily_log")

    return {}


def main():
    if hasattr(sys.stdin, "buffer"):
        import io
        sys.stdin = io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8-sig", errors="replace")
    if hasattr(sys.stdout, "buffer"):
        import io
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

    try:
        raw = sys.stdin.read().lstrip("\ufeff").strip().lstrip("\ufeff").strip()
        if not raw:
            print(json.dumps({}))
            return
        payload = json.loads(raw)
    except Exception as e:
        log_hook_error("session_log", e, "stdin_read")
        print(json.dumps({}))
        return

    result = log_session(payload if isinstance(payload, dict) else {})
    print(json.dumps(result))


if __name__ == "__main__":
    main()
