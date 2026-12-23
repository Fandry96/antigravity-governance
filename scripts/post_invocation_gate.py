#!/usr/bin/env python3
"""
PostInvocation stop-gate hook for Antigravity.

Reads task.md from the artifact directory. If unchecked tasks remain,
returns "force_continue" to prevent premature agent termination.

Input (stdin): JSON with invocationNum, artifactDirectoryPath, etc.
Output (stdout): JSON with optional injectSteps and terminationBehavior.
"""

import contextlib
import datetime
import hashlib
import json
import os
import sys
import re
from pathlib import Path

# Add script directory to sys.path if needed
_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

try:
    from _hook_io import (
        REPO_ROOT,
        append_jsonl_bounded,
        atomic_write_json,
        get_plugin_log_dir,
        get_plugin_state_dir,
        heartbeat_lock,
        log_hook_error,
        record_heartbeat,
    )
except Exception:  # broken (not just missing) _hook_io must not crash the hook
    REPO_ROOT = (Path(os.environ["AGY_WORKSPACE_ROOT"].strip()).resolve() if os.environ.get("AGY_WORKSPACE_ROOT", "").strip() and Path(os.environ["AGY_WORKSPACE_ROOT"].strip()).exists() else Path.cwd())
    @contextlib.contextmanager
    def heartbeat_lock(hb_path: Path | str, max_retries: int = 60, retry_delay: float = 0.004):
        yield True
    def append_jsonl_bounded(path: Path | str, record: dict, max_lines: int = 1000, *, log_errors: bool = True) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(record, ensure_ascii=True) + "\n")
    def get_plugin_state_dir(repo_root: Path | None = None) -> Path:
        return (repo_root or REPO_ROOT) / ".agents" / "state"
    def get_plugin_log_dir(repo_root: Path | None = None) -> Path:
        return (repo_root or REPO_ROOT) / ".agents" / "logs"
    def log_hook_error(hook_name: str, exc: Exception, context: str = "") -> None:
        pass
    def record_heartbeat(hook_name: str, event: str, **kwargs) -> dict:
        return {}
    def atomic_write_json(path: Path | str, data: dict) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")

try:
    from _hook_io import (
        _iter_step_tool_calls,
        extract_command_exit_code,
        step_exit_code,
        transcript_has_structured_exit_codes,
    )
except Exception:  # broken (not just missing) _hook_io must not crash the hook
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

    def _iter_step_tool_calls(step: dict):
        if not isinstance(step, dict):
            return
        tcs = step.get("tool_calls")
        if isinstance(tcs, list):
            for tc in tcs:
                if isinstance(tc, dict):
                    name = str(tc.get("name") or tc.get("tool") or "")
                    if not name:
                        continue
                    args = tc.get("args") or tc.get("arguments") or tc.get("parameters") or {}
                    if isinstance(args, str):
                        try:
                            args = json.loads(args)
                        except Exception:
                            args = {}
                    yield name, (args if isinstance(args, dict) else {})
        tc = step.get("toolCall") or step.get("tool_call")
        if isinstance(tc, dict):
            name = str(tc.get("name") or tc.get("tool") or "")
            if name:
                args = tc.get("args") or tc.get("arguments") or tc.get("parameters") or {}
                if isinstance(args, str):
                    try:
                        args = json.loads(args)
                    except Exception:
                        args = {}
                yield name, (args if isinstance(args, dict) else {})
        name = step.get("toolName") or step.get("tool") or step.get("name")
        if name and not tcs and not tc:
            args = step.get("args") or step.get("arguments") or step.get("parameters") or {}
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except Exception:
                    args = {}
            yield str(name), (args if isinstance(args, dict) else {})


MAX_TOOL_STEP_ERROR_LINES = 500


def _track_last_tool_step_error(payload: dict) -> None:
    """
    F-07 Non-Flooding Tool Step Error Tracker:
    Inspects ONLY the latest step in transcriptPath. If it is a GENERIC step with
    status ERROR/FAILED, or the result of a run_command whose line-anchored runtime
    exit line reports a non-zero code, logs it once (deduplicated by conversationId +
    step_index) to tool_step_errors.jsonl (separate from hook_errors.jsonl).
    File contents returned by read_file never count, even if they quote an exit line.
    """
    try:
        tpath_str = str(payload.get("transcriptPath") or "")
        if not tpath_str:
            return
        tp = Path(tpath_str)
        if not tp.is_file():
            return

        with tp.open("rb") as f:
            size = tp.stat().st_size
            f.seek(max(0, size - 65536))
            raw_lines = f.read().decode("utf-8", errors="replace").splitlines()

        parsed: list[tuple[int, dict]] = []
        for idx, raw_line in enumerate(raw_lines):
            s_str = raw_line.strip().lstrip("\ufeff")
            if not s_str:
                continue
            try:
                obj = json.loads(s_str)
                if isinstance(obj, dict):
                    parsed.append((idx, obj))
            except Exception:
                continue

        if not parsed:
            return
        last_line_idx, last_step = parsed[-1]
        if last_step.get("type") not in ("GENERIC", "CORTEX_STEP_TYPE_GENERIC"):
            return

        status = str(last_step.get("status") or "").strip().upper()
        content = str(last_step.get("content") or "")
        is_err_status = status in ("ERROR", "FAILED")

        # Attribute an exit code only to a run_command result step (structured exit_code first,
        # falling back to positional tool-call index only on unstructured transcripts).
        structured = transcript_has_structured_exit_codes([s for _, s in parsed])
        prev_pos = None
        prev_step = None
        for pos in range(len(parsed) - 2, -1, -1):
            if parsed[pos][1].get("type") in ("PLANNER_RESPONSE", "CORTEX_STEP_TYPE_PLANNER_RESPONSE"):
                prev_pos = pos
                prev_step = parsed[pos][1]
                break
        exit_code = step_exit_code(last_step, structured_transcript=True)
        if exit_code is None and prev_step is not None and prev_pos is not None:
            prev_tools = [n for n, _ in _iter_step_tool_calls(prev_step)]
            batch_all_run_cmd = bool(prev_tools) and all(n == "run_command" for n in prev_tools)
            if "run_command" in prev_tools and (not structured or batch_all_run_cmd):
                gen_idx = sum(
                    1 for _, s in parsed[prev_pos + 1 :]
                    if s.get("type") in ("GENERIC", "CORTEX_STEP_TYPE_GENERIC")
                ) - 1
                if 0 <= gen_idx < len(prev_tools) and prev_tools[gen_idx] == "run_command":
                    exit_code = step_exit_code(last_step, structured_transcript=False)
        is_nonzero_exit = exit_code is not None and exit_code != 0

        if not is_err_status and not is_nonzero_exit:
            return

        conv_id = str(payload.get("conversationId") or "unknown")
        step_idx = last_step.get("step_index", last_step.get("stepIdx", f"sz{size}_{last_line_idx}"))
        dedup_key = f"{conv_id}:{step_idx}"

        seen_override = os.environ.get("K3_TOOL_ERRORS_SEEN_PATH")
        seen_path = Path(seen_override) if seen_override else (get_plugin_state_dir() / "tool_errors_seen.json")
        with heartbeat_lock(seen_path) as acquired:
            if not acquired:
                log_hook_error("post_invocation_gate", TimeoutError("heartbeat_lock contention"), f"tool_errors_seen:{seen_path}")
                return
            seen_data: dict = {"keys": []}
            if seen_path.is_file():
                try:
                    loaded = json.loads(seen_path.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict) and isinstance(loaded.get("keys"), list):
                        seen_data = loaded
                except Exception:
                    seen_data = {"keys": []}

            keys_list: list[str] = [str(k) for k in seen_data.get("keys", [])]
            if dedup_key in keys_list:
                return

            keys_list.append(dedup_key)
            if len(keys_list) > 200:
                keys_list = keys_list[-200:]
            atomic_write_json(seen_path, {"keys": keys_list})

        log_override = os.environ.get("K3_TOOL_STEP_ERROR_LOG")
        err_log = Path(log_override) if log_override else (get_plugin_log_dir() / "tool_step_errors.jsonl")
        rec = {
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "conversation_id": conv_id,
            "step_index": step_idx,
            "status": status,
            "exit_code": exit_code if is_nonzero_exit else None,
            "snippet": content[:300],
        }
        raw_lim = (os.environ.get("K3_MAX_TOOL_STEP_ERROR_LINES") or "").strip()
        try:
            parsed_lim = int(raw_lim) if raw_lim else MAX_TOOL_STEP_ERROR_LINES
            limit = parsed_lim if parsed_lim >= 1 else MAX_TOOL_STEP_ERROR_LINES
        except ValueError:
            limit = MAX_TOOL_STEP_ERROR_LINES
        append_jsonl_bounded(err_log, rec, max_lines=limit)
    except Exception as exc:
        log_hook_error("post_invocation_gate", exc, "track_last_tool_step_error")


def find_task_md(artifact_dir: str) -> Path | None:
    """Checks artifact dir root for task.md."""
    if not artifact_dir:
        return None
    p = Path(artifact_dir) / "task.md"
    if p.exists():
        return p
    return None


def parse_tasks(task_path: Path) -> dict:
    """Parse task items in task.md.

    Recognizes:
    - [x] completed
    - [/] in-progress
    - [ ] pending
    """
    text = task_path.read_text(encoding="utf-8-sig", errors="replace").lstrip("\ufeff")
    lines = text.splitlines()

    completed = 0
    in_progress = 0
    pending = 0

    for line in lines:
        stripped = line.strip().lstrip("\ufeff")
        if re.match(r"^-\s*\[x\]", stripped, re.IGNORECASE):
            completed += 1
        elif re.match(r"^-\s*\[\/\]", stripped):
            in_progress += 1
        elif re.match(r"^-\s*\[\s*\]", stripped):
            pending += 1

    total = completed + in_progress + pending
    remaining = in_progress + pending

    return {
        "total": total,
        "completed": completed,
        "in_progress": in_progress,
        "pending": pending,
        "remaining": remaining,
    }


MAX_FORCED_CONTINUES = 3


def _get_post_inv_state_path() -> Path:
    override = os.environ.get("K3_POST_INV_STATE")
    if override:
        return Path(override)
    return get_plugin_state_dir() / "post_invocation_gate_state.json"


def _check_and_bump_force_continue(conv_id: str, task_path: Path) -> bool:
    """
    Returns True if force_continue is still under MAX_FORCED_CONTINUES for this
    (conversationId, task_path, task_sha1), incrementing the counter atomically.
    """
    try:
        task_sha = hashlib.sha1(task_path.read_bytes()).hexdigest()[:16]
    except OSError:
        task_sha = "unreadable"
    key = f"{conv_id or 'anon'}:{str(task_path)}:{task_sha}"
    state_path = _get_post_inv_state_path()
    try:
        with heartbeat_lock(state_path) as acquired:
            if not acquired:
                log_hook_error("post_invocation_gate", TimeoutError("heartbeat_lock contention"), f"post_inv_state:{state_path}")
                return False
            try:
                state = json.loads(state_path.read_text(encoding="utf-8")) if state_path.is_file() else {}
                if not isinstance(state, dict):
                    state = {}
            except Exception:
                state = {}

            entry = state.get(key) if isinstance(state.get(key), dict) else {}
            count = int(entry.get("count", 0))
            if count >= MAX_FORCED_CONTINUES:
                return False

            state[key] = {
                "count": count + 1,
                "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            }
            if len(state) > 200:
                items = sorted(
                    state.items(),
                    key=lambda kv: kv[1].get("ts", "") if isinstance(kv[1], dict) else "",
                )[-200:]
                state = dict(items)
            atomic_write_json(state_path, state)
    except Exception as exc:
        log_hook_error("post_invocation_gate", exc, "write_post_inv_state")
    return True


def evaluate_post_invocation(payload: dict) -> dict:
    """
    Evaluates the PostInvocation / Stop task-completion gate.
    Recognizes agy v1.5.6 `continuationActive` / `continuation_active: true`
    (preventing infinite continuation loops) and caps per-task force_continue runs.
    """
    try:
        if not isinstance(payload, dict):
            return {}
        if payload.get("continuation_active") is True or payload.get("continuationActive") is True:
            return {}

        artifact_dir = str(payload.get("artifactDirectoryPath") or "")
        invocation_num = int(payload.get("invocationNum", 0) or 0)

        # Only check after a few invocations (let the agent warm up)
        if invocation_num < 3:
            return {}

        task_path = find_task_md(artifact_dir)
        if not task_path:
            # No task.md — nothing to enforce
            return {}

        stats = parse_tasks(task_path)
        total = stats["total"]
        remaining = stats["remaining"]
        completed = stats["completed"]
        in_progress = stats["in_progress"]
        pending = stats["pending"]

        if total == 0 or remaining <= 0:
            return {}

        conv_id = str(payload.get("rootConversationId") or payload.get("conversationId") or "")
        if not _check_and_bump_force_continue(conv_id, task_path):
            return {}

        detail_parts = []
        if in_progress > 0:
            detail_parts.append(f"{in_progress} in-progress")
        if pending > 0:
            detail_parts.append(f"{pending} pending")
        detail_str = ", ".join(detail_parts)

        msg = (
            f"STOP-GATE: {remaining}/{total} tasks remain incomplete in task.md ({detail_str}). "
            f"Do not stop until all tasks are marked [x]. "
            f"Completed: {completed}/{total}."
        )
        if str(payload.get("hookEventName") or "") == "Stop":
            return {"decision": "continue", "reason": msg}
        return {
            "injectSteps": [{"systemMessage": {"systemMessage": msg}}],
            "terminationBehavior": "force_continue",
        }
    except Exception as exc:
        log_hook_error("post_invocation_gate", exc, "evaluate_post_invocation")
        return {}


def main():
    if hasattr(sys.stdin, "buffer"):
        import io
        sys.stdin = io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8-sig", errors="replace")
    if hasattr(sys.stdout, "buffer"):
        import io
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

    record_heartbeat("post_invocation_gate", "PostInvocation")

    try:
        raw = sys.stdin.read().lstrip("\ufeff").strip().lstrip("\ufeff").strip()
        if not raw:
            print(json.dumps({}))
            return
        payload = json.loads(raw)
    except (json.JSONDecodeError, ValueError) as e:
        log_hook_error("post_invocation_gate", e, "stdin_read")
        print(json.dumps({}))
        return

    if isinstance(payload, dict):
        _track_last_tool_step_error(payload)

    print(json.dumps(evaluate_post_invocation(payload if isinstance(payload, dict) else {})))


if __name__ == "__main__":
    main()
