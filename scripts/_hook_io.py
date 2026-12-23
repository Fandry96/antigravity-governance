#!/usr/bin/env python3
"""
_hook_io.py — Shared Hook I/O, Tool-Call Extraction, and Error Sink Helpers
Google Antigravity 2.0 / v2.24.0 Governance Pipeline

Provides:
- _iter_step_tool_calls(step): Unified tool invocation iterator for v2.24.0
  (PLANNER_RESPONSE step["tool_calls"] list) and legacy/synthetic formats
  (step["toolCall"] dict, stringified JSON args).
- _extract_target_path(args): Robust target path extractor across v2.24.0 (Path)
  and legacy (TargetFile, AbsolutePath) conventions.
- log_hook_error(hook_name, exc, context): Fail-open structured error sink
  appending JSONL entries to .agents/logs/hook_errors.jsonl (or K3_HOOK_ERROR_LOG).
"""

import contextlib
import datetime
import json
import os
import re
import sys
import threading
import time
import traceback
from pathlib import Path
from typing import Iterator, Tuple

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

_PATH_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: dict[str, threading.RLock] = {}


def _get_path_lock(path: Path) -> threading.RLock:
    try:
        key = str(path.resolve())
    except OSError:
        key = os.path.abspath(str(path))
    with _PATH_LOCKS_GUARD:
        lock = _PATH_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _PATH_LOCKS[key] = lock
        return lock

# Locate workspace root cleanly (AGY_WORKSPACE_ROOT env -> ancestor with .agents -> cwd)
_CURR = Path(__file__).resolve()
_ENV_WS = os.environ.get("AGY_WORKSPACE_ROOT", "").strip()
if _ENV_WS and Path(_ENV_WS).exists():
    REPO_ROOT = Path(_ENV_WS).resolve()
else:
    REPO_ROOT = next((p for p in _CURR.parents if (p / ".agents").exists()), Path.cwd())

DEFAULT_ERROR_LOG = REPO_ROOT / ".agents" / "logs" / "hook_errors.jsonl"
DEFAULT_HEARTBEAT_PATH = REPO_ROOT / ".agents" / "state" / "hook_heartbeat.json"

CORE_GOVERNANCE_HOOKS = (
    "secret_gate",
    "inject_context",
    "tool_router",
    "sgl_gate",
    "post_invocation_gate",
    "session_log",
)
AUX_GOVERNANCE_HOOKS = (
    "mcp_redirect",
    "skill_open_logger",
)


def parse_hook_stdin(raw: str | bytes | None) -> dict:
    """
    Safely parses hook JSON stdin after stripping UTF-8 BOM (\\ufeff) and whitespace.
    Returns {} on empty, whitespace-only, or BOM-only input without raising JSONDecodeError.
    """
    if raw is None:
        return {}
    if isinstance(raw, bytes):
        text = raw.decode("utf-8-sig", errors="replace")
    else:
        text = str(raw)
    cleaned = text.lstrip("\ufeff").strip().lstrip("\ufeff").strip()
    if not cleaned:
        return {}
    loaded = json.loads(cleaned)
    return loaded if isinstance(loaded, dict) else {}


def get_plugin_root() -> Path:
    """Returns PLUGIN_ROOT set by agy v1.5.3+ plugin runner, falling back to plugin dir."""
    env_root = os.environ.get("PLUGIN_ROOT", "").strip()
    return Path(env_root) if env_root else _CURR.parents[1]


def get_plugin_data(repo_root: Path | str | None = None) -> Path:
    """Returns PLUGIN_DATA set by agy v1.5.3+ plugin runner, falling back to .agents/state."""
    env_data = os.environ.get("PLUGIN_DATA", "").strip()
    if env_data:
        return Path(env_data)
    base = Path(repo_root) if repo_root is not None else REPO_ROOT
    return base / ".agents" / "state"


def get_plugin_state_dir(repo_root: Path | str | None = None) -> Path:
    """Returns .agents/state when inside a K3 .agents workspace, else PLUGIN_DATA (agy v1.5.3+)."""
    base = Path(repo_root) if repo_root is not None else REPO_ROOT
    if (base / ".agents").exists():
        return base / ".agents" / "state"
    env_data = os.environ.get("PLUGIN_DATA", "").strip()
    if env_data:
        return Path(env_data)
    return base / ".agents" / "state"


def get_plugin_log_dir(repo_root: Path | str | None = None) -> Path:
    """Returns .agents/logs when inside a K3 .agents workspace, else PLUGIN_DATA/logs (agy v1.5.3+)."""
    base = Path(repo_root) if repo_root is not None else REPO_ROOT
    if (base / ".agents").exists():
        return base / ".agents" / "logs"
    env_data = os.environ.get("PLUGIN_DATA", "").strip()
    if env_data:
        return Path(env_data) / "logs"
    return base / ".agents" / "logs"


def get_error_log_path() -> Path:
    override = os.environ.get("K3_HOOK_ERROR_LOG")
    if override:
        return Path(override)
    if not (REPO_ROOT / ".agents").exists() and os.environ.get("PLUGIN_DATA", "").strip():
        return Path(os.environ["PLUGIN_DATA"].strip()) / "hook_errors.jsonl"
    return DEFAULT_ERROR_LOG


def get_heartbeat_path(repo_root: Path | str | None = None) -> Path:
    override = os.environ.get("K3_HEARTBEAT_PATH")
    if override:
        return Path(override)
    base = Path(repo_root) if repo_root is not None else REPO_ROOT
    if not (base / ".agents").exists() and os.environ.get("PLUGIN_DATA", "").strip():
        return Path(os.environ["PLUGIN_DATA"].strip()) / "hook_heartbeat.json"
    return base / ".agents" / "state" / "hook_heartbeat.json"


def log_hook_error(hook_name: str, exc: Exception, context: str = "") -> None:
    """
    Appends a structured error record to hook_errors.jsonl fail-open (bounded).
    Never raises an exception under any circumstance.
    """
    try:
        p = get_error_log_path()
        tb = traceback.extract_tb(sys.exc_info()[2])
        line_no = 0
        if tb:
            for frame in reversed(tb):
                fn = frame.filename.replace("\\", "/").lower()
                if "antigravity-governance" in fn or "/plugins/" in fn or "/.agents/" in fn:
                    line_no = frame.lineno
                    break
            if not line_no:
                line_no = tb[-1].lineno
        rec = {
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "hook": hook_name,
            "error": f"{type(exc).__name__}: {str(exc)}",
            "line": line_no,
            "context": str(context)[:500] if context else "",
        }
        append_jsonl_bounded(p, rec, max_lines=1000, log_errors=False)
    except Exception:
        pass


def _validate_file_path(raw: Path | str, *, require_json_or_dir: bool = False) -> Path:
    """Validate that `raw` is a concrete file path, rejecting empty/dot/key-like inputs."""
    if not isinstance(raw, (Path, str)):
        raise ValueError(f"Expected Path or str, got {type(raw).__name__}")
    if isinstance(raw, str) and not raw.strip():
        raise ValueError("Expected non-empty file path")
    p = Path(raw)
    if not p.name or p.name in (".", ".."):
        raise ValueError(f"Invalid file path: {raw!r}")
    if require_json_or_dir and len(p.parts) <= 1 and p.suffix.lower() != ".json":
        raise ValueError(f"hb_path must be a file path, got key-like value: {raw!r}")
    return p


@contextlib.contextmanager
def heartbeat_lock(hb_path: Path | str, max_retries: int = 60, retry_delay: float = 0.004) -> Iterator[bool]:
    """
    In-process (per-path RLock) + cross-process (msvcrt.locking / fcntl.flock) advisory
    lock using a companion .lock file so concurrent hook threads and processes serialize
    read-modify-write access without PermissionError races.
    """
    hb_path = _validate_file_path(hb_path)
    lock_path = hb_path.with_name(f"{hb_path.name}.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    path_lock = _get_path_lock(lock_path)
    with path_lock:
        fh = None
        acquired = False
        try:
            try:
                with open(lock_path, "xb") as init_fh:
                    init_fh.write(b"0")
                    init_fh.flush()
            except FileExistsError:
                pass
            except OSError:
                pass
            fh = open(lock_path, "r+b")
            for _ in range(max_retries):
                try:
                    fh.seek(0)
                    if sys.platform == "win32":
                        msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                    else:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    acquired = True
                    break
                except OSError:
                    time.sleep(retry_delay)
            if acquired and fh.seek(0, os.SEEK_END) == 0:
                fh.write(b"0")
                fh.flush()
        except Exception:
            acquired = False

        try:
            yield acquired
        finally:
            if fh is not None:
                if acquired:
                    try:
                        fh.seek(0)
                        if sys.platform == "win32":
                            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                        else:
                            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                    except OSError:
                        pass
                try:
                    fh.close()
                except OSError:
                    pass


def _atomic_write_text(path: Path | str, payload: str) -> None:
    """PID+TID-safe fsync'd atomic text write with Windows PermissionError retry (never truncates in-place)."""
    path = _validate_file_path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    last_exc: Exception | None = None
    try:
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        for _ in range(15):
            try:
                tmp.replace(path)
                return
            except PermissionError as exc:
                last_exc = exc
                time.sleep(0.005)
        if last_exc is not None:
            raise last_exc
    finally:
        if tmp.exists():
            tmp.unlink(missing_ok=True)


def append_jsonl_bounded(
    path: Path | str,
    record: dict,
    max_lines: int = 1000,
    *,
    log_errors: bool = True,
) -> None:
    """Locked, \\n-safe, bounded JSONL appender (ensure_ascii=True prevents \\u2028/\\u2029 record splits)."""
    try:
        p = _validate_file_path(path)
        limit = max(1, int(max_lines))
        new_line = json.dumps(record, ensure_ascii=True)
        with heartbeat_lock(p) as acquired:
            if not acquired:
                if log_errors:
                    log_hook_error("_hook_io", TimeoutError("heartbeat_lock contention"), f"append_jsonl_bounded:{path}")
                return
            p.parent.mkdir(parents=True, exist_ok=True)
            existing = (
                [ln.rstrip("\r") for ln in p.read_text(encoding="utf-8", errors="replace").split("\n") if ln.rstrip("\r")]
                if p.is_file()
                else []
            )
            if len(existing) + 1 <= limit:
                with open(p, "a", encoding="utf-8", newline="\n") as fh:
                    fh.write(new_line + "\n")
                    fh.flush()
            else:
                trimmed = (existing + [new_line])[-limit:]
                _atomic_write_text(p, "\n".join(trimmed) + "\n")
    except Exception as exc:
        if log_errors:
            log_hook_error("_hook_io", exc, f"append_jsonl_bounded:{path}")


def atomic_write_json(path: Path | str, data: dict) -> None:
    """PID+TID-safe fsync'd atomic JSON write with Windows PermissionError retry."""
    path = Path(path)
    payload = json.dumps(data, indent=2, ensure_ascii=False)
    _atomic_write_text(path, payload)


def _read_heartbeat_file(hb_path: Path | str, strict: bool = False) -> dict | None:
    """
    Reads hook_heartbeat.json with transient retry.
    When strict=True and the file exists on disk but is empty, non-dict, or unparseable,
    returns None so callers never clobber an existing heartbeat file with {}.
    """
    hb_path = Path(hb_path)
    if not hb_path.is_file():
        return {}
    last_exc: Exception | None = None
    for _ in range(5):
        try:
            raw = hb_path.read_text(encoding="utf-8").strip()
            if not raw:
                last_exc = ValueError("empty heartbeat file")
                time.sleep(0.005)
                continue
            loaded = json.loads(raw)
            if not isinstance(loaded, dict):
                last_exc = ValueError(f"expected dict heartbeat, got {type(loaded).__name__}")
                time.sleep(0.005)
                continue
            return loaded
        except Exception as exc:
            last_exc = exc
            time.sleep(0.005)
    if last_exc is not None:
        log_hook_error("_hook_io", last_exc, f"load_heartbeat:{hb_path}")
    return None if strict else {}


def load_heartbeat(repo_root: Path | str | None = None) -> dict:
    hb_path = get_heartbeat_path(repo_root)
    res = _read_heartbeat_file(hb_path, strict=False)
    return res if isinstance(res, dict) else {}


def merge_heartbeat_fields(
    hb_path: Path | str,
    updates: dict,
    defaults: dict | None = None,
    max_retries: int = 60,
) -> dict:
    """
    Atomically merges top-level fields into `hb_path` under `heartbeat_lock`
    without losing concurrent per-hook counter or canary updates.
    """
    try:
        hb_path = _validate_file_path(hb_path, require_json_or_dir=True)
        with heartbeat_lock(hb_path, max_retries=max_retries) as acquired:
            if not acquired:
                log_hook_error("_hook_io", TimeoutError("heartbeat_lock contention"), f"merge_heartbeat_fields:{hb_path}")
                return _read_heartbeat_file(hb_path, strict=False) or {}
            hb = _read_heartbeat_file(hb_path, strict=True)
            if hb is None:
                return {}
            if defaults:
                for k, v in defaults.items():
                    hb.setdefault(k, v)
            hb.update(updates)
            atomic_write_json(hb_path, hb)
            return hb
    except Exception as exc:
        log_hook_error("_hook_io", exc, f"merge_heartbeat_fields:{hb_path}")
        return {}


def record_heartbeat(
    hook_name: str,
    event: str,
    repo_root: Path | str | None = None,
    is_turn0: bool = False,
    extra_top_level: dict | None = None,
) -> dict:
    """
    Records a per-hook execution heartbeat into hook_heartbeat.json fail-open.
    Maintains top-level last_pre_invocation_ts, last_stop_ts, turn0_seq, and hooks[hook_name].
    Uses heartbeat_lock + strict non-clobber read so concurrent Windows hooks never wipe state.
    """
    try:
        hb_path = get_heartbeat_path(repo_root)
        with heartbeat_lock(hb_path) as acquired:
            if not acquired:
                log_hook_error(hook_name, TimeoutError("heartbeat_lock contention"), f"record_heartbeat:{hb_path}")
                return _read_heartbeat_file(hb_path, strict=False) or {}
            hb = _read_heartbeat_file(hb_path, strict=True)
            if hb is None:
                return {}
            now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
            turn0_seq = int(hb.get("turn0_seq", 0))
            if is_turn0:
                turn0_seq += 1
                hb["turn0_seq"] = turn0_seq
                hb["last_pre_invocation_ts"] = now_iso
            elif event == "PreInvocation" and "last_pre_invocation_ts" not in hb:
                hb["last_pre_invocation_ts"] = now_iso

            if event == "Stop":
                hb["last_stop_ts"] = now_iso

            hooks = hb.get("hooks")
            if not isinstance(hooks, dict):
                hooks = {}
                hb["hooks"] = hooks

            prev = hooks.get(hook_name)
            prev_count = int(prev.get("count", 0)) if isinstance(prev, dict) else 0
            hooks[hook_name] = {
                "last_ts": now_iso,
                "event": event,
                "count": prev_count + 1,
                "last_turn0_seq": turn0_seq,
                "plugin_env": {
                    "PLUGIN_ROOT": bool(os.environ.get("PLUGIN_ROOT", "").strip()),
                    "PLUGIN_DATA": bool(os.environ.get("PLUGIN_DATA", "").strip()),
                },
            }

            if extra_top_level:
                hb.update(extra_top_level)
            hb["last_plugin_env"] = hooks[hook_name]["plugin_env"]

            atomic_write_json(hb_path, hb)
            return hb
    except Exception as exc:
        log_hook_error(hook_name, exc, "record_heartbeat")
        return {}


def check_hook_staleness(hb_data: dict, stale_turns: int = 5) -> list[str]:
    """
    Checks whether any core governance hook has gone silent across `stale_turns`
    Turn-0 user sessions (or `stale_turns * 2` for tool-specific auxiliary hooks).
    Uses turn0_seq delta rather than wall-clock hours so idle weekends never false-alarm.
    """
    if not isinstance(hb_data, dict):
        return []
    turn0_seq = int(hb_data.get("turn0_seq", 0))
    if turn0_seq < stale_turns:
        return []
    hooks = hb_data.get("hooks")
    if not isinstance(hooks, dict):
        hooks = {}

    stale: list[str] = []
    for h in CORE_GOVERNANCE_HOOKS:
        entry = hooks.get(h)
        if not isinstance(entry, dict):
            stale.append(f"{h} (never recorded)")
            continue
        lag = turn0_seq - int(entry.get("last_turn0_seq", 0))
        if lag >= stale_turns:
            stale.append(f"{h} (silent {lag} turns)")

    aux_limit = stale_turns * 2
    if turn0_seq >= aux_limit:
        for h in AUX_GOVERNANCE_HOOKS:
            entry = hooks.get(h)
            if not isinstance(entry, dict):
                stale.append(f"{h} (never recorded across {turn0_seq} turns)")
                continue
            lag = turn0_seq - int(entry.get("last_turn0_seq", 0))
            if lag >= aux_limit:
                stale.append(f"{h} (silent {lag} turns)")

    return stale


# Anchored: the runtime emits "Command exited with code N." (IDE) or
# "The command exited with code N." (agy CLI) on its own line. Because agy v1.6.1
# omits "NNN: " line-number prefixes from read_file output by default, callers must
# prefer structured `exit_code` via `step_exit_code` (or verify positionally that
# the step belongs to `run_command`) rather than relying on prefix-free exclusion.
_EXIT_LINE_RE = re.compile(r"(?aim)^[ \t]*(?:the[ \t]+)?command exited with code (-?\d+)\.?[ \t]*\r?$")
_STRICT_INT_RE = re.compile(r"^[+-]?\d+$", re.ASCII)


def extract_command_exit_code(content: str) -> int | None:
    """Returns the exit code from the first runtime-emitted exit line, or None."""
    if not content:
        return None
    m = _EXIT_LINE_RE.search(str(content))
    if not m:
        return None
    try:
        return int(m.group(1))
    except ValueError:
        return None


def _parse_strict_int(raw: object) -> int | None:
    if isinstance(raw, bool) or raw is None:
        return None
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str):
        s = raw.strip()
        if _STRICT_INT_RE.fullmatch(s):
            try:
                return int(s)
            except ValueError:
                return None
    return None


def step_exit_code(step: dict, *, structured_transcript: bool = False) -> int | None:
    """
    Returns the command exit code from a transcript result step, or None.
    Prefers the structured `exit_code` field emitted on `run_command` GENERIC steps
    (never present on `read_file` steps). When `structured_transcript` is True, or
    when an explicit `exit_code` key is present with an invalid value, never falls
    back to regex; otherwise falls back to line-anchored `extract_command_exit_code`.
    """
    if not isinstance(step, dict):
        return None
    tr = step.get("toolResult")
    has_explicit_key = "exit_code" in step or (isinstance(tr, dict) and "exit_code" in tr)
    raw = step.get("exit_code")
    if raw is None and isinstance(tr, dict):
        raw = tr.get("exit_code")
    parsed = _parse_strict_int(raw)
    if parsed is not None:
        return parsed
    if structured_transcript or has_explicit_key:
        return None
    tr_content = tr.get("content") if isinstance(tr, dict) else ""
    content = str(step.get("content") or tr_content or "")
    return extract_command_exit_code(content)


def transcript_has_structured_exit_codes(steps: list) -> bool:
    """Returns True if any step in steps carries a valid structured integer exit_code field."""
    return any(step_exit_code(s, structured_transcript=True) is not None for s in (steps or []))


def verify_parallel_result_order(steps: list) -> tuple[int, list[str]]:
    """
    Verifies that mixed parallel tool batches containing `run_command` return GENERIC
    results in the same positional order as `PLANNER_RESPONSE.tool_calls`.
    Returns (checked_batch_count, violation_messages).
    """
    checked = 0
    violations: list[str] = []
    if not isinstance(steps, list):
        return checked, violations
    for i, step in enumerate(steps):
        if not isinstance(step, dict) or step.get("type") not in ("PLANNER_RESPONSE", "CORTEX_STEP_TYPE_PLANNER_RESPONSE"):
            continue
        names = [n for n, _ in _iter_step_tool_calls(step)]
        if len(names) < 2 or "run_command" not in names or len(set(names)) < 2:
            continue
        res = steps[i + 1 : i + 1 + len(names)]
        if len(res) != len(names) or not all(
            isinstance(g, dict) and g.get("type") in ("GENERIC", "CORTEX_STEP_TYPE_GENERIC") for g in res
        ):
            continue
        call_pos = [k for k, n in enumerate(names) if n == "run_command"]
        res_pos = [k for k, g in enumerate(res) if step_exit_code(g, structured_transcript=True) is not None]
        if len(res_pos) == len(call_pos):
            checked += 1
            if call_pos != res_pos:
                sidx = step.get("step_index", step.get("stepIdx", i))
                violations.append(
                    f"step {sidx}: run_command call_pos={call_pos} != exit_code res_pos={res_pos} (tools={names})"
                )
    return checked, violations


# Empirical baseline: every tool name seen across 536 local transcripts
# (2026-10-25). An unseen name in a live transcript means the runtime changed.
KNOWN_TOOL_NAMES = frozenset({
    "read_file", "edit_file", "write_file", "run_command", "manage_task",
    "invoke_subagent", "define_subagent", "manage_subagents", "send_message",
    "ask_question", "schedule", "search_web", "list_resources", "read_resource",
    "call_mcp_tool", "generate_image", "ask_permission",
    "view_file", "write_to_file", "replace_file_content", "multi_replace_file_content",
    "read_url_content", "grep_search", "list_dir", "find_by_name",
    # Added 2026-11-08: Plugin Marketplace tools (IDE v2.29.x)
    "list_plugin_accounts", "search_marketplace",
    # Added 2026-11-21: Antigravity v2.31.0-v2.34.0 / agy v1.5.5-v1.5.12 native tools
    "exit_plan_mode", "webview_browser",
    "swarm", "post_message", "read_board", "swarm_wait",
    "run_workflow",
    # Added 2026-11-26: plan-mode handback + live status/checklist UI tools
    "enter_plan_mode", "update_focus", "update_steps",
    # Added 2026-12-06: custom skill permission grant tool
    "ask_custom_permission",
    # Added 2026-12-09: goal/subagent completion tool
    "finish",
})


def find_unknown_tool_names(steps: list) -> list[str]:
    """Returns tool names in transcript steps absent from KNOWN_TOOL_NAMES (mcp_* excluded)."""
    unknown: set[str] = set()
    for step in steps:
        for name, _ in _iter_step_tool_calls(step):
            if name and name not in KNOWN_TOOL_NAMES and not name.startswith("mcp_"):
                unknown.add(name)
    return sorted(unknown)


def is_subagent_transcript(transcript_path: str | Path | None, head_bytes: int = 65536) -> bool:
    """
    Subagent transcripts never contain a USER_INPUT step (their prompt arrives as a
    SYSTEM_MESSAGE); main conversations start with one. Unreadable or empty
    transcripts return False so the caller keeps counting the turn.
    """
    if not transcript_path:
        return False
    p = Path(transcript_path)
    if not p.is_file():
        return False
    try:
        with p.open("rb") as fh:
            head = fh.read(head_bytes).decode("utf-8", errors="replace")
    except Exception:
        return False
    parsed_any = False
    for line in head.splitlines():
        line = line.strip().lstrip("\ufeff")
        if not line:
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if isinstance(obj, dict):
            parsed_any = True
            if obj.get("type") in ("USER_INPUT", "CORTEX_STEP_TYPE_USER_INPUT") or "userInput" in obj:
                return False
    return parsed_any


def _iter_step_tool_calls(step: dict) -> Iterator[Tuple[str, dict]]:
    """
    Yields (tool_name: str, args_dict: dict) for all tool invocations in a step.
    Handles:
    - v2.24.0 PLANNER_RESPONSE with step["tool_calls"] list
    - Legacy / synthetic step["toolCall"] or step["tool_call"] dict
    - Direct step dict with name/tool
    - Stringified JSON args
    """
    if not isinstance(step, dict):
        return

    # 1. v2.24.0 PLANNER_RESPONSE list
    tool_calls = step.get("tool_calls")
    if isinstance(tool_calls, list):
        for tc in tool_calls:
            if isinstance(tc, dict):
                name = str(tc.get("name") or tc.get("tool") or "")
                raw_args = tc.get("args") or tc.get("arguments") or tc.get("parameters") or {}
                if isinstance(raw_args, str):
                    try:
                        raw_args = json.loads(raw_args)
                    except Exception:
                        raw_args = {}
                args = raw_args if isinstance(raw_args, dict) else {}
                if name:
                    yield name, args

    # 2. Legacy / compact dict
    tc = step.get("toolCall") or step.get("tool_call")
    if isinstance(tc, dict):
        name = str(tc.get("name") or tc.get("tool") or "")
        raw_args = tc.get("args") or tc.get("arguments") or tc.get("parameters") or {}
        if isinstance(raw_args, str):
            try:
                raw_args = json.loads(raw_args)
            except Exception:
                raw_args = {}
        args = raw_args if isinstance(raw_args, dict) else {}
        if name:
            yield name, args

    # 3. Direct step tool entry (if tool_calls and toolCall were not present)
    if not tool_calls and not tc:
        name = step.get("toolName") or step.get("tool") or step.get("name")
        if name:
            raw_args = step.get("args") or step.get("arguments") or step.get("parameters") or {}
            if isinstance(raw_args, str):
                try:
                    raw_args = json.loads(raw_args)
                except Exception:
                    raw_args = {}
            args = raw_args if isinstance(raw_args, dict) else {}
            yield str(name), args


def _extract_target_path(args: dict) -> str:
    """
    Extracts the file path from tool args across v2.24.0 (Path) and legacy (TargetFile, AbsolutePath) styles.
    Strips outer quotes and whitespace.
    """
    if not isinstance(args, dict):
        return ""
    target = (
        args.get("Path")
        or args.get("path")
        or args.get("TargetFile")
        or args.get("target_file")
        or args.get("targetFile")
        or args.get("AbsolutePath")
        or args.get("absolutePath")
        or args.get("file_path")
        or args.get("filePath")
        or ""
    )
    return str(target).strip().strip("'\"")


__all__ = [
    "REPO_ROOT",
    "DEFAULT_ERROR_LOG",
    "DEFAULT_HEARTBEAT_PATH",
    "CORE_GOVERNANCE_HOOKS",
    "AUX_GOVERNANCE_HOOKS",
    "KNOWN_TOOL_NAMES",
    "parse_hook_stdin",
    "get_plugin_root",
    "get_plugin_data",
    "get_plugin_state_dir",
    "get_plugin_log_dir",
    "get_error_log_path",
    "get_heartbeat_path",
    "heartbeat_lock",
    "append_jsonl_bounded",
    "log_hook_error",
    "atomic_write_json",
    "load_heartbeat",
    "merge_heartbeat_fields",
    "record_heartbeat",
    "check_hook_staleness",
    "extract_command_exit_code",
    "transcript_has_structured_exit_codes",
    "verify_parallel_result_order",
    "step_exit_code",
    "find_unknown_tool_names",
    "is_subagent_transcript",
    "_iter_step_tool_calls",
    "_extract_target_path",
]
