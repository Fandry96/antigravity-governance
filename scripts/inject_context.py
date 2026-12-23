#!/usr/bin/env python3
"""
PreInvocation Ephemeral Memory Hook
Google Antigravity 2.0 Native Hook

Injects a compact digest of recent project pitfalls as an ephemeral system
message on the first invocation of each user turn (invocationNum == 0),
bounded to a 3,000-character global budget.
"""

import contextlib
import hashlib
import sys
import json
import os
import subprocess
from datetime import datetime, timezone, timedelta
from pathlib import Path

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

_HOOK_IO_IMPORT_ERROR = ""
try:
    from _hook_io import (
        atomic_write_json,
        check_hook_staleness,
        get_error_log_path,
        get_heartbeat_path,
        get_plugin_log_dir,
        heartbeat_lock,
        load_heartbeat,
        log_hook_error,
        merge_heartbeat_fields,
        record_heartbeat,
    )
except Exception as _hook_io_exc:  # broken (not just missing) _hook_io must not crash the hook
    _HOOK_IO_IMPORT_ERROR = f"{type(_hook_io_exc).__name__}: {_hook_io_exc}"

    @contextlib.contextmanager
    def heartbeat_lock(hb_path: Path | str, max_retries: int = 60, retry_delay: float = 0.004):
        yield True

    def log_hook_error(hook_name: str, exc: Exception, context: str = "") -> None:
        pass

    def get_error_log_path() -> Path:
        override = os.environ.get("K3_HOOK_ERROR_LOG")
        if override:
            return Path(override)
        return (Path(os.environ["AGY_WORKSPACE_ROOT"].strip()).resolve() if os.environ.get("AGY_WORKSPACE_ROOT", "").strip() and Path(os.environ["AGY_WORKSPACE_ROOT"].strip()).exists() else Path.cwd()) / ".agents" / "logs" / "hook_errors.jsonl"

    def get_plugin_log_dir(repo_root: Path | None = None) -> Path:
        return (repo_root or (Path(os.environ["AGY_WORKSPACE_ROOT"].strip()).resolve() if os.environ.get("AGY_WORKSPACE_ROOT", "").strip() and Path(os.environ["AGY_WORKSPACE_ROOT"].strip()).exists() else Path.cwd())) / ".agents" / "logs"

    def get_heartbeat_path(repo_root: Path | None = None) -> Path:
        override = os.environ.get("K3_HEARTBEAT_PATH")
        if override:
            return Path(override)
        return (repo_root or (Path(os.environ["AGY_WORKSPACE_ROOT"].strip()).resolve() if os.environ.get("AGY_WORKSPACE_ROOT", "").strip() and Path(os.environ["AGY_WORKSPACE_ROOT"].strip()).exists() else Path.cwd())) / ".agents" / "state" / "hook_heartbeat.json"

    def atomic_write_json(path: Path | str, data: dict) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")

    def merge_heartbeat_fields(hb_path: Path | str, updates: dict, defaults: dict | None = None, max_retries: int = 60) -> dict:
        if isinstance(hb_path, str) and "/" not in hb_path and "\\" not in hb_path and not Path(hb_path).suffix:
            return {}
        hb_path = Path(hb_path)
        hb = json.loads(hb_path.read_text(encoding="utf-8")) if hb_path.is_file() else {}
        if defaults:
            for k, v in defaults.items():
                hb.setdefault(k, v)
        hb.update(updates)
        atomic_write_json(hb_path, hb)
        return hb

    def load_heartbeat(repo_root: Path | None = None) -> dict:
        p = get_heartbeat_path(repo_root)
        return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {}

    def record_heartbeat(hook_name: str, event: str, repo_root: Path | None = None, is_turn0: bool = False, extra_top_level: dict | None = None) -> dict:
        return load_heartbeat(repo_root)

    def check_hook_staleness(hb_data: dict, stale_turns: int = 5) -> list[str]:
        return []

try:
    from _hook_io import is_subagent_transcript
except Exception:  # broken (not just missing) _hook_io must not crash the hook
    def is_subagent_transcript(transcript_path=None, head_bytes: int = 65536) -> bool:
        return False

MAX_ENTRIES = 5
MAX_CHARS = 3000
BULLET_CAP = 160
CAUSE_CAP = 160
FIX_CAP = 240
CODE_HINT_CAP = 80
CAUSE_KEYS = ("**Root Cause**", "**Error**", "**Symptom**")
FIX_KEY = "**Fix**"
FENCES = ("```", "~~~")
PREAMBLE = (
    "[K3 ACTIVE DEFENSIVE MEMORY]\n"
    "The following recent failure modes were loaded from pitfalls.md:\n"
)


def _is_bullet(stripped: str) -> bool:
    return stripped.startswith(("- ", "* "))


def _has_key(bullet: str, key: str) -> bool:
    return bullet[2:].lstrip().startswith(key)


def _clip(text: str, cap: int) -> str:
    return text if len(text) <= cap else text[: cap - 1].rstrip() + "…"


def _parse_sections(text: str) -> list[dict]:
    """Parse ### sections with bullets and first fenced code line after each bullet."""
    sections: list[dict] = []
    cur: dict | None = None
    in_fence = False
    fence_first: str | None = None
    last_bullet: int | None = None

    for raw_line in text.lstrip("\ufeff").splitlines():
        stripped = raw_line.strip().lstrip("\ufeff")
        if stripped.startswith(FENCES):
            if in_fence and cur is not None and last_bullet is not None and fence_first:
                cur["code_after"].setdefault(last_bullet, fence_first)
            in_fence = not in_fence
            fence_first = None
            continue
        if in_fence:
            if fence_first is None and stripped:
                fence_first = stripped
            continue

        if stripped.startswith("### "):
            cur = {"header": stripped, "bullets": [], "code_after": {}}
            sections.append(cur)
            last_bullet = None
        elif stripped.startswith(("# ", "## ")):
            cur = None
            last_bullet = None
        elif cur is not None and _is_bullet(stripped):
            cur["bullets"].append(stripped)
            last_bullet = len(cur["bullets"]) - 1
        elif stripped and cur is not None:
            last_bullet = None

    return sections


def _compact(section: dict) -> str:
    """Render header + highest-priority cause bullet + Fix bullet (fallback: first 2 bullets)."""
    bullets: list[str] = section["bullets"]
    code_after: dict[int, str] = section["code_after"]

    cause_idx = next(
        (i for key in CAUSE_KEYS for i, b in enumerate(bullets) if _has_key(b, key)),
        None,
    )
    fix_idx = next((i for i, b in enumerate(bullets) if _has_key(b, FIX_KEY)), None)

    caps: dict[int, int] = {}
    if cause_idx is not None:
        caps[cause_idx] = CAUSE_CAP
    if fix_idx is not None:
        caps[fix_idx] = FIX_CAP
    if not caps:
        caps = {i: BULLET_CAP for i in range(min(2, len(bullets)))}

    out = [section["header"]]
    for idx in sorted(caps, key=lambda i: (i != cause_idx, i)):
        raw_bullet = bullets[idx]
        line = _clip(raw_bullet, caps[idx])
        if raw_bullet.rstrip().endswith(":") and idx in code_after:
            line += f" `{_clip(code_after[idx], CODE_HINT_CAP)}`"
        out.append(line)
    return "\n".join(out)


def _extract_recent_pitfalls(text: str, max_entries: int = MAX_ENTRIES) -> list[str]:
    """Extract and compact the last `max_entries` pitfall sections,
    falling back to the last `max_entries` clipped bullet lines if no ### headers exist."""
    sections = _parse_sections(text)
    if sections:
        return [_compact(sec) for sec in sections[-max_entries:]]

    # Fallback for flat bullet-only pitfall files
    bullets: list[str] = []
    in_fence = False
    for raw_line in text.lstrip("\ufeff").splitlines():
        stripped = raw_line.strip().lstrip("\ufeff")
        if stripped.startswith(FENCES):
            in_fence = not in_fence
            continue
        if not in_fence and _is_bullet(stripped):
            bullets.append(_clip(stripped, BULLET_CAP))
    return bullets[-max_entries:]


def _fit_budget(entries: list[str], preamble: str = PREAMBLE, max_chars: int = MAX_CHARS) -> list[str]:
    """Drop oldest entries until len(preamble + joined entries) <= max_chars."""
    kept = list(entries)
    while len(kept) > 1 and len(preamble + "\n".join(kept)) > max_chars:
        kept.pop(0)
    if kept and len(preamble + "\n".join(kept)) > max_chars:
        avail = max(0, max_chars - len(preamble))
        kept[0] = _clip(kept[0], avail)
    return kept


def _find_repo_root(payload: dict) -> Path:
    ws_candidates = list(payload.get("workspacePaths") or ([payload["cwd"]] if payload.get("cwd") else []))
    for ws in ws_candidates:
        p = Path(ws)
        if (p / ".agents").exists() or (p / "graphify-out").exists():
            return p.resolve()
    curr = Path(__file__).resolve()
    for parent in curr.parents:
        if (parent / ".agents").exists():
            return parent.resolve()
    env_ws = os.environ.get("AGY_WORKSPACE_ROOT", "").strip()
    if env_ws and Path(env_ws).exists():
        return Path(env_ws).resolve()
    return Path.cwd().resolve()


def _get_language_server_path() -> Path | None:
    env_path = os.environ.get("ANTIGRAVITY_LANGUAGE_SERVER_PATH")
    if env_path and Path(env_path).exists():
        return Path(env_path)

    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        cand = Path(local_app_data) / "Programs" / "Antigravity" / "resources" / "bin" / "language_server.exe"
        if cand.exists():
            return cand

    cand_home = Path.home() / "AppData" / "Local" / "Programs" / "Antigravity" / "resources" / "bin" / "language_server.exe"
    if cand_home.exists():
        return cand_home

    return None


def _get_hooks_doc_path() -> Path | None:
    env_doc = os.environ.get("ANTIGRAVITY_HOOKS_DOC_PATH")
    if env_doc and Path(env_doc).is_file():
        return Path(env_doc)

    home = os.environ.get("USERPROFILE") or os.environ.get("HOME")
    if home:
        cand = Path(home) / ".gemini" / "antigravity" / "builtin" / "skills" / "agy-customizations" / "docs" / "hooks.md"
        if cand.is_file():
            return cand

    cand_home = Path.home() / ".gemini" / "antigravity" / "builtin" / "skills" / "agy-customizations" / "docs" / "hooks.md"
    if cand_home.is_file():
        return cand_home

    return None


def _compute_file_sha256(path: Path | None) -> str | None:
    if path is None or not path.is_file():
        return None
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except Exception as exc:
        log_hook_error("inject_context", exc, f"sha256:{path}")
        return None


def _consume_prose_lint_findings(repo_root: Path, workspace_paths: list[str]) -> str:
    """
    Checks for unconsumed PostToolUse lint findings in .agents/state/prose_lint_findings.json,
    atomically marks them consumed=True, and returns the warning block for PreInvocation injection.
    """
    candidates: list[Path] = []
    override = os.environ.get("K3_PROSE_LINT_STATE")
    if override:
        candidates.append(Path(override))
    else:
        for ws in workspace_paths:
            candidates.append(Path(ws) / ".agents" / "state" / "prose_lint_findings.json")
        candidates.append(repo_root / ".agents" / "state" / "prose_lint_findings.json")

    seen_paths: set[str] = set()
    messages: list[str] = []
    for cand in candidates:
        try:
            key = str(cand.resolve()) if cand.exists() else str(cand)
        except Exception:
            key = str(cand)
        if key in seen_paths or not cand.is_file():
            continue
        seen_paths.add(key)
        try:
            with heartbeat_lock(cand) as acquired:
                if not acquired:
                    log_hook_error("inject_context", TimeoutError("heartbeat_lock contention"), f"consume_prose_lint:{cand}")
                    continue
                data = json.loads(cand.read_text(encoding="utf-8"))
                if isinstance(data, dict) and data.get("consumed") is False:
                    msg = str(data.get("message") or "").strip()
                    data["consumed"] = True
                    data["consumed_ts"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
                    atomic_write_json(cand, data)
                    if msg:
                        messages.append(msg)
        except Exception as exc:
            log_hook_error("inject_context", exc, f"consume_prose_lint:{cand}")

    return ("\n\n".join(messages) + "\n\n") if messages else ""


_TRANSIENT_ERR_MARKERS = (
    "URLError",
    "TimeoutError",
    "timed out",
    "SSLError",
    "RemoteDisconnected",
    "ConnectionResetError",
    "WinError 10054",
    "ConnectionRefusedError",
    "ConnectionAbortedError",
)


def _parse_utc_ts(ts_str: str) -> datetime | None:
    if not ts_str:
        return None
    try:
        dt = datetime.fromisoformat(ts_str)
        if dt.tzinfo is None:
            local_tz = datetime.now().astimezone().tzinfo or timezone.utc
            dt = dt.replace(tzinfo=local_tz).astimezone(timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _latest_tool_router_ok_ts(repo_root: Path) -> datetime | None:
    override = os.environ.get("K3_ROUTER_LOG_PATH")
    log_path = Path(override) if override else (get_plugin_log_dir(repo_root) / "tool_router.jsonl")
    if not log_path.is_file():
        return None
    try:
        with log_path.open("rb") as f:
            f.seek(max(0, log_path.stat().st_size - 65536))
            lines = f.read().decode("utf-8", errors="replace").splitlines()
        best: datetime | None = None
        for line in reversed(lines):
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if rec.get("status") in ("injected", "below_threshold", "probe", "short_prompt", "secret_blocked"):
                dt = _parse_utc_ts(str(rec.get("ts") or ""))
                if dt is not None and (best is None or dt > best):
                    best = dt
                    break
        return best
    except Exception:
        return None


def _check_recent_hook_errors(repo_root: Path, max_age_hours: int = 24, hb_data: dict | None = None) -> str:
    override = os.environ.get("K3_HOOK_ERROR_LOG")
    log_path = Path(override) if override else get_error_log_path()
    if not log_path.exists():
        return ""

    cutoff = datetime.now(timezone.utc) - timedelta(hours=max_age_hours)
    latest_ok: dict[str, datetime] = {}
    if isinstance(hb_data, dict):
        for hname, info in (hb_data.get("hooks") or {}).items():
            if hname == "tool_router" or not isinstance(info, dict):
                continue
            dt_ok = _parse_utc_ts(str(info.get("last_ts") or ""))
            if dt_ok is not None:
                latest_ok[hname] = dt_ok
    tr_ok = _latest_tool_router_ok_ts(repo_root)
    if tr_ok is not None:
        latest_ok["tool_router"] = tr_ok

    recent_errors = []
    seen = set()

    try:
        with log_path.open("rb") as f:
            f.seek(max(0, log_path.stat().st_size - 65536))
            raw_lines = f.read().decode("utf-8", errors="replace").splitlines()
        for line in raw_lines:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
                ts_str = rec.get("ts", "")
                if ts_str:
                    ts = _parse_utc_ts(str(ts_str))
                    if ts is not None and ts >= cutoff:
                        hook = rec.get("hook", "unknown")
                        err = rec.get("error", "Error")
                        is_transient = any(m in err for m in _TRANSIENT_ERR_MARKERS)
                        ok_dt = latest_ok.get(hook)
                        if is_transient and ok_dt is not None and ok_dt > ts:
                            continue
                        key = f"{hook}: {err}"
                        if key not in seen:
                            seen.add(key)
                            hhmm = ts.astimezone(timezone.utc).strftime("%H:%MZ")
                            recent_errors.append(f"{key} ({hhmm})")
            except Exception:
                continue
    except Exception as exc:
        log_hook_error("inject_context", exc, "check_recent_hook_errors")

    if not recent_errors:
        return ""

    alert_lines = []
    for e in recent_errors[-3:]:
        alert_lines.append(f"- {_clip(e, 110)}")
    alert = "[K3 HOOK ERROR ALERT]\nRecent hook errors detected in the last 24h:\n" + "\n".join(alert_lines) + "\n\n"
    if len(alert) > 360:
        alert = _clip(alert, 358) + "\n\n"
    return alert


def _persistent_health_notices(hb_data: dict) -> str:
    """
    Re-surfaces unresolved health state on every Turn 0 until it is fixed:
    - canary_ok == False (a failed drift canary must not go silent after one turn)
    - tool_name_drift (live transcripts used a tool name absent from the known baseline)
    """
    notices = ""
    if isinstance(hb_data, dict):
        if hb_data.get("canary_ok") is False:
            canary_cmd = (
                "python tests/test_hooks.py --canary"
                if (_SCRIPT_DIR.parent / "tests" / "test_hooks.py").is_file()
                else "python .agents/scripts/test_hooks.py --canary"
            )
            notices += (
                "[K3 CANARY FAILING]\n"
                f"Last hook canary failed ({hb_data.get('last_canary_ts', 'unknown')}). "
                f"Run: {canary_cmd}\n\n"
            )
        drift = hb_data.get("tool_name_drift")
        if isinstance(drift, dict) and drift.get("names"):
            names = ", ".join(str(n) for n in list(drift["names"])[:5])
            notices += (
                "[K3 TOOL-NAME DRIFT]\n"
                f"Runtime used unknown tool names: {names} (since {drift.get('first_seen', '?')}). "
                "Update hook matchers/parsers, then KNOWN_TOOL_NAMES in _hook_io.py and clear tool_name_drift.\n\n"
            )
    if len(notices) > 800:
        notices = _clip(notices.rstrip(), 798) + "\n\n"
    return notices


def _handle_heartbeat_and_drift(
    repo_root: Path,
    transcript_path: str | None = None,
    conv_id: str = "",
    root_conv_id: str = "",
) -> tuple[str, dict]:
    """
    Records Turn-0 heartbeat, checks per-hook staleness across Turn-0 sessions,
    and monitors both language_server.exe mtime and hooks.md SHA-256 for drift.
    Writes updated mtime/sha256 BEFORE running the fast (< 1 s, 3.5 s cap) canary
    so a subprocess failure or timeout can never cause a recurring 5 s hook-kill loop.
    Subagent Turn-0s do not advance turn0_seq (they would cause false staleness alarms).
    Always fails open.
    """
    notices = ""
    hb_data: dict = {}
    try:
        hb_path = get_heartbeat_path(repo_root)
        if root_conv_id and conv_id:
            is_subagent = root_conv_id != conv_id
        else:
            is_subagent = is_subagent_transcript(transcript_path)
        hb_data = record_heartbeat("inject_context", "PreInvocation", repo_root=repo_root, is_turn0=not is_subagent)
        if not hb_data:
            hb_data = load_heartbeat(repo_root)

        # 1. Check per-hook staleness across main-conversation Turn-0 sessions
        stale_hooks = [] if is_subagent else check_hook_staleness(hb_data)
        if stale_hooks:
            notices += (
                "[K3 HOOK STALENESS WARNING]\n"
                "Governance hooks silent across recent turns: "
                + ", ".join(stale_hooks)
                + "\n\n"
            )
        notices += _persistent_health_notices(hb_data)

        # 2. Check binary mtime & builtin hooks.md SHA-256 drift
        ls_path = _get_language_server_path()
        cur_mtime = None
        if ls_path and ls_path.exists():
            try:
                cur_mtime = ls_path.stat().st_mtime
            except Exception as exc:
                log_hook_error("inject_context", exc, "stat_language_server")

        cur_doc_sha = _compute_file_sha256(_get_hooks_doc_path())

        baseline_updates: dict = {}
        drifted_reasons: list[str] = []

        if cur_mtime is not None:
            stored_mtime = hb_data.get("binary_mtime")
            if stored_mtime is None:
                baseline_updates["binary_mtime"] = cur_mtime
            elif abs(cur_mtime - float(stored_mtime)) > 1.0:
                iso_time = datetime.fromtimestamp(cur_mtime, timezone.utc).isoformat()
                drifted_reasons.append(f"binary mtime {iso_time}")
                baseline_updates["binary_mtime"] = cur_mtime

        if cur_doc_sha is not None:
            stored_sha = hb_data.get("hooks_doc_sha256")
            if stored_sha is None:
                baseline_updates["hooks_doc_sha256"] = cur_doc_sha
            elif cur_doc_sha != stored_sha:
                drifted_reasons.append(f"hooks.md sha256 {cur_doc_sha[:12]}")
                baseline_updates["hooks_doc_sha256"] = cur_doc_sha

        # Persist updated mtime/sha256 BEFORE launching canary subprocess to prevent infinite timeout loops
        if baseline_updates:
            merge_heartbeat_fields(hb_path, baseline_updates)

        if drifted_reasons and not os.environ.get("K3_IN_CANARY"):
            canary_candidates = (
                repo_root / ".agents" / "scripts" / "test_hooks.py",
                repo_root / "tests" / "test_hooks.py",
                _SCRIPT_DIR.parent / "tests" / "test_hooks.py",
            )
            canary_script = next((c for c in canary_candidates if c.exists()), None)
            canary_failed = False
            if canary_script is not None:
                canary_env = os.environ.copy()
                canary_env["K3_IN_CANARY"] = "1"
                try:
                    proc = subprocess.run(
                        [sys.executable, str(canary_script), "--canary", "--update-heartbeat"],
                        capture_output=True,
                        text=True,
                        timeout=3.5,
                        env=canary_env,
                    )
                    if proc.returncode != 0:
                        canary_failed = True
                except Exception as exc:
                    canary_failed = True
                    log_hook_error("inject_context", exc, "drift_canary_subprocess")
            else:
                canary_failed = True

            if canary_failed:
                merge_heartbeat_fields(
                    hb_path,
                    {
                        "canary_ok": False,
                        "last_canary_ts": datetime.now(timezone.utc).isoformat(),
                    },
                )
                notices = (
                    f"[K3 RUNTIME DRIFT NOTICE]\n"
                    f"Antigravity drift detected ({'; '.join(drifted_reasons)}). "
                    f"Behavioral canary failed contract checks! Check hook_errors.jsonl.\n\n"
                ) + notices
    except Exception as exc:
        log_hook_error("inject_context", exc, "handle_heartbeat_and_drift")

    return notices, hb_data


def generate_injection(payload: dict) -> dict:
    invocation_num = payload.get("invocationNum", 0)
    repo_root = _find_repo_root(payload)
    workspace_paths = payload.get("workspacePaths", [])

    # Always check unconsumed PostToolUse prose lint findings (even on invocationNum > 0
    # immediately following a draft write/edit tool call)
    prose_lint_notice = _consume_prose_lint_findings(repo_root, workspace_paths)

    if invocation_num != 0:
        record_heartbeat("inject_context", "PreInvocation", repo_root=repo_root, is_turn0=False)
        if prose_lint_notice.strip():
            return {"injectSteps": [{"systemMessage": {"systemMessage": _clip(prose_lint_notice.strip(), MAX_CHARS)}}]}
        return {"injectSteps": []}

    # 1. Update Turn-0 heartbeat, check staleness & binary/doc drift (A2.1, A2.4)
    drift_and_staleness, hb_data = _handle_heartbeat_and_drift(
        repo_root,
        payload.get("transcriptPath"),
        str(payload.get("conversationId") or ""),
        str(payload.get("rootConversationId") or ""),
    )
    if _HOOK_IO_IMPORT_ERROR:
        # All hooks are running on degraded local fallbacks (no heartbeat, no error sink)
        hook_io_path = _SCRIPT_DIR / "_hook_io.py"
        drift_and_staleness = (
            "[K3 HOOK MODULE BROKEN]\n"
            f"_hook_io.py failed to import ({_clip(_HOOK_IO_IMPORT_ERROR, 120)}). "
            f"Hooks run on fallbacks; run python -m py_compile {hook_io_path}\n\n"
        ) + drift_and_staleness

    # 2. Check recent hook errors (A2.2)
    error_alert = _check_recent_hook_errors(repo_root, max_age_hours=24, hb_data=hb_data)

    # 3. Load pitfalls
    pitfalls_content: list[str] = []

    for ws in workspace_paths:
        ws_path = Path(ws)
        candidates = [
            ws_path / ".agents" / "pitfalls.md",
            ws_path / ".agent" / "pitfalls.md",
            ws_path / "pitfalls.md",
        ]
        for candidate in candidates:
            if candidate.exists():
                try:
                    text = candidate.read_text(encoding="utf-8-sig", errors="replace")
                    entries = _extract_recent_pitfalls(text, max_entries=MAX_ENTRIES)
                    if entries:
                        pitfalls_content.extend(entries)
                        break
                except Exception as exc:
                    log_hook_error("inject_context", exc, f"read_pitfalls:{candidate}")

    prefix_text = drift_and_staleness + error_alert + prose_lint_notice
    avail_chars = max(0, MAX_CHARS - len(prefix_text))

    summary_text = ""
    if pitfalls_content and avail_chars > len(PREAMBLE):
        fitted = _fit_budget(pitfalls_content, PREAMBLE, avail_chars)
        summary_text = prefix_text + PREAMBLE + "\n".join(fitted)
    elif prefix_text:
        summary_text = _clip(prefix_text.rstrip(), MAX_CHARS)

    if not summary_text.strip():
        return {"injectSteps": []}

    return {
        "injectSteps": [
            {"systemMessage": {"systemMessage": summary_text}}
        ]
    }


def main():
    if hasattr(sys.stdin, "buffer"):
        import io
        sys.stdin = io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8-sig", errors="replace")
    if hasattr(sys.stdout, "buffer"):
        import io
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

    try:
        raw_input = sys.stdin.read().lstrip("\ufeff").strip().lstrip("\ufeff").strip()
        if not raw_input:
            print(json.dumps({"injectSteps": []}))
            return

        payload = json.loads(raw_input)
        result = generate_injection(payload) if isinstance(payload, dict) else {"injectSteps": []}
        print(json.dumps(result))
    except Exception as exc:
        log_hook_error("inject_context", exc, "main")
        # Never break the agent invocation loop on memory hook error
        print(json.dumps({"injectSteps": []}))


if __name__ == "__main__":
    main()
