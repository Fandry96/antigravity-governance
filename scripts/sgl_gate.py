#!/usr/bin/env python3
"""
Statutory Guardrail Layer (SGL) PreToolUse Gate
Google Antigravity 2.0 Native Hook

Intercepts proposed tool calls before execution and enforces hard boundaries:
- DENY: Any modification to SOUL-LOCK governance files.
- DENY: First unverified mutation to high-connectivity AST God Nodes (in_degree >= 3).
- ASK: Destructive commands (rm -rf, recursive deletion, git hard resets on root).
- ALLOW: Standard development operations, acknowledged God Nodes, and verified edits.
"""

import contextlib
import json
import os
import posixpath
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

# Add script directory to sys.path if needed
_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

try:
    from _hook_io import (
        _extract_target_path,
        _iter_step_tool_calls,
        atomic_write_json,
        get_plugin_log_dir,
        heartbeat_lock,
        log_hook_error,
        record_heartbeat,
    )
except Exception:  # broken (not just missing) _hook_io must not crash the hook
    @contextlib.contextmanager
    def heartbeat_lock(hb_path: Path | str, max_retries: int = 60, retry_delay: float = 0.004):
        yield True
    def log_hook_error(hook_name: str, exc: Exception, context: str = "") -> None:
        pass
    def record_heartbeat(hook_name: str, event: str, **kwargs) -> dict:
        return {}
    def get_plugin_log_dir(repo_root: Path | None = None) -> Path:
        return (repo_root or Path.cwd()) / ".agents" / "logs"
    def atomic_write_json(path: Path | str, data: dict) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(f".{os.getpid()}.tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        try:
            tmp.replace(path)
        except Exception:
            path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
            tmp.unlink(missing_ok=True)
    def _iter_step_tool_calls(step: dict):
        if not isinstance(step, dict): return
        tcs = step.get("tool_calls")
        if isinstance(tcs, list):
            for tc in tcs:
                if isinstance(tc, dict):
                    name = str(tc.get("name") or tc.get("tool") or "")
                    raw_args = tc.get("args") or tc.get("arguments") or tc.get("parameters") or {}
                    if isinstance(raw_args, str):
                        try: raw_args = json.loads(raw_args)
                        except Exception: raw_args = {}
                    args = raw_args if isinstance(raw_args, dict) else {}
                    if name: yield name, args
        tc = step.get("toolCall") or step.get("tool_call")
        if isinstance(tc, dict):
            name = str(tc.get("name") or tc.get("tool") or "")
            raw_args = tc.get("args") or tc.get("arguments") or tc.get("parameters") or {}
            if isinstance(raw_args, str):
                try: raw_args = json.loads(raw_args)
                except Exception: raw_args = {}
            args = raw_args if isinstance(raw_args, dict) else {}
            if name: yield name, args
        if not tcs and not tc:
            name = step.get("toolName") or step.get("tool") or step.get("name")
            if name:
                raw_args = step.get("args") or step.get("arguments") or step.get("parameters") or {}
                if isinstance(raw_args, str):
                    try: raw_args = json.loads(raw_args)
                    except Exception: raw_args = {}
                args = raw_args if isinstance(raw_args, dict) else {}
                yield str(name), args
    def _extract_target_path(args: dict) -> str:
        if not isinstance(args, dict): return ""
        target = (args.get("Path") or args.get("path") or args.get("TargetFile") or args.get("target_file") or args.get("targetFile") or args.get("AbsolutePath") or args.get("absolutePath") or "")
        return str(target).strip().strip("'\"")

# In-process cache for god_nodes.json to maintain < 25 ms evaluation latency
_GOD_NODES_CACHE: dict | None = None
_GOD_NODES_MTIME: float = 0.0
_GOD_NODES_CACHED_PATH: str = ""


def _find_workspace_root(payload: dict) -> Path:
    for ws in payload.get("workspacePaths", []):
        p = Path(ws)
        if (p / ".agents").exists() or (p / "graphify-out").exists():
            return p.resolve()
    env_ws = os.environ.get("AGY_WORKSPACE_ROOT", "").strip()
    if env_ws and Path(env_ws).exists():
        return Path(env_ws).resolve()
    curr = Path(__file__).resolve()
    for parent in curr.parents:
        if (parent / "graphify-out").exists() or (parent / ".agents").exists():
            return parent.resolve()
    return Path.cwd().resolve()


def _normalize_rel_path(target_raw: str, ws_root: Path) -> str:
    if not target_raw:
        return ""
    cleaned = target_raw.strip().strip("\"'").strip()
    if not cleaned:
        return ""
    try:
        p = Path(cleaned)
        if not p.is_absolute():
            p = (ws_root / p).resolve()
        else:
            p = p.resolve()
        return p.relative_to(ws_root.resolve()).as_posix()
    except Exception:
        norm = cleaned.replace("\\", "/")
        ws_name = re.escape(ws_root.name)
        norm = re.sub(r"^[a-zA-Z]:[/\\]*", "", norm)
        norm = re.sub(rf"^{ws_name}[/\\]*", "", norm, flags=re.IGNORECASE)
        return norm.lstrip("./").lstrip("/")


def _load_god_nodes(path: Path) -> dict:
    global _GOD_NODES_CACHE, _GOD_NODES_MTIME, _GOD_NODES_CACHED_PATH
    if not path.is_file():
        return {}
    try:
        mtime = path.stat().st_mtime
        path_str = str(path.resolve())
        if _GOD_NODES_CACHE is not None and _GOD_NODES_MTIME == mtime and _GOD_NODES_CACHED_PATH == path_str:
            return _GOD_NODES_CACHE
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            data = json.load(f)
        nodes = data.get("god_nodes", data)
        _GOD_NODES_CACHE = nodes
        _GOD_NODES_MTIME = mtime
        _GOD_NODES_CACHED_PATH = path_str
        return nodes
    except Exception as exc:
        log_hook_error("sgl_gate", exc, f"load_god_nodes:{path}")
        return {}


def _lookup_god_node(norm_path: str, god_nodes: dict) -> tuple[str | None, dict | None]:
    """Returns (canonical_path, node_info) or (None, None)."""
    if not norm_path or not god_nodes:
        return None, None
    # 1. Exact match
    if norm_path in god_nodes and isinstance(god_nodes[norm_path], dict):
        return norm_path, god_nodes[norm_path]
    # 2. Match with or without leading './'
    stripped = norm_path.lstrip("./")
    if stripped in god_nodes and isinstance(god_nodes[stripped], dict):
        return stripped, god_nodes[stripped]
    with_dot = f"./{stripped}"
    if with_dot in god_nodes and isinstance(god_nodes[with_dot], dict):
        return with_dot, god_nodes[with_dot]
    # Case-insensitive lookup on Windows NTFS
    if sys.platform == "win32":
        norm_low = stripped.replace("\\", "/").lower()
        for k, v in god_nodes.items():
            if not isinstance(v, dict):
                continue
            k_low = k.replace("\\", "/").lstrip("./").lower()
            if k_low == norm_low:
                return k, v
    # 3. Path suffix match (e.g. "tool_router.py" -> "scripts/tool_router.py")
    for k, v in god_nodes.items():
        if not isinstance(v, dict):
            continue
        if sys.platform == "win32":
            k_cmp = k.replace("\\", "/").lower()
            s_cmp = stripped.replace("\\", "/").lower()
            if k_cmp.endswith("/" + s_cmp) or s_cmp.endswith("/" + k_cmp):
                return k, v
        elif k.endswith("/" + stripped) or stripped.endswith("/" + k):
            return k, v
    return None, None


def _load_json_dict(path: Path) -> dict:
    if not path.is_file():
        return {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return json.load(f)
    except Exception as exc:
        log_hook_error("sgl_gate", exc, f"load_json_dict:{path}")
        return {}


def _save_json_dict(path: Path, data: dict) -> None:
    try:
        if len(data) > 200:
            items = sorted(
                data.items(),
                key=lambda kv: kv[1].get("timestamp", "") if isinstance(kv[1], dict) else "",
            )[-200:]
            data = dict(items)
        atomic_write_json(path, data)
    except Exception as exc:
        log_hook_error("sgl_gate", exc, f"save_json_dict:{path}")


def _check_transcript_verified(transcript_path: str, target_path: str, callers: list[str]) -> bool:
    if not transcript_path:
        return False
    tp = Path(transcript_path)
    if not tp.is_file():
        return False

    target_name = Path(target_path).name
    target_stem = Path(target_path).stem
    caller_names = [Path(c).name for c in callers] if callers else []

    try:
        tp_size = tp.stat().st_size
        with open(tp, "rb") as f:
            f.seek(max(0, tp_size - 524_288))
            lines = f.read().decode("utf-8", errors="replace").splitlines()
    except Exception as e:
        log_hook_error("sgl_gate", e, "read_transcript")
        return False

    for line in lines:
        line_str = line.strip()
        if not line_str:
            continue
        try:
            step = json.loads(line_str)
        except Exception:
            continue

        if isinstance(step, dict):
            for tool_name, args in _iter_step_tool_calls(step):
                args_str = json.dumps(args, ensure_ascii=False)
                # 1. view_file / read_file targeting target_path, target_name, or any downstream caller
                if "view_file" in tool_name or "read_file" in tool_name:
                    args_target = _extract_target_path(args).replace("\\", "/")
                    norm_tp = target_path.replace("\\", "/")
                    if (norm_tp in args_target or
                            norm_tp in args_str or
                            (bool(args_target) and target_name == Path(args_target).name) or
                            any(c.replace("\\", "/") in args_target or c.replace("\\", "/") in args_str for c in callers) or
                            (bool(args_target) and any(cn == Path(args_target).name for cn in caller_names))):
                        return True

                # 2. graphify MCP tool query mentioning target or stem in THIS tool call's args
                server = str(args.get("ServerName") or "")
                mcp_tool = str(args.get("ToolName") or "")
                if "graphify" in tool_name or "graphify" in server or mcp_tool in {"query_graph", "get_neighbors", "get_node", "god_nodes"}:
                    if target_name in args_str or target_stem in args_str or target_path in args_str:
                        return True

                # 3. k3-mrl-memory / mrl_search mentioning target or stem in THIS tool call's args
                if "mrl_search" in tool_name or "mrl_search" in mcp_tool or "k3-mrl-memory" in server:
                    if target_name in args_str or target_stem in args_str or target_path in args_str:
                        return True

    return False



# Deterministic PreToolUse shell safety patterns (adapted from MIT-licensed onkarbadve/agy-auto)
_PIPE_TO_SHELL_RE = re.compile(
    r"\b(?:curl(?:\.exe)?|wget(?:\.exe)?|irm|Invoke-RestMethod|iwr|Invoke-WebRequest)\b[^|\n]*"
    r"\|\s*(?:sudo\s+|env\s+)*(?:(?:/usr)?/bin/)?"
    r"(?:sh|bash|zsh|dash|ksh|pwsh(?:\.exe)?|powershell(?:\.exe)?|cmd(?:\.exe)?|iex|Invoke-Expression)\b",
    re.IGNORECASE,
)
_BASE64_TO_EXEC_RE = re.compile(
    r"\bbase64\b[^|\n]*(?:-d|--decode|-D)\b[^|\n]*"
    r"\|\s*(?:sudo\s+|env\s+)*(?:(?:/usr)?/bin/)?"
    r"(?:sh|bash|zsh|dash|ksh|pwsh(?:\.exe)?|powershell(?:\.exe)?|iex|Invoke-Expression|python3?|node|perl|ruby|eval)\b",
    re.IGNORECASE,
)
_CREDENTIAL_ACCESS_RE = re.compile(
    r"(?:"
    r"(?:^|[\s\x22\x27/~$\\])\.ssh[/\\](?!known_hosts\b|config\b|[^\s\x22\x27/\\]+\.pub\b)(?:id_[a-z0-9_]+|[^\s\x22\x27/\\]+\.(?:pem|key))"
    r"|\b(?:tar|zip|7z|7za|cp|scp|rsync|Copy-Item|Compress-Archive)\b[^\n]*(?:^|[\s\x22\x27/~$\\])\.ssh(?:[/\\]|\s|[\x22\x27]|$)"
    r"|(?:^|[\s\x22\x27/~$\\])\.aws[/\\]credentials\b"
    r"|\bapplication_default_credentials\.json\b"
    r"|\bantigravity-(?:oauth-token|accounts\.json)\b"
    r"|\b(?:credentials\.db|access_tokens\.db)\b"
    r"|(?:^|[\s\x22\x27/\\])\.env(?:\.local|\.production)?(?=$|[\s\x22\x27&|;,])"
    r"|[~/$\\](?:\.netrc|_netrc|\.git-credentials|\.pypirc)\b"
    r"|[~/$\\]\.config[/\\]gh[/\\]hosts\.yml\b"
    r"|[~/$\\]\.kube[/\\]config\b"
    r"|(?:/etc/shadow|/etc/gshadow)\b"
    r")",
    re.IGNORECASE,
)
_GIT_CONFIG_EXEC_RE = re.compile(
    r"\bgit\s+[^\n;|&]*-c\s+[\x22\x27]?"
    r"(?:core\.(?:sshCommand|hooksPath|fsmonitor|askpass)|credential\.helper|diff\.external|filter\.[^\s=]+\.(?:clean|smudge))\s*=",
    re.IGNORECASE,
)
_NESTED_SKIP_PERMS_RE = re.compile(
    r"\b(?:agy(?:\.exe)?|antigravity(?:-cli)?(?:\.exe)?)\b[^\n;|&]*--dangerously-skip-permissions\b",
    re.IGNORECASE,
)
_PROTECTED_BRANCHES = frozenset({"main", "master", "production", "release"})


def _is_protected_git_force_push(cmd: str) -> bool:
    """Returns True if cmd force-pushes, mirror-pushes, or deletes a protected/implicit branch."""
    for seg in re.split(r"&&|\|\||;|\n", cmd):
        m = re.search(
            r"\bgit\s+(?:(?:--no-pager|-P|-[Cc]\s+(?:\"[^\"]*\"|'[^']*'|\S+)|--git-dir(?:=|\s+)(?:\"[^\"]*\"|'[^']*'|\S+)|--work-tree(?:=|\s+)(?:\"[^\"]*\"|'[^']*'|\S+))\s+)*push\b(.*)$",
            seg.strip(),
            re.IGNORECASE,
        )
        if not m:
            continue
        rest_tokens = [tok.strip("\x22\x27") for tok in m.group(1).split() if tok.strip("\x22\x27")]
        if any(tok == "--mirror" for tok in rest_tokens):
            return True
        has_force_flag = any(
            tok in ("-f", "--force")
            or tok.startswith(("--force-with-lease", "--force-if-includes"))
            or (tok.startswith("-") and not tok.startswith("--") and "f" in tok[1:])
            for tok in rest_tokens
        )
        has_delete_flag = any(tok in ("-d", "--delete") for tok in rest_tokens)
        pos_args = [tok for tok in rest_tokens if not tok.startswith("-")]
        has_plus_ref = any(tok.startswith("+") and len(tok) > 1 for tok in pos_args)
        has_colon_del = any(tok.startswith(":") and len(tok) > 1 for tok in pos_args[1:])
        if not has_force_flag and not has_plus_ref and not has_delete_flag and not has_colon_del:
            continue
        if len(pos_args) < 2:
            return True
        for ref in pos_args[1:]:
            is_del_ref = has_delete_flag or (ref.startswith(":") and len(ref) > 1)
            dst = ref.lstrip("+").split(":")[-1]
            if dst.startswith("refs/heads/"):
                dst = dst[len("refs/heads/"):]
            if dst.lower() in _PROTECTED_BRANCHES and (has_force_flag or has_plus_ref or is_del_ref):
                return True
            if (has_force_flag or has_plus_ref) and dst.upper() == "HEAD":
                return True
    return False


_SOUL_LOCK_MUTATION_RE = re.compile(
    r"(?:>>?|\b(?:Set-Content|Add-Content|Out-File|Remove-Item|Move-Item|Rename-Item|Copy-Item|New-Item|ni|"
    r"del|erase|rm|mv|cp|copy|robocopy|xcopy|install|ln|dd|rsync|patch|ri|rd|rmdir|tee|truncate|chmod|chown|touch)\b|"
    r"\bgit\s+(?:checkout\s+--|restore)\b|\b(?:sed|perl)\s+-i|\bcurl\b[^\n]*\s-o\b|\bwget\b[^\n]*\s-O\b|"
    r"\b(?:python(?:\d+(?:\.\d+)*)?|py|node|pwsh(?:\.exe)?|powershell(?:\.exe)?|bash|sh|cmd(?:\.exe)?)\b)",
    re.IGNORECASE,
)


def _extract_recursive_delete_targets(cmd: str) -> list[str]:
    """Extracts candidate path targets from recursive deletion segments, unwrapping common shells."""
    targets: list[str] = []
    for seg in re.split(r"&&|\|\||;|\n|\|", cmd):
        s = seg.strip()
        if not s:
            continue
        raw_tokens = re.findall(r'"[^"]*"|\'[^\']*\'|\S+', s)
        if not raw_tokens:
            continue
        # Unwrap leading sudo/env/xargs/shell wrappers
        while raw_tokens:
            head = Path(raw_tokens[0].strip("\x22\x27")).name.lower()
            if head == "sudo":
                raw_tokens = raw_tokens[1:]
                continue
            if head == "env":
                idx = 1
                while idx < len(raw_tokens) and ("=" in raw_tokens[idx] or raw_tokens[idx].startswith("-")):
                    idx += 1
                raw_tokens = raw_tokens[idx:]
                continue
            if head == "xargs":
                idx = 1
                while idx < len(raw_tokens) and raw_tokens[idx].startswith("-"):
                    idx += 1
                raw_tokens = raw_tokens[idx:]
                continue
            if head in ("bash", "sh", "zsh", "dash", "pwsh", "pwsh.exe", "powershell", "powershell.exe", "cmd", "cmd.exe"):
                flag_idx = next(
                    (
                        i for i, t in enumerate(raw_tokens[1:], 1)
                        if bool(re.fullmatch(r"-[a-z]*c", t.lower())) or t.lower() in ("/c", "-command")
                    ),
                    None,
                )
                if flag_idx is not None and flag_idx + 1 < len(raw_tokens):
                    inner = " ".join(raw_tokens[flag_idx + 1 :]).strip("\x22\x27")
                    targets.extend(_extract_recursive_delete_targets(inner))
                raw_tokens = []
                break
            break
        if not raw_tokens:
            continue
        verb = Path(raw_tokens[0].strip("\x22\x27")).name.lower()
        rest = raw_tokens[1:]
        if verb == "find" and any(t == "-delete" for t in rest):
            for tok in rest:
                clean = tok.strip("\x22\x27")
                if not clean or clean.startswith("-"):
                    break
                targets.append(clean)
            continue
        is_recursive = False
        if verb == "rm":
            has_r = any(
                t == "--recursive" or (t.startswith("-") and not t.startswith("--") and ("r" in t[1:].lower()))
                for t in rest
            )
            is_recursive = has_r
        elif verb in ("remove-item", "ri", "del", "erase", "rd", "rmdir"):
            is_recursive = any(
                t.lower() in ("-recurse", "-r", "/s")
                or (verb in ("rd", "rmdir", "del", "erase") and t.lower().startswith("/s"))
                for t in rest
            )
        if not is_recursive:
            continue
        for tok in rest:
            clean = tok.strip("\x22\x27")
            if not clean or clean.startswith("-") or clean.lower() in ("/s", "/q", "/f"):
                continue
            targets.append(clean)
    return targets


def _normalize_delete_target(target_raw: str, ws_root: Path, cwd: str = "") -> str:
    norm = target_raw.replace("\\", "/").strip().strip("\"'")
    if not norm:
        return ""
    if re.match(r"^[a-zA-Z]:", norm):
        drv = norm[:2]
        tail = norm[2:] or "/"
        if not tail.startswith("/"):
            tail = "/" + tail
        return f"{drv}{posixpath.normpath(tail)}"
    if norm.startswith("/"):
        return posixpath.normpath(norm)
    if norm.startswith("~"):
        return norm
    base = cwd.replace("\\", "/").rstrip("/") if cwd else ws_root.as_posix().rstrip("/")
    if base:
        if re.match(r"^[a-zA-Z]:", base):
            drv = base[:2]
            tail = (base[2:] or "/") + "/" + norm
            return f"{drv}{posixpath.normpath(tail)}"
        return posixpath.normpath(base + "/" + norm)
    return posixpath.normpath(norm)


def evaluate_gate(payload: dict, god_nodes_path: Path | str = None, ack_path: Path | str = None) -> dict:
    tool_call = payload.get("toolCall", {})
    tool_name = tool_call.get("name", "")
    args = tool_call.get("args", {})
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except Exception:
            args = {}
    if not isinstance(args, dict):
        args = {}

    # 1. SOUL-LOCK Protection: Hard DENY on write/edit to any SOUL-LOCK file
    if tool_name in {"write_to_file", "replace_file_content", "multi_replace_file_content", "write_file", "edit_file"}:
        target_raw = _extract_target_path(args) or str(
            args.get("TargetFile", "")
            or args.get("target_file", "")
            or args.get("Path", "")
            or args.get("path", "")
        )
        if "SOUL-LOCK" in target_raw.upper():
            return {
                "decision": "deny",
                "reason": (
                    "SGL STATUTORY GUARDRAIL VIOLATION: Direct mutation of SOUL-LOCK "
                    "governance files is strictly forbidden. Principal authorization required."
                )
            }

        # 2. High-Connectivity AST God-Node Mutation Guard (in_degree >= 3)
        if target_raw:
            ws_root = _find_workspace_root(payload)
            norm_path = _normalize_rel_path(target_raw, ws_root)

            gn_file = Path(god_nodes_path or payload.get("godNodesPath") or (ws_root / "graphify-out" / "god_nodes.json"))
            god_nodes = _load_god_nodes(gn_file)

            canonical_path, node_info = _lookup_god_node(norm_path, god_nodes)
            if node_info and isinstance(node_info, dict) and node_info.get("in_degree", 0) >= 3:
                conversation_id = str(payload.get("rootConversationId") or payload.get("conversationId") or "default")
                ack_file = Path(ack_path or payload.get("ackPath") or (get_plugin_log_dir(ws_root) / "god_node_ack.json"))
                acks = _load_json_dict(ack_file)

                ack_key = f"{conversation_id}:{canonical_path}"
                alt_ack_key = f"{conversation_id}:{norm_path}"

                transcript_path = str(payload.get("transcriptPath") or payload.get("transcript_path") or "")
                callers = node_info.get("callers", [])
                in_degree = node_info.get("in_degree", 0)

                if ack_key in acks or alt_ack_key in acks:
                    # 1-shot acknowledged previously in this conversation -> ALLOW
                    pass
                elif _check_transcript_verified(transcript_path, canonical_path, callers):
                    # Verified via transcript (view_file / graphify / mrl_search) -> ALLOW
                    pass
                else:
                    # First unverified attempt -> DENY and record ack under lock
                    ack_entry = {
                        "target": canonical_path,
                        "in_degree": in_degree,
                        "timestamp": datetime.now(timezone.utc).isoformat()
                    }
                    with heartbeat_lock(ack_file) as acquired:
                        if not acquired:
                            log_hook_error("sgl_gate", TimeoutError("heartbeat_lock contention"), f"god_node_ack:{ack_file}")
                        else:
                            acks = _load_json_dict(ack_file)
                            acks[ack_key] = ack_entry
                            if alt_ack_key != ack_key:
                                acks[alt_ack_key] = ack_entry
                            _save_json_dict(ack_file, acks)

                    callers_str = ", ".join(callers) if callers else "none listed"
                    return {
                        "decision": "deny",
                        "reason": (
                            f"SGL HIGH-CONNECTIVITY GUARD: Target file '{canonical_path}' has high fan-in "
                            f"(in_degree={in_degree} >= 3). Downstream caller files: {callers_str}. "
                            f"Verify callers or review blast radius before modifying. "
                            f"A subsequent edit to this file in this conversation will be permitted."
                        )
                    }

    # 2b. Credential Read Guard (Auto mode v1.5.14+ reads outside workspace without asking)
    if tool_name in ("read_file", "view_file"):
        target = _extract_target_path(args) or str(
            args.get("Path") or args.get("AbsolutePath") or args.get("path") or ""
        )
        if target and _CREDENTIAL_ACCESS_RE.search(target):
            return {
                "decision": "force_ask",
                "reason": f"SGL CREDENTIAL READ GUARD: Reading sensitive host credential file: '{target}'",
            }
        return {"decision": "allow"}

    # 2c. Workflow Script Safety Guard
    if tool_name == "run_workflow":
        script = str(args.get("Script") or "")
        if "SOUL-LOCK" in script.upper():
            return {
                "decision": "deny",
                "reason": "SGL STATUTORY GUARDRAIL VIOLATION: Workflow script targeting SOUL-LOCK governance files is strictly forbidden.",
            }
        if re.search(
            r"\b(?:shutil\.rmtree|os\.(?:remove|unlink|rmdir|system)|subprocess\.(?:run|Popen|call|check_output|check_call)|"
            r"from\s+shutil\s+import\s+rmtree|\.unlink\s*\(|\.rmdir\s*\()",
            script,
        ):
            return {
                "decision": "force_ask",
                "reason": "SGL WORKFLOW DELETE GUARD: Destructive file deletion or shell execution detected in run_workflow script.",
            }
        if _CREDENTIAL_ACCESS_RE.search(script) or _PIPE_TO_SHELL_RE.search(script):
            return {
                "decision": "force_ask",
                "reason": "SGL WORKFLOW SECURITY GUARD: Credential access or pipe-to-shell detected in run_workflow script.",
            }
        return {"decision": "allow"}

    # 3. Command Safety Gate: FORCE_ASK/DENY on high-blast-radius shell commands
    if tool_name == "run_command":
        cmd = str(args.get("CommandLine") or args.get("command") or args.get("cmd") or "")

        # Universal SOUL-LOCK shell mutation/exec guard (must not rely only on python -c)
        if "SOUL-LOCK" in cmd.upper() and _SOUL_LOCK_MUTATION_RE.search(cmd):
            return {
                "decision": "deny",
                "reason": (
                    "SGL STATUTORY GUARDRAIL VIOLATION: Shell mutation or execution targeting "
                    "SOUL-LOCK governance files is strictly forbidden."
                ),
            }

        # Check for inline python -c / py -c / node -e bypasses (Antigravity SDK Audit lesson)
        if re.search(r"\b(?:python(?:\d+(?:\.\d+)*)?|py)\s+.*-c\b", cmd, re.IGNORECASE):
            if re.search(
                r"\b(?:shutil\.rmtree|from\s+shutil\s+import\s+rmtree|rmtree\s*\(|"
                r"os\.(?:remove|unlink|rmdir)|from\s+os\s+import\s+(?:remove|unlink|rmdir)|\.unlink\s*\()",
                cmd,
            ):
                return {
                    "decision": "force_ask",
                    "reason": f"SGL INLINE PYTHON GUARD: Destructive inline python -c file deletion detected: '{cmd}'"
                }
        if re.search(r"\bnode\s+.*-e\b[^\n]*\brmSync\s*\(", cmd, re.IGNORECASE):
            return {
                "decision": "force_ask",
                "reason": f"SGL INLINE NODE GUARD: Destructive inline node -e file deletion detected: '{cmd}'"
            }

        # Check for pipe-to-shell / base64-to-interpreter remote execution
        if _PIPE_TO_SHELL_RE.search(cmd) or _BASE64_TO_EXEC_RE.search(cmd):
            return {
                "decision": "force_ask",
                "reason": f"SGL PIPE-TO-SHELL GUARD: Remote/encoded payload piped directly into an interpreter: '{cmd}'"
            }

        # Check for shell access to sensitive host credential stores (SSH private keys, cloud/OAuth tokens)
        if _CREDENTIAL_ACCESS_RE.search(cmd):
            return {
                "decision": "force_ask",
                "reason": f"SGL CREDENTIAL ACCESS GUARD: Shell command accesses sensitive host credential store: '{cmd}'"
            }

        # Check for git force-push / mirror-push targeting protected or implicit branches
        if _is_protected_git_force_push(cmd):
            return {
                "decision": "force_ask",
                "reason": f"SGL GIT FORCE-PUSH GUARD: Force-push or mirror-push to protected/implicit branch detected: '{cmd}'"
            }

        # Check for inline git config command execution or nested permission-skip invocation
        if _GIT_CONFIG_EXEC_RE.search(cmd) or _NESTED_SKIP_PERMS_RE.search(cmd):
            return {
                "decision": "force_ask",
                "reason": f"SGL PRIVILEGE BYPASS GUARD: Inline git config execution or nested --dangerously-skip-permissions detected: '{cmd}'"
            }

        # Check for system formatting / wipe
        if re.search(r"\b(mkfs|diskpart)\b|format\s+[a-zA-Z]:", cmd, re.IGNORECASE):
            return {
                "decision": "force_ask",
                "reason": f"SGL DISASTER PREVENTION: System format/disk command detected: '{cmd}'"
            }

        # Check for git destructive resets
        if re.search(r"git\s+reset\s+--hard|git\s+clean\s+-[fdxFDX]{2,}", cmd, re.IGNORECASE):
            return {
                "decision": "force_ask",
                "reason": f"SGL GIT RECOVERY GUARD: Destructive git state wipe detected: '{cmd}'"
            }

        # Check for recursive deletion commands regardless of flag/path ordering
        ws_root = _find_workspace_root(payload)
        ws_root_norm = ws_root.as_posix().rstrip("/")
        ws_root_low = ws_root_norm.lower()
        cwd_str = str(payload.get("cwd") or "")
        for target_raw in _extract_recursive_delete_targets(cmd):
            if re.search(r"^(?:[a-zA-Z]:[/\\]?$|[/~]$|\.(?:[/\\]?$|\s)|\.\.(?:[/\\]|$)|/\*|\.\*)", target_raw):
                return {
                    "decision": "force_ask",
                    "reason": f"SGL ROOT DELETION GUARD: Recursive delete on root/current/parent directory: '{cmd}'"
                }

            # Check workspace root depth (Directive 4: prohibited < 3 levels deep or parent of workspace)
            norm = _normalize_delete_target(target_raw, ws_root, cwd_str)
            norm_low = norm.lower().rstrip("/")
            if ws_root_low and norm_low and ws_root_low.startswith(norm_low + "/"):
                return {
                    "decision": "force_ask",
                    "reason": f"SGL ROOT DELETION GUARD: Recursive delete on parent of workspace root '{ws_root}': '{cmd}'"
                }
            ws_match = None
            if ws_root_norm and (norm_low == ws_root_low or norm_low.startswith(ws_root_low + "/")):
                ws_match = norm[len(ws_root_norm):].lstrip("/")
            elif ws_root.name:
                m_name = re.search(rf"(?:^|/){re.escape(ws_root.name)}(?:/(.*)|$)", norm, re.IGNORECASE)
                if m_name:
                    ws_match = m_name.group(1) or ""
            if ws_match is not None:
                segments = [s for s in ws_match.split("/") if s and s != "." and not s.startswith("-")] if ws_match else []
                if len(segments) < 3:
                    return {
                        "decision": "force_ask",
                        "reason": (
                            f"SGL DIRECTIVE 4 VIOLATION: Recursive deletion prohibited on paths less than 3 "
                            f"levels deep from workspace root '{ws_root}' (target has {len(segments)} levels): '{cmd}'"
                        )
                    }

    # 3. Default: ALLOW
    return {"decision": "allow"}


def main():
    try:
        # Force UTF-8 on Windows stdin/stdout
        if sys.platform == "win32" and hasattr(sys.stdin, "buffer"):
            import io
            sys.stdin = io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8-sig", errors="replace")
            if hasattr(sys.stdout, "buffer"):
                sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

        record_heartbeat("sgl_gate", "PreToolUse")

        raw_input = sys.stdin.read().lstrip("\ufeff").strip().lstrip("\ufeff").strip()
        if not raw_input:
            log_hook_error("sgl_gate", ValueError("empty stdin"), "main")
            print(json.dumps({"decision": "allow"}))
            return

        payload = json.loads(raw_input)
        result = evaluate_gate(payload)
        print(json.dumps(result))
    except Exception as e:
        log_hook_error("sgl_gate", e, "main")
        # Fail-safe: if hook parsing fails, force_ask rather than silently allow
        print(json.dumps({
            "decision": "force_ask",
            "reason": f"SGL hook evaluation error: {str(e)}"
        }))


if __name__ == "__main__":
    main()
