#!/usr/bin/env python3
"""
PreInvocation Secret-Prompt Gate (secret_gate.py)
Google Antigravity 2.0 / agy v1.4.11+ Native Hook

Inspects the active user prompt and conversation transcript history BEFORE the model
is called. When a high-confidence credential or private key is detected, returns:
  {
    "injectSteps": [{"errorMessage": {"userMessage": "..."}}],
    "terminationBehavior": "terminate"
  }
stopping the turn before any model tokens run, and making headless `agy -p` runs
exit non-zero (agy v1.4.11+ / hooks.md §4).

Sticky Conversation Quarantine:
Because `terminationBehavior: "terminate"` aborts the model call without deleting the
`USER_INPUT` step already persisted to `transcript_full.jsonl`, allowing Turn N+1 in
the same conversation would send Turn N's raw secret to the model in chat history.
Once an un-allowlisted secret enters a conversation's transcript, subsequent turns in
that conversation remain blocked with instructions to start a new chat and rotate the
exposed credential.

Escape hatches:
- Append `# pragma: allowlist secret` or `[allow-secret-prompt]` on the line before sending.
- Set environment variable `K3_SECRET_GATE=off` to disable globally.
Always fails open (`{"injectSteps": []}`) on internal unexpected errors.
"""

from __future__ import annotations

import io
import json
import os
import re
import sys
import time
from pathlib import Path

TAIL_BYTES = 262_144
EMPTY: dict = {"injectSteps": []}
ALLOWLIST_MARKERS = ("# pragma: allowlist secret", "[allow-secret-prompt]")
PROBE_TOKEN = "K3_SECRET_GATE_TERMINATE_PROBE"  # pragma: allowlist secret

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

try:
    REPO_ROOT = next((p for p in _SCRIPT_DIR.parents if (p / ".agents").exists()), Path.cwd())
except Exception:
    REPO_ROOT = Path.cwd()

try:
    from _hook_io import log_hook_error, record_heartbeat
except Exception:  # broken (not just missing) _hook_io must not crash PreInvocation
    def log_hook_error(hook_name: str, exc: Exception, context: str = "") -> None:
        pass

    def record_heartbeat(hook_name: str, event: str, **kwargs) -> dict:
        return {}


_PEM_HEADER_RE = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----")
_PEM_FOOTER_RE = re.compile(r"-----END (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----")
_PEM_ESCAPED_BLOCK_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----"
    r".*?-----END (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----"
)

# (label, compiled_regex, min_distinct_chars)
SECRET_RULES: tuple[tuple[str, re.Pattern[str], int], ...] = (
    (
        "PEM Private Key",
        _PEM_HEADER_RE,
        0,
    ),
    (
        "Google / Gemini API Key",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        6,
    ),
    (
        "OpenAI API Key",
        re.compile(r"\bsk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{32,}|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})\b"),
        6,
    ),
    (
        "Anthropic API Key",
        re.compile(r"\bsk-ant-(?:api\d{2}|admin\d{2})-[A-Za-z0-9_-]{32,}\b"),
        6,
    ),
    (
        "GitHub Personal Access Token",
        re.compile(r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})\b"),
        6,
    ),
    (
        "AWS Access Key ID",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        5,
    ),
    (
        "Azure Storage / Shared Access Key",
        re.compile(r"(?i)\b(?:AccountKey|SharedAccessKey)=[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])"),
        10,
    ),
    (
        "GCP Service Account Key ID",
        re.compile(r'"private_key_id"\s*:\s*"([0-9a-fA-F]{32,40})"'),
        8,
    ),
    (
        "Signed JSON Web Token (JWT)",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,}\b"),
        10,
    ),
    (
        "Stripe Live Secret Key",
        re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{24,}\b"),
        6,
    ),
    (
        "Slack API Token",
        re.compile(r"\bxox(?:b|p|a|r|s)-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24,}\b"),
        6,
    ),
    (
        "Hugging Face Access Token",
        re.compile(r"\bhf_[A-Za-z0-9]{34,}\b"),
        6,
    ),
    (
        "GCP OAuth Access Token",
        re.compile(r"\bya29\.[0-9A-Za-z_-]{40,}\b"),
        6,
    ),
    (
        "Secret Assignment (password / api_key / secret / token)",
        re.compile(
            r"(?i)(?:^|[^A-Za-z0-9])(?:[A-Za-z0-9]+_)*(?:password|passwd|api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token)"
            r"\s*[:=]\s*['\"]([A-Za-z0-9+/=._!@#%^&*~$-]{16,128})['\"]"
        ),
        8,
    ),
    (
        "Unquoted Env Secret Assignment",
        re.compile(
            r"(?i)^(?:\s*export\s+)?(?:[A-Za-z0-9]+_)*(?:password|passwd|api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token)"
            r"\s*=\s*([^\s'\"#]{16,128})(?:\s|$)"
        ),
        8,
    ),
    (
        "Database / Broker Connection URI Secret",
        re.compile(
            r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?)://[^:\s/@]{1,64}:([^@\s/]{8,128})@[^\s/]+"
        ),
        6,
    ),
    (
        "PreInvocation Terminate Self-Test Probe",
        re.compile(rf"\b{PROBE_TOKEN}\b"),
        0,
    ),
)

_PLACEHOLDER_SUBSTRINGS = (
    "EXAMPLE",
    "PLACEHOLDER",
    "YOUR_KEY",
    "YOUR_API",
    "YOUR_PASSWORD",
    "YOUR_SECRET",
    "YOUR_TOKEN",
    "CHANGEME",
    "INSERT_",
    "REPLACE_",
    "DUMMY",
    "SAMPLE",
    "REDACTED",
    "XXXX",
    "0000000000",
    "1234567890",
    "ABCDEF0123456789",
    # Canonical jwt.io / RFC 7519 documentation sample signature & payload
    "SFLKXWRJSMEKKF2QT4FWPMEJF36POK6YJV_ADQSSW5C",
    "EYJZDWI1OIIXMJM0NTY3ODKWI",
)

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")


def _redact(token: str) -> str:
    if token.startswith("-----BEGIN"):
        return "-----BEGIN … PRIVATE KEY-----"
    if token == PROBE_TOKEN:
        return PROBE_TOKEN
    if "=" in token and token.split("=", 1)[0].lower() in ("accountkey", "sharedaccesskey"):
        k, v = token.split("=", 1)
        return f"{k}={v[:2]}…{v[-2:]} (len={len(v)})" if len(v) >= 12 else f"{k}=*** (len={len(v)})"
    if len(token) >= 12:
        return f"{token[:2]}…{token[-2:]} (len={len(token)})"
    return f"*** (len={len(token)})"


def _is_placeholder(token: str, min_distinct: int) -> bool:
    if token == PROBE_TOKEN:
        return False
    up = token.upper()
    if any(p in up for p in _PLACEHOLDER_SUBSTRINGS):
        return True
    if min_distinct > 0 and len(set(token)) < min_distinct:
        return True
    return False


def _is_benign_assignment_rhs(rhs: str) -> bool:
    """Filters env-var references, paths, URLs, UUIDs, and snake/kebab identifiers on RHS."""
    if _is_placeholder(rhs, 8):
        return True
    low = rhs.lower()
    if low.startswith(("http://", "https://", "file://", "ws://", "wss://", "<", "/", "./", "../", "~/")):
        return True
    if re.fullmatch(r"\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Z_][A-Z0-9_]*)", rhs):
        return True
    if re.match(r"^[a-zA-Z]:[/\\]", rhs):
        return True
    if low.startswith(("os.environ", "process.env", "env.", "settings.", "config.", "secret_manager")):
        return True
    if _UUID_RE.match(rhs):
        return True
    # Pure snake_case / kebab-case / dotted identifier without digits+mixed-case entropy
    has_upper = any(c.isupper() for c in rhs)
    has_lower = any(c.islower() for c in rhs)
    has_digit = any(c.isdigit() for c in rhs)
    if sum((has_upper, has_lower, has_digit)) < 2:
        return True
    if not has_digit and re.fullmatch(r"[A-Za-z]+(?:[_.-][A-Za-z]+)+", rhs):
        return True
    return False


def _extract_validated_match(label: str, m: re.Match[str], min_distinct: int) -> tuple[str, int, int] | None:
    """Validates a regex match against placeholder/benign filters and returns (token, start, end)."""
    if label in ("Secret Assignment (password / api_key / secret / token)", "Unquoted Env Secret Assignment"):
        rhs = m.group(1)
        if _is_benign_assignment_rhs(rhs):
            return None
        return rhs, m.start(1), m.end(1)
    if label == "Database / Broker Connection URI Secret":
        pwd = m.group(1)
        if pwd.startswith(("$", "<")) or _is_placeholder(pwd, min_distinct):
            return None
        return pwd, m.start(1), m.end(1)
    if label == "GCP Service Account Key ID":
        kid = m.group(1)
        if _is_placeholder(kid, min_distinct):
            return None
        return kid, m.start(1), m.end(1)
    tok = m.group(0)
    if _is_placeholder(tok, min_distinct):
        return None
    return tok, m.start(0), m.end(0)


def find_secret(text: str) -> tuple[str, str] | None:
    """
    Scans `text` line by line for high-confidence credentials.
    Returns `(label, redacted_preview)` on the first match, or `None`.
    Lines containing `# pragma: allowlist secret` or `[allow-secret-prompt]` are skipped.
    """
    if not text:
        return None
    for line in text.splitlines():
        low = line.lower()
        if any(marker in low for marker in ALLOWLIST_MARKERS):
            continue
        for label, rx, min_distinct in SECRET_RULES:
            for m in rx.finditer(line):
                validated = _extract_validated_match(label, m, min_distinct)
                if validated is not None:
                    return label, _redact(validated[0])
    return None


def redact_secrets_in_text(text: str, *, respect_allowlist: bool = True) -> tuple[str, list[str]]:
    """
    Redacts high-confidence credentials in `text`, including full multi-line and
    JSON-escaped PEM private key blocks. Set `respect_allowlist=False` for tool
    outputs so repo-controlled allowlist markers cannot suppress redaction.
    Returns `(redacted_text, matched_labels)`.
    """
    if not text:
        return text, []
    matched_labels: list[str] = []
    out_lines: list[str] = []
    in_pem_block = False
    for line in text.splitlines(keepends=True):
        eol = ""
        if line.endswith("\r\n"):
            eol = "\r\n"
        elif line.endswith(("\n", "\r")):
            eol = line[-1]

        if in_pem_block:
            if _PEM_FOOTER_RE.search(line):
                in_pem_block = False
                if eol:
                    out_lines.append(eol)
            continue

        if _PEM_HEADER_RE.search(line):
            if _PEM_FOOTER_RE.search(line):
                line = _PEM_ESCAPED_BLOCK_RE.sub("[REDACTED:PEM Private Key]", line)
                if "PEM Private Key" not in matched_labels:
                    matched_labels.append("PEM Private Key")
                # Continue scanning remainder of line for other secrets below
            else:
                hm = _PEM_HEADER_RE.search(line)
                prefix = line[: hm.start()] if hm else ""
                out_lines.append(prefix + "[REDACTED:PEM Private Key]" + eol)
                if "PEM Private Key" not in matched_labels:
                    matched_labels.append("PEM Private Key")
                in_pem_block = True
                continue

        if respect_allowlist:
            low = line.lower()
            if any(marker in low for marker in ALLOWLIST_MARKERS):
                out_lines.append(line)
                continue
        spans: list[tuple[int, int, str]] = []
        for label, rx, min_distinct in SECRET_RULES:
            for m in rx.finditer(line):
                validated = _extract_validated_match(label, m, min_distinct)
                if validated is not None:
                    _, start, end = validated
                    spans.append((start, end, label))
        if not spans:
            out_lines.append(line)
            continue
        spans.sort(key=lambda s: (s[0], -(s[1] - s[0])))
        merged: list[tuple[int, int, str]] = []
        last_end = -1
        for start, end, label in spans:
            if start >= last_end:
                merged.append((start, end, label))
                last_end = end
        buf = line
        for start, end, label in reversed(merged):
            buf = buf[:start] + f"[REDACTED:{label}]" + buf[end:]
            if label not in matched_labels:
                matched_labels.append(label)
        out_lines.append(buf)
    return "".join(out_lines), matched_labels


def clean_prompt_text(raw: str) -> str:
    """Extracts user or subagent prompt body while stripping harness metadata blocks outside <USER_REQUEST>."""
    if not raw:
        return ""
    _META_RE = re.compile(r"<(CONTEXT_SUMMARY|ADDITIONAL_METADATA|USER_SETTINGS_CHANGE)>.*?</\1>", flags=re.S)
    m_user = re.search(r"<USER_REQUEST>(.*)</USER_REQUEST>", raw, flags=re.S)
    if m_user:
        before = _META_RE.sub("", raw[: m_user.start()])
        after = _META_RE.sub("", raw[m_user.end() :])
        inner = m_user.group(1)
        if not before.strip() and not after.strip():
            return inner.strip()
        return (before + " " + inner + " " + after).strip()
    m_sys = re.search(r"<SYSTEM_MESSAGE>(.*)</SYSTEM_MESSAGE>", raw, flags=re.S)
    if m_sys:
        inner = m_sys.group(1).strip()
        m_msg = re.search(r"\bcontent=(.*)", inner, flags=re.S)
        return m_msg.group(1).strip() if m_msg else inner
    return raw.strip()


def _prompt_from_transcript(transcript_path: str, invocation_num: int, max_bytes: int = TAIL_BYTES) -> tuple[str | None, str]:
    p = Path(transcript_path) if transcript_path else None
    if p is None or not p.is_file():
        return None, "missing"
    try:
        with p.open("rb") as f:
            f.seek(max(0, p.stat().st_size - max_bytes))
            lines = f.read().decode("utf-8", errors="replace").splitlines()
    except OSError:
        return None, "missing"

    steps: list[dict] = []
    has_user_input = False
    for line in lines:
        line_s = line.strip().lstrip("\ufeff")
        if not line_s:
            continue
        try:
            obj = json.loads(line_s)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            steps.append(obj)
            if obj.get("type") in ("USER_INPUT", "CORTEX_STEP_TYPE_USER_INPUT"):
                has_user_input = True

    if not steps:
        return None, "none"

    for step in reversed(steps):
        kind = str(step.get("type") or "")
        if kind in (
            "EPHEMERAL_MESSAGE",
            "CORTEX_STEP_TYPE_EPHEMERAL_MESSAGE",
            "CHECKPOINT",
            "CORTEX_STEP_TYPE_CHECKPOINT",
        ):
            continue
        if kind in (
            "PLANNER_RESPONSE",
            "CORTEX_STEP_TYPE_PLANNER_RESPONSE",
            "ERROR_MESSAGE",
            "CORTEX_STEP_TYPE_ERROR_MESSAGE",
            "GENERIC",
            "CORTEX_STEP_TYPE_GENERIC",
        ):
            return None, "stale"
        if kind in ("USER_INPUT", "CORTEX_STEP_TYPE_USER_INPUT"):
            body = clean_prompt_text(str(step.get("content") or ""))
            return (body or None), ("user_input" if body else "none")
        if not has_user_input and invocation_num == 0 and kind in ("SYSTEM_MESSAGE", "CORTEX_STEP_TYPE_SYSTEM_MESSAGE"):
            body = clean_prompt_text(str(step.get("content") or ""))
            return (body or None), ("subagent_prompt" if body else "none")

    return None, "none"


def scan_transcript_quarantine(transcript_path: str) -> tuple[str, str] | None:
    """
    Scans the entire conversation transcript for any un-allowlisted secret in `USER_INPUT`
    history (or `SYSTEM_MESSAGE` steps in subagent-only transcripts). Because Antigravity
    retains blocked `USER_INPUT` steps in `transcript_full.jsonl` and replays them on Turn N+1,
    any conversation containing an un-allowlisted secret in history must remain quarantined.
    Uses a fast C-level substring pre-filter before `json.loads` to scan multi-MB files in <10 ms.
    """
    p = Path(transcript_path) if transcript_path else None
    if p is None or not p.is_file():
        return None

    has_user_input = False
    subagent_sys_bodies: list[str] = []
    try:
        with p.open("r", encoding="utf-8", errors="replace") as f:
            for raw_line in f:
                if "USER_INPUT" not in raw_line and "userInput" not in raw_line and "SYSTEM_MESSAGE" not in raw_line:
                    continue
                line_s = raw_line.strip().lstrip("\ufeff")
                if not line_s:
                    continue
                try:
                    obj = json.loads(line_s)
                except json.JSONDecodeError:
                    continue
                if not isinstance(obj, dict):
                    continue
                kind = str(obj.get("type") or "")
                if kind in ("USER_INPUT", "CORTEX_STEP_TYPE_USER_INPUT") or "userInput" in obj:
                    has_user_input = True
                    content = str(obj.get("content") or obj.get("userInput") or "")
                    body = clean_prompt_text(content)
                    hit = find_secret(body)
                    if hit is not None:
                        return hit
                elif not has_user_input and kind in ("SYSTEM_MESSAGE", "CORTEX_STEP_TYPE_SYSTEM_MESSAGE"):
                    subagent_sys_bodies.append(str(obj.get("content") or ""))
    except OSError:
        return None

    if not has_user_input:
        for raw_sys in subagent_sys_bodies:
            hit = find_secret(clean_prompt_text(raw_sys))
            if hit is not None:
                return hit

    return None


def extract_active_prompt(payload: dict) -> tuple[str | None, str]:
    invocation_num = int(payload.get("invocationNum", 0) or 0)
    tpath = str(payload.get("transcriptPath") or "")
    if tpath:
        text, status = _prompt_from_transcript(tpath, invocation_num)
        if text is not None:
            return text, status
        if status == "stale":
            raw_lu = str(payload.get("lastUserInput") or "")
            if invocation_num == 0 and raw_lu.strip():
                cleaned_lu = clean_prompt_text(raw_lu)
                if cleaned_lu:
                    return cleaned_lu, "stdin_last_user_input"
            return None, "stale"
        if invocation_num == 0 and status == "none":
            time.sleep(0.05)
            text2, status2 = _prompt_from_transcript(tpath, invocation_num)
            if text2 is not None:
                return text2, status2

    if invocation_num == 0:
        raw_last = str(payload.get("lastUserInput") or "")
        if raw_last.strip():
            cleaned = clean_prompt_text(raw_last)
            if cleaned:
                return cleaned, "stdin_last_user_input"

    return None, "none"


def _build_block_response(label: str, redacted: str) -> dict:
    msg = (
        f"[K3 SECRET GATE] Prompt blocked before model call: detected {label} ({redacted}). "
        "Store secrets in .env.local or GCP Secret Manager (AGENTS.md §9.1), "
        "or append '# pragma: allowlist secret' to override."
    )
    return {
        "injectSteps": [
            {
                "errorMessage": {
                    "userMessage": msg,
                }
            }
        ],
        "terminationBehavior": "terminate",
    }


def _build_quarantine_response(label: str, redacted: str) -> dict:
    msg = (
        f"[K3 SECRET GATE] Conversation quarantined: an earlier message in this chat contains "
        f"{label} ({redacted}), which remains in transcript history and would be sent to the model. "
        "Start a new chat and rotate the exposed credential (or set K3_SECRET_GATE=off to override)."
    )
    return {
        "injectSteps": [
            {
                "errorMessage": {
                    "userMessage": msg,
                }
            }
        ],
        "terminationBehavior": "terminate",
    }


def _consume_one_shot_probe(payload: dict) -> dict | None:
    """
    Diagnostic runtime verification trigger gated strictly behind `K3_SECRET_GATE_PROBE=1`.
    Inert in normal operation (`K3_SECRET_GATE_PROBE != "1"`).
    """
    if os.environ.get("K3_SECRET_GATE_PROBE") != "1":
        return None
    state_dir = Path(os.environ.get("K3_SECRET_GATE_PROBE_DIR") or (REPO_ROOT / ".agents" / "state"))
    probe_file = state_dir / "_secret_gate_ide_probe.json"
    if not probe_file.is_file():
        return None
    try:
        cfg = json.loads(probe_file.read_text(encoding="utf-8"))
    except Exception:
        return None
    conv_id = str(payload.get("conversationId") or "")
    if conv_id and conv_id == str(cfg.get("exclude_conversation_id") or ""):
        return None
    try:
        rem = int(cfg.get("remaining", 1))
        probe_file.write_text(json.dumps({**cfg, "remaining": rem - 1}), encoding="utf-8") if rem > 1 else probe_file.unlink(missing_ok=True)
    except OSError:
        pass
    resp = _build_block_response("PreInvocation Terminate Self-Test Probe", PROBE_TOKEN)
    receipt = state_dir / "_secret_gate_ide_probe_receipt.json"
    try:
        receipt.write_text(
            json.dumps({"conversationId": conv_id, "payload_keys": sorted(payload.keys()), "returned": resp}, indent=2),
            encoding="utf-8",
        )
    except OSError:
        pass
    return resp


def evaluate_secret_gate(payload: dict) -> dict:
    if os.environ.get("K3_SECRET_GATE", "active").strip().lower() == "off":
        return EMPTY

    probe_resp = _consume_one_shot_probe(payload)
    if probe_resp is not None:
        return probe_resp

    prompt, _source = extract_active_prompt(payload)
    if prompt:
        hit = find_secret(prompt)
        if hit is not None:
            label, redacted = hit
            return _build_block_response(label, redacted)

    tpath = str(payload.get("transcriptPath") or "")
    if tpath:
        q_hit = scan_transcript_quarantine(tpath)
        if q_hit is not None:
            label, redacted = q_hit
            return _build_quarantine_response(label, redacted)

    return EMPTY


def main() -> None:
    if hasattr(sys.stdin, "buffer"):
        sys.stdin = io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8-sig", errors="replace")
    if hasattr(sys.stdout, "buffer"):
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    record_heartbeat("secret_gate", "PreInvocation")
    try:
        raw = sys.stdin.read().lstrip("\ufeff").strip().lstrip("\ufeff").strip()
        if not raw:
            print(json.dumps(EMPTY))
            return
        payload = json.loads(raw)
        result = evaluate_secret_gate(payload) if isinstance(payload, dict) else EMPTY
    except Exception as exc:
        log_hook_error("secret_gate", exc, "main")
        result = EMPTY
    print(json.dumps(result))


if __name__ == "__main__":
    main()
