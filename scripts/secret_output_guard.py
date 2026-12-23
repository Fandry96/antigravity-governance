#!/usr/bin/env python3
"""
PostToolUse Secret Output Guard Hook
Google Antigravity 2.0 Native Hook (agy v1.5.21+ / App hooks.md)

Scans PostToolUse `result` payloads from read_file/view_file/run_command and
redacts high-confidence credentials via `overwriteResult` (string) before the
tool output reaches the model. Always exits 0 and fails open on error.
"""

import io
import json
import os
import sys
from pathlib import Path

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

try:
    from _hook_io import log_hook_error, record_heartbeat
except Exception:  # broken (not just missing) _hook_io must not crash the hook
    def log_hook_error(hook_name: str, exc: Exception, context: str = "") -> None:
        pass
    def record_heartbeat(hook_name: str, event: str, **kwargs) -> dict:
        return {}

try:
    from secret_gate import redact_secrets_in_text
except Exception as _sg_exc:
    log_hook_error("secret_output_guard", _sg_exc, "import_secret_gate")
    redact_secrets_in_text = None


def _redact_obj(obj, labels: list[str]):
    if isinstance(obj, str):
        red, matched = redact_secrets_in_text(obj, respect_allowlist=False)
        for lbl in matched:
            if lbl not in labels:
                labels.append(lbl)
        return red
    if isinstance(obj, list):
        return [_redact_obj(item, labels) for item in obj]
    if isinstance(obj, dict):
        return {k: _redact_obj(v, labels) for k, v in obj.items()}
    return obj


def evaluate_secret_output(payload: dict) -> dict:
    if os.environ.get("K3_SECRET_GATE", "active").strip().lower() == "off":
        return {}
    if not isinstance(payload, dict) or redact_secrets_in_text is None:
        return {}

    result = payload.get("result")
    if result is None or result == "":
        return {}

    matched_labels: list[str] = []
    if isinstance(result, str):
        redacted_text, matched_labels = redact_secrets_in_text(result, respect_allowlist=False)
    else:
        redacted_obj = _redact_obj(result, matched_labels)
        redacted_text = json.dumps(redacted_obj, ensure_ascii=False)
    if matched_labels:
        return {"overwriteResult": redacted_text}
    return {}


def main() -> None:
    try:
        if hasattr(sys.stdin, "buffer"):
            sys.stdin = io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8-sig", errors="replace")
        if hasattr(sys.stdout, "buffer"):
            sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

        record_heartbeat("secret_output_guard", "PostToolUse")

        raw = sys.stdin.read().lstrip("\ufeff").strip().lstrip("\ufeff").strip()
        if not raw:
            print(json.dumps({}))
            return
        payload = json.loads(raw)
        out = evaluate_secret_output(payload) if isinstance(payload, dict) else {}
    except Exception as exc:
        log_hook_error("secret_output_guard", exc, "main")
        out = {}
    print(json.dumps(out))


if __name__ == "__main__":
    main()
