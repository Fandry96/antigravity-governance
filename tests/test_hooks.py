#!/usr/bin/env python3
"""
Portable offline verification & canary suite for antigravity-governance.

Tests all 9 lifecycle hooks, protojson output contracts, secret redaction,
BM25+dense tool routing, Stop-gate edit-to-test enforcement, and hooks.json
plugin topology on both Linux and Windows without API keys or network calls.

Usage:
  python tests/test_hooks.py
  python tests/test_hooks.py --canary
"""

from __future__ import annotations

import datetime
import json
import os
import pickle
import re
import shutil
import subprocess
import sys
import tempfile
import unittest.mock as mock
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
PLUGIN_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = PLUGIN_ROOT / "scripts"
FIXTURES_DIR = TESTS_DIR / "fixtures"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import importlib.util  # noqa: E402
import numpy as np  # noqa: E402

from _hook_io import (  # noqa: E402
    KNOWN_TOOL_NAMES,
    atomic_write_json,
    extract_command_exit_code,
    find_unknown_tool_names,
    heartbeat_lock,
    is_subagent_transcript,
    merge_heartbeat_fields,
    parse_hook_stdin,
    step_exit_code,
    transcript_has_structured_exit_codes,
    verify_parallel_result_order,
)
from inject_context import generate_injection  # noqa: E402
from mcp_redirect import evaluate_redirect  # noqa: E402
from post_invocation_gate import _track_last_tool_step_error, evaluate_post_invocation  # noqa: E402
from secret_gate import evaluate_secret_gate  # noqa: E402
from secret_output_guard import evaluate_secret_output  # noqa: E402
from session_log import _evaluate_edit_to_test_gate, log_session  # noqa: E402
from sgl_gate import evaluate_gate  # noqa: E402
from skill_open_logger import evaluate_skill_open  # noqa: E402

passed = 0
failed = 0


def test(name: str, condition: bool, detail: str = "") -> None:
    global passed, failed
    if condition:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name} -- {detail}")


def validate_hook_stdout_schema(event: str, obj: object) -> tuple[bool, str]:
    if not isinstance(obj, dict):
        return False, f"{event} must be dict, got {type(obj).__name__}"
    keys = set(obj.keys())
    if event == "PreToolUse":
        allowed_decisions = {"allow", "deny", "ask", "force_ask"}
        if "decision" not in obj or obj["decision"] not in allowed_decisions:
            return False, f"PreToolUse requires valid decision, got {obj!r}"
        if not (keys <= {"decision", "reason"}):
            return False, f"PreToolUse unknown keys: {keys}"
    elif event == "PostToolUse":
        if not (keys <= {"overwriteResult", "additional_context"}):
            return False, f"PostToolUse unknown keys: {keys}"
        if "overwriteResult" in obj and not isinstance(obj["overwriteResult"], str):
            return False, "overwriteResult must be str"
        if "additional_context" in obj and not isinstance(obj["additional_context"], str):
            return False, "additional_context must be str"
    elif event == "PreInvocation":
        if not (keys <= {"injectSteps", "terminationBehavior"}):
            return False, f"PreInvocation unknown keys: {keys}"
    elif event == "PostInvocation":
        if not (keys <= {"injectSteps", "terminationBehavior", "decision", "reason"}):
            return False, f"PostInvocation unknown keys: {keys}"
    elif event == "Stop":
        if not (keys <= {"reason", "block", "decision"}):
            return False, f"Stop unknown keys: {keys}"
    return True, ""


def _load_tool_router():
    spec = importlib.util.spec_from_file_location("tool_router", SCRIPTS_DIR / "tool_router.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def test_protojson_contracts(is_canary: bool) -> None:
    print("\n=== 0. Testing Hook Protojson Output Contracts ===")
    test("Rejects PreToolUse empty {}", not validate_hook_stdout_schema("PreToolUse", {})[0])
    test("Rejects PreToolUse 'block'", not validate_hook_stdout_schema("PreToolUse", {"decision": "block"})[0])
    test("Rejects PreToolUse additionalContext", not validate_hook_stdout_schema("PreToolUse", {"decision": "allow", "additionalContext": "x"})[0])
    test("Accepts PostToolUse overwriteResult str", validate_hook_stdout_schema("PostToolUse", {"overwriteResult": "[REDACTED]"})[0])
    test("Rejects PostToolUse overwriteResult dict", not validate_hook_stdout_schema("PostToolUse", {"overwriteResult": {"x": 1}})[0])
    test("Accepts PostToolUse empty {}", validate_hook_stdout_schema("PostToolUse", {})[0])

    for evt, out in (
        ("PreToolUse", evaluate_gate({"toolCall": {"name": "write_file", "args": {"Path": "src/app.py"}}})),
        ("PreInvocation", generate_injection({"invocationNum": 1})),
        ("PostInvocation", evaluate_post_invocation({"invocationNum": 1, "artifactDirectoryPath": ""})),
    ):
        ok, err = validate_hook_stdout_schema(evt, out)
        test(f"Live {evt} output matches schema", ok, err)


def test_sgl_and_secrets(is_canary: bool) -> None:
    print("\n=== 1. Testing SGL Safety Gate & Secret Redaction ===")
    with tempfile.TemporaryDirectory() as tmp:
        ws = Path(tmp).resolve() / "workspace"
        (ws / ".agents" / "state").mkdir(parents=True, exist_ok=True)
        (ws / "graphify-out").mkdir(parents=True, exist_ok=True)

        r_lock = evaluate_gate({"toolCall": {"name": "write_file", "args": {"Path": str(ws / ".agent/souls/core/SOUL-LOCK.md")}}, "workspacePaths": [str(ws)]})
        test("Lock file write -> DENY", r_lock["decision"] == "deny", str(r_lock))

        r_shallow = evaluate_gate({"toolCall": {"name": "run_command", "args": {"CommandLine": f"rm -rf {ws}/src"}}, "workspacePaths": [str(ws)]})
        test("Shallow rm -rf (<3 levels from ws) -> FORCE_ASK", r_shallow["decision"] == "force_ask", str(r_shallow))

        r_deep = evaluate_gate({"toolCall": {"name": "run_command", "args": {"CommandLine": f"rm -rf {ws}/a/b/c/temp"}}, "workspacePaths": [str(ws)]})
        test("Deep temp rm -rf (>=3 levels) -> ALLOW", r_deep["decision"] == "allow", str(r_deep))

        r_pub = evaluate_gate({"toolCall": {"name": "read_file", "args": {"Path": "~/.ssh/id_ed25519.pub"}}, "workspacePaths": [str(ws)]})
        r_priv = evaluate_gate({"toolCall": {"name": "read_file", "args": {"Path": "~/.ssh/id_ed25519"}}, "workspacePaths": [str(ws)]})
        test("SSH .pub allowed while private key asks", r_pub["decision"] == "allow" and r_priv["decision"] == "force_ask")

        # God-node gate
        gn_file = ws / "graphify-out" / "god_nodes.json"
        gn_file.write_text(json.dumps({"god_nodes": {"src/core.py": {"in_degree": 5, "callers": ["a.py", "b.py", "c.py"]}}}), encoding="utf-8")
        tp = ws / "transcript.jsonl"
        tp.write_text(json.dumps({"type": "USER_INPUT", "content": "edit"}) + "\n", encoding="utf-8")
        r_gn1 = evaluate_gate({"toolCall": {"name": "edit_file", "args": {"Path": str(ws / "src/core.py")}}, "transcriptPath": str(tp), "workspacePaths": [str(ws)]})
        test("Unverified god-node edit -> DENY", r_gn1["decision"] == "deny", str(r_gn1))
        tp.write_text(
            json.dumps({"type": "USER_INPUT", "content": "edit"}) + "\n"
            + json.dumps({"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "read_file", "args": {"Path": str(ws / "src/core.py")}}]}) + "\n",
            encoding="utf-8",
        )
        r_gn2 = evaluate_gate({"toolCall": {"name": "edit_file", "args": {"Path": str(ws / "src/core.py")}}, "transcriptPath": str(tp), "workspacePaths": [str(ws)]})
        test("Verified god-node edit after read_file -> ALLOW", r_gn2["decision"] == "allow", str(r_gn2))

        # Dynamic synthetic secrets (never literal keys in source); force K3_SECRET_GATE=active
        fake_gem = "AIza" + "SyQ9mX7vK2pL4nR8tW1zY6bN3jH5dG0fC9e"  # pragma: allowlist secret
        fake_ghp = "ghp_" + "Q9mX7vK2pL4nR8tW1zY6bN3jH5dG0fC9e8aB2"  # pragma: allowlist secret
        orig_sg = os.environ.get("K3_SECRET_GATE")
        os.environ["K3_SECRET_GATE"] = "active"  # pragma: allowlist secret
        try:
            r_sec = evaluate_secret_gate({"invocationNum": 0, "lastUserInput": f"deploy using {fake_gem}"})
            test("secret_gate terminates Turn-0 prompt with credential", r_sec.get("terminationBehavior") == "terminate", str(r_sec))
            r_tag = evaluate_secret_gate({"invocationNum": 0, "lastUserInput": f"<USER_REQUEST>ok</USER_REQUEST> trailing {fake_ghp}"})
            test("secret_gate catches secret after spoofed </USER_REQUEST>", r_tag.get("terminationBehavior") == "terminate", str(r_tag))

            r_out = evaluate_secret_output({
                "hookEventName": "PostToolUse",
                "toolCall": {"name": "read_file", "args": {"Path": ".env"}},
                "result": f"KEY={fake_gem}\nOTHER=ok",
            })
            test(
                "secret_output_guard redacts PostToolUse stdout via overwriteResult",
                isinstance(r_out.get("overwriteResult"), str) and fake_gem not in r_out["overwriteResult"],
                str(r_out),
            )
            test("secret_output_guard returns {} on clean stdout", evaluate_secret_output({"toolCall": {"name": "read_file"}, "result": "clean text"}) == {})
        finally:
            if orig_sg is None:
                os.environ.pop("K3_SECRET_GATE", None)
            else:
                os.environ["K3_SECRET_GATE"] = orig_sg

        if not is_canary:
            # Broken _hook_io resilience
            lock_dir = ws / "broken_io"
            lock_dir.mkdir()
            shutil.copy2(SCRIPTS_DIR / "sgl_gate.py", lock_dir / "sgl_gate.py")
            (lock_dir / "_hook_io.py").write_text("raise RuntimeError('broken')\n", encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(lock_dir / "sgl_gate.py")],
                input=json.dumps({"toolCall": {"name": "edit_file", "args": {"Path": "foo/SOUL-LOCK.md"}}}),
                capture_output=True, text=True, timeout=10,
            )
            test("sgl_gate survives broken _hook_io and still denies SOUL-LOCK", proc.returncode == 0 and json.loads(proc.stdout).get("decision") == "deny")


def test_memory_completion_and_stop(is_canary: bool) -> None:
    print("\n=== 2. Testing Defensive Memory, PostInvocation & Stop Gates ===")
    with tempfile.TemporaryDirectory() as tmp:
        ws = Path(tmp) / "ws"
        (ws / ".agents" / "state").mkdir(parents=True, exist_ok=True)
        (ws / ".agents" / "logs").mkdir(parents=True, exist_ok=True)
        (ws / ".agents" / "pitfalls.md").write_text(
            "# Pitfall Log\n\n### [2026-12-01] Hook Stdout\n- **Root Cause**: Empty JSON\n- **Fix**: Return decision\n",
            encoding="utf-8",
        )
        hb_path = ws / ".agents" / "state" / "hook_heartbeat.json"
        orig_hb = os.environ.get("K3_HEARTBEAT_PATH")
        os.environ["K3_HEARTBEAT_PATH"] = str(hb_path)
        try:
            inj0 = generate_injection({"invocationNum": 0, "workspacePaths": [str(ws)]})
            msg0 = ((inj0.get("injectSteps") or [{}])[0].get("systemMessage") or {}).get("systemMessage", "")
            test("Turn-0 injects pitfalls.md digest", "K3 ACTIVE DEFENSIVE MEMORY" in msg0 and "Empty JSON" in msg0)
            test("Turn-1 injects nothing when clean", generate_injection({"invocationNum": 1, "workspacePaths": [str(ws)]}) == {"injectSteps": []})

            art = ws / "artifacts"
            art.mkdir()
            (art / "task.md").write_text("- [ ] Remaining step\n", encoding="utf-8")
            orig_pi = os.environ.get("K3_POST_INV_STATE")
            os.environ["K3_POST_INV_STATE"] = str(ws / "pi_state.json")
            try:
                pi1 = evaluate_post_invocation({"invocationNum": 5, "artifactDirectoryPath": str(art), "conversationId": "pi-1"})
                test("PostInvocation force_continue on unchecked task", pi1.get("terminationBehavior") == "force_continue", str(pi1))
                pi_cont = evaluate_post_invocation({"invocationNum": 5, "artifactDirectoryPath": str(art), "conversationId": "pi-1", "continuation_active": True})
                test("PostInvocation continuation_active skips force_continue loop", pi_cont == {}, str(pi_cont))
            finally:
                if orig_pi is None:
                    os.environ.pop("K3_POST_INV_STATE", None)
                else:
                    os.environ["K3_POST_INV_STATE"] = orig_pi

            # Replay sanitized transcript captures
            ack = ws / "state_ack.json"
            sub_res, sub_block = _evaluate_edit_to_test_gate(
                {"transcriptPath": str(FIXTURES_DIR / "transcript_sample_ide_subagent_turn.jsonl"), "conversationId": "sub-1"},
                ws_root=ws, ack_file=ack,
            )
            test("Replay subagent transcript -> ALLOW", sub_block is False and sub_res == {})

            t_exit1 = ws / "exit1_replay.jsonl"
            raw_e1 = (FIXTURES_DIR / "transcript_sample_exit1_steps_2524_2536.jsonl").read_text(encoding="utf-8").splitlines()
            t_exit1.write_text("\n".join(ln.replace("_scratch_test.txt", "_scratch_test.py") for ln in raw_e1[:7]) + "\n", encoding="utf-8")
            exit1_res, exit1_block = _evaluate_edit_to_test_gate(
                {"transcriptPath": str(t_exit1), "conversationId": "exit1-1"},
                ws_root=ws, ack_file=ack,
            )
            test("Replay exit-1 unverified edit -> BLOCK", exit1_block is True and "K3 STOP-GATE INVARIANT" in exit1_res.get("reason", ""), str(exit1_res))

            test("extract_command_exit_code ignores numbered read_file lines", extract_command_exit_code("12: Command exited with code 0.") is None)
            test("extract_command_exit_code parses agy CLI exit code", extract_command_exit_code("The command exited with code 1.") == 1)
            test("find_unknown_tool_names accepts 'finish' and ignores mcp_*", find_unknown_tool_names([{"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "finish", "args": {}}, {"name": "mcp_demo_tool", "args": {}}]}]) == [])

            # --- agy v1.6.1 unprefixed read_file + structured exit_code hardening (R1c-R1j) ---
            def _gate(name: str, steps: list[dict]) -> bool:
                tp = ws / f"audit_{name}.jsonl"
                tp.write_text("\n".join(json.dumps(s) for s in steps) + "\n", encoding="utf-8")
                _, blk = _evaluate_edit_to_test_gate(
                    {"transcriptPath": str(tp), "conversationId": f"audit-{name}"},
                    ws_root=ws,
                    ack_file=ws / f"ack_{name}.json",
                )
                return blk

            edit_steps = [
                {"type": "USER_INPUT", "content": "fix"},
                {"type": "PLANNER_RESPONSE", "step_index": 1, "tool_calls": [{"name": "edit_file", "args": {"Path": "src/app.py"}}]},
                {"type": "GENERIC", "step_index": 2, "status": "DONE", "content": "Made 1 replacement"},
            ]
            test(
                "Audit R1c (v1.6.1): parallel [read_file, run_command] with unprefixed read_file quoting exit 0 and structured exit_code 1 -> BLOCK",
                _gate("v161_parallel_structured", edit_steps + [
                    {"type": "PLANNER_RESPONSE", "step_index": 3, "tool_calls": [
                        {"name": "read_file", "args": {"Path": "report.md"}},
                        {"name": "run_command", "args": {"CommandLine": "pytest -q"}},
                    ]},
                    {"type": "GENERIC", "step_index": 4, "status": "DONE",
                     "content": "Showing lines 1-5 of 5\nCommand exited with code 0."},
                    {"type": "GENERIC", "step_index": 5, "status": "DONE", "exit_code": "1",
                     "content": "The tool's output was truncated due to being too long."},
                ]) is True,
            )
            test(
                "Audit R1c-legacy (v1.6.1): unstructured parallel [read_file, run_command] with unprefixed read_file quoting exit 0 -> BLOCK",
                _gate("v161_parallel_unstructured", edit_steps + [
                    {"type": "PLANNER_RESPONSE", "step_index": 3, "tool_calls": [
                        {"name": "read_file", "args": {"Path": "report.md"}},
                        {"name": "run_command", "args": {"CommandLine": "pytest -q"}},
                    ]},
                    {"type": "GENERIC", "step_index": 4, "status": "DONE",
                     "content": "Showing lines 1-5 of 5\nCommand exited with code 0."},
                    {"type": "GENERIC", "step_index": 5, "status": "DONE",
                     "content": "Command exited with code 1.\n1 failed"},
                ]) is True,
            )
            test(
                "Audit R1d (v1.6.1): structured exit_code '0' verifies run_command even without text exit line -> ALLOW",
                _gate("v161_structured_no_phrase", edit_steps + [
                    {"type": "PLANNER_RESPONSE", "step_index": 3, "tool_calls": [
                        {"name": "run_command", "args": {"CommandLine": "pytest -q"}},
                    ]},
                    {"type": "GENERIC", "step_index": 4, "status": "DONE", "exit_code": "0",
                     "content": "The tool's output was truncated due to being too long."},
                ]) is False,
            )
            test(
                "Audit R1e (v1.6.1): legacy unstructured transcript without exit_code field still verifies via anchored regex -> ALLOW",
                _gate("v161_legacy_regex_ok", edit_steps + [
                    {"type": "PLANNER_RESPONSE", "step_index": 3, "tool_calls": [
                        {"name": "run_command", "args": {"CommandLine": "pytest -q"}},
                    ]},
                    {"type": "GENERIC", "step_index": 4, "status": "DONE",
                     "content": "1 passed\nCommand exited with code 0."},
                ]) is False,
            )

            f07f_log = ws / "tool_step_errors_f.jsonl"
            f07f_seen = ws / "tool_errors_seen_f.json"
            t_f07f_struct = ws / "f07_parallel_struct.jsonl"
            t_f07f_struct.write_text("\n".join(json.dumps(s) for s in [
                {"type": "PLANNER_RESPONSE", "step_index": 1, "tool_calls": [
                    {"name": "run_command", "args": {"CommandLine": "pytest -q"}},
                    {"name": "read_file", "args": {"Path": "x.md"}},
                ]},
                {"type": "GENERIC", "step_index": 2, "status": "DONE", "exit_code": "0", "content": "Command exited with code 0."},
                {"type": "GENERIC", "step_index": 3, "status": "DONE", "content": "Showing lines 1-3 of 3\nCommand exited with code 1."},
            ]) + "\n", encoding="utf-8")
            t_f07f_unstruct = ws / "f07_parallel_unstruct.jsonl"
            t_f07f_unstruct.write_text("\n".join(json.dumps(s) for s in [
                {"type": "PLANNER_RESPONSE", "step_index": 1, "tool_calls": [
                    {"name": "run_command", "args": {"CommandLine": "pytest -q"}},
                    {"name": "read_file", "args": {"Path": "x.md"}},
                ]},
                {"type": "GENERIC", "step_index": 2, "status": "DONE", "content": "Command exited with code 0."},
                {"type": "GENERIC", "step_index": 3, "status": "DONE", "content": "Showing lines 1-3 of 3\nCommand exited with code 1."},
            ]) + "\n", encoding="utf-8")
            saved_f = {k: os.environ.get(k) for k in ("K3_TOOL_STEP_ERROR_LOG", "K3_TOOL_ERRORS_SEEN_PATH")}
            try:
                os.environ["K3_TOOL_STEP_ERROR_LOG"] = str(f07f_log)
                os.environ["K3_TOOL_ERRORS_SEEN_PATH"] = str(f07f_seen)
                _track_last_tool_step_error({"conversationId": "conv-f07f-s", "transcriptPath": str(t_f07f_struct)})
                _track_last_tool_step_error({"conversationId": "conv-f07f-u", "transcriptPath": str(t_f07f_unstruct)})
                test(
                    "Audit R1f (v1.6.1): F-07 ignores parallel unprefixed read_file quoting 'Command exited with code 1.'",
                    not f07f_log.exists(),
                )
                t_f07f_pos = ws / "f07_pos_struct.jsonl"
                t_f07f_pos.write_text("\n".join(json.dumps(s) for s in [
                    {"type": "PLANNER_RESPONSE", "step_index": 1, "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest -q"}}]},
                    {"type": "GENERIC", "step_index": 2, "status": "DONE", "exit_code": "1",
                     "content": "The tool's output was truncated due to being too long."},
                ]) + "\n", encoding="utf-8")
                t_f07f_mixed = ws / "f07_mixed.jsonl"
                t_f07f_mixed.write_text("\n".join(json.dumps(s) for s in [
                    {"type": "PLANNER_RESPONSE", "step_index": 1, "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest -q"}}]},
                    {"type": "GENERIC", "step_index": 2, "status": "DONE", "exit_code": "0", "content": "Command exited with code 0."},
                    {"type": "PLANNER_RESPONSE", "step_index": 3, "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest -q"}}]},
                    {"type": "GENERIC", "step_index": 4, "status": "DONE", "content": "Command exited with code 1."},
                ]) + "\n", encoding="utf-8")
                _track_last_tool_step_error({"conversationId": "conv-f07f-pos", "transcriptPath": str(t_f07f_pos)})
                _track_last_tool_step_error({"conversationId": "conv-f07f-mix", "transcriptPath": str(t_f07f_mixed)})
                pos_lines = [ln for ln in f07f_log.read_text(encoding="utf-8").splitlines() if ln.strip()] if f07f_log.exists() else []
                test(
                    "Audit R1f-pos: F-07 logs structured exit_code '1' without text line and mixed-schema non-zero exit",
                    len(pos_lines) == 2 and all(json.loads(ln).get("exit_code") == 1 for ln in pos_lines),
                    str(pos_lines),
                )
            finally:
                for k, v in saved_f.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

            test(
                "Audit R1g: reversed [run_command(exit 1), read_file(unprefixed exit 0)] structured & unstructured -> BLOCK",
                _gate("v161_rev_struct", edit_steps + [
                    {"type": "PLANNER_RESPONSE", "step_index": 3, "tool_calls": [
                        {"name": "run_command", "args": {"CommandLine": "pytest -q"}},
                        {"name": "read_file", "args": {"Path": "report.md"}},
                    ]},
                    {"type": "GENERIC", "step_index": 4, "status": "DONE", "exit_code": "1", "content": "Command exited with code 1."},
                    {"type": "GENERIC", "step_index": 5, "status": "DONE", "content": "Command exited with code 0."},
                ]) is True
                and _gate("v161_rev_unstruct", edit_steps + [
                    {"type": "PLANNER_RESPONSE", "step_index": 3, "tool_calls": [
                        {"name": "run_command", "args": {"CommandLine": "pytest -q"}},
                        {"name": "read_file", "args": {"Path": "report.md"}},
                    ]},
                    {"type": "GENERIC", "step_index": 4, "status": "DONE", "content": "Command exited with code 1."},
                    {"type": "GENERIC", "step_index": 5, "status": "DONE", "content": "Command exited with code 0."},
                ]) is True,
            )
            test(
                "Audit R1h: unfinished/errored pytest without exit_code cannot leak into subsequent git status exit 0 -> BLOCK",
                _gate("v161_desync_turns", edit_steps + [
                    {"type": "PLANNER_RESPONSE", "step_index": 3, "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest -q"}}]},
                    {"type": "GENERIC", "step_index": 4, "status": "ERROR", "content": "Tool timed out"},
                    {"type": "PLANNER_RESPONSE", "step_index": 5, "tool_calls": [{"name": "run_command", "args": {"CommandLine": "git status"}}]},
                    {"type": "GENERIC", "step_index": 6, "status": "DONE", "exit_code": "0", "content": "Command exited with code 0."},
                ]) is True
                and _gate("v161_desync_parallel", edit_steps + [
                    {"type": "PLANNER_RESPONSE", "step_index": 3, "tool_calls": [
                        {"name": "run_command", "args": {"CommandLine": "pytest -q"}},
                        {"name": "run_command", "args": {"CommandLine": "git status"}},
                    ]},
                    {"type": "GENERIC", "step_index": 4, "status": "DONE", "content": "Tool is running as a background task"},
                    {"type": "GENERIC", "step_index": 5, "status": "DONE", "exit_code": "0", "content": "Command exited with code 0."},
                ]) is True,
            )
            test(
                "Audit R1i: passing structured pytest followed by errored or unstructured failing pytest -> BLOCK",
                _gate("v161_later_err", edit_steps + [
                    {"type": "PLANNER_RESPONSE", "step_index": 3, "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest -q"}}]},
                    {"type": "GENERIC", "step_index": 4, "status": "DONE", "exit_code": "0", "content": "Command exited with code 0."},
                    {"type": "PLANNER_RESPONSE", "step_index": 5, "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest -q"}}]},
                    {"type": "GENERIC", "step_index": 6, "status": "ERROR", "content": "Permission denied"},
                ]) is True
                and _gate("v161_later_mixed_fail", edit_steps + [
                    {"type": "PLANNER_RESPONSE", "step_index": 3, "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest -q"}}]},
                    {"type": "GENERIC", "step_index": 4, "status": "DONE", "exit_code": "0", "content": "Command exited with code 0."},
                    {"type": "PLANNER_RESPONSE", "step_index": 5, "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest -q"}}]},
                    {"type": "GENERIC", "step_index": 6, "status": "DONE", "content": "Command exited with code 1."},
                ]) is True,
            )
            test(
                "Audit R1j: step_exit_code & transcript_has_structured_exit_codes handle '', bool, float, -1, and non-dict toolResult safely",
                step_exit_code({"exit_code": 0}) == 0
                and step_exit_code({"exit_code": "0"}) == 0
                and step_exit_code({"exit_code": -1}) == -1
                and step_exit_code({"exit_code": "-1"}) == -1
                and step_exit_code({"toolResult": {"exit_code": "2"}}) == 2
                and step_exit_code({"exit_code": False}) is None
                and step_exit_code({"exit_code": True}) is None
                and step_exit_code({"exit_code": 0.5}) is None
                and step_exit_code({"exit_code": ""}) is None
                and step_exit_code({"toolResult": "raw-string", "content": "Command exited with code -2."}, structured_transcript=False) == -2
                and transcript_has_structured_exit_codes([{"exit_code": ""}, {"exit_code": False}, {"toolResult": "str"}]) is False
                and transcript_has_structured_exit_codes([{"exit_code": "0"}]) is True,
            )

            # Live-schema v1.6.1 structured fixture replay, parallel order canary & log rotation
            v161_fixture = FIXTURES_DIR / "transcript_sample_v161_structured.jsonl"
            v161_lines = v161_fixture.read_text(encoding="utf-8").splitlines()
            v161_fail = ws / "v161_fixture_fail.jsonl"
            v161_fail.write_text("\n".join(v161_lines[:6]) + "\n", encoding="utf-8")
            v161_steps = [json.loads(ln) for ln in v161_lines if ln.strip()]
            _, blk_v161_fail = _evaluate_edit_to_test_gate(
                {"transcriptPath": str(v161_fail), "conversationId": "v161-fx-fail"},
                ws_root=ws, ack_file=ws / "ack_v161_fail.json",
            )
            _, blk_v161_pass = _evaluate_edit_to_test_gate(
                {"transcriptPath": str(v161_fixture), "conversationId": "v161-fx-pass"},
                ws_root=ws, ack_file=ws / "ack_v161_pass.json",
            )
            fx_err_log = ws / "fx_tool_step_errors.jsonl"
            fx_seen = ws / "fx_tool_errors_seen.json"
            saved_fx = {k: os.environ.get(k) for k in ("K3_TOOL_STEP_ERROR_LOG", "K3_TOOL_ERRORS_SEEN_PATH", "K3_MAX_TOOL_STEP_ERROR_LINES")}
            try:
                os.environ["K3_TOOL_STEP_ERROR_LOG"] = str(fx_err_log)
                os.environ["K3_TOOL_ERRORS_SEEN_PATH"] = str(fx_seen)
                _track_last_tool_step_error({"conversationId": "v161-fx-f07-fail", "transcriptPath": str(v161_fail)})
                _track_last_tool_step_error({"conversationId": "v161-fx-f07-pass", "transcriptPath": str(v161_fixture)})
                fx_logged = [json.loads(ln) for ln in fx_err_log.read_text(encoding="utf-8").splitlines() if ln.strip()] if fx_err_log.exists() else []
                test(
                    "Audit R1k: v1.6.1 structured fixture replay blocks exit-1, allows exit-0, and F-07 ignores trailing read_file",
                    blk_v161_fail is True and blk_v161_pass is False and len(fx_logged) == 1 and fx_logged[0].get("exit_code") == 1,
                    f"blk_fail={blk_v161_fail} blk_pass={blk_v161_pass} fx_logged={fx_logged}",
                )

                rot_log = ws / "rot_tool_step_errors.jsonl"
                rot_seen = ws / "rot_tool_errors_seen.json"
                rot_log.write_text("\n".join(json.dumps({"i": k}) for k in range(12)) + "\n", encoding="utf-8")
                os.environ["K3_TOOL_STEP_ERROR_LOG"] = str(rot_log)
                os.environ["K3_TOOL_ERRORS_SEEN_PATH"] = str(rot_seen)
                os.environ["K3_MAX_TOOL_STEP_ERROR_LINES"] = "10"
                _track_last_tool_step_error({"conversationId": "rot-conv-1", "transcriptPath": str(v161_fail)})
                rot_rows = [json.loads(ln) for ln in rot_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
                test(
                    "Audit R1n: tool_step_errors.jsonl rotates to K3_MAX_TOOL_STEP_ERROR_LINES keeping newest entry",
                    len(rot_rows) == 10 and rot_rows[0].get("i") == 3 and rot_rows[-1].get("conversation_id") == "rot-conv-1",
                    f"count={len(rot_rows)} first={rot_rows[0] if rot_rows else None} last={rot_rows[-1] if rot_rows else None}",
                )
            finally:
                for k, v in saved_fx.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

            fx_checked, fx_viol = verify_parallel_result_order(v161_steps)
            swapped_steps = [
                {"type": "PLANNER_RESPONSE", "step_index": 10, "tool_calls": [
                    {"name": "run_command", "args": {"CommandLine": "pytest -q"}},
                    {"name": "read_file", "args": {"Path": "doc.md"}},
                ]},
                {"type": "GENERIC", "step_index": 11, "status": "DONE", "content": "read_file finished first"},
                {"type": "GENERIC", "step_index": 12, "status": "DONE", "exit_code": 0, "content": "Command exited with code 0."},
            ]
            sw_checked, sw_viol = verify_parallel_result_order(swapped_steps)
            test(
                "Audit R1l: parallel result-ordering canary passes fixture and catches swapped batch",
                fx_checked == 2 and fx_viol == [] and sw_checked == 1 and len(sw_viol) == 1,
                f"fx=({fx_checked}, {fx_viol}) sw=({sw_checked}, {sw_viol})",
            )

            # Recovered transient WinError 10054 suppressed once later healthy tool_router entry exists
            recov_err = ws / "recov_hook_errors.jsonl"
            recov_tr = ws / "recov_router.jsonl"
            t_err = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)).isoformat(timespec="seconds")
            t_ok = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
            recov_err.write_text(
                json.dumps({"ts": t_err, "hook": "tool_router", "error": "ConnectionResetError: [WinError 10054] An existing connection was forcibly closed by the remote host"}) + "\n",
                encoding="utf-8",
            )
            recov_tr.write_text(json.dumps({"ts": t_ok, "status": "below_threshold"}) + "\n", encoding="utf-8")
            orig_el, orig_rl = os.environ.get("K3_HOOK_ERROR_LOG"), os.environ.get("K3_ROUTER_LOG_PATH")
            try:
                os.environ["K3_HOOK_ERROR_LOG"] = str(recov_err)
                os.environ["K3_ROUTER_LOG_PATH"] = str(recov_tr)
                inj_rec = generate_injection({"invocationNum": 0, "workspacePaths": [str(ws)]})
                msg_rec = ((inj_rec.get("injectSteps") or [{}])[0].get("systemMessage") or {}).get("systemMessage", "")
                test("Recovered WinError 10054 suppressed from [K3 HOOK ERROR ALERT]", "[K3 HOOK ERROR ALERT]" not in msg_rec, msg_rec)
            finally:
                if orig_el is None:
                    os.environ.pop("K3_HOOK_ERROR_LOG", None)
                else:
                    os.environ["K3_HOOK_ERROR_LOG"] = orig_el
                if orig_rl is None:
                    os.environ.pop("K3_ROUTER_LOG_PATH", None)
                else:
                    os.environ["K3_ROUTER_LOG_PATH"] = orig_rl

            # _hook_io path guard & distinct .lock file regression
            cwd_guard = ws / "cwd_guard"
            cwd_guard.mkdir(parents=True, exist_ok=True)
            prev_cwd = Path.cwd()
            guard_err = ws / "guard_err.jsonl"
            orig_ge = os.environ.get("K3_HOOK_ERROR_LOG")
            try:
                os.chdir(cwd_guard)
                os.environ["K3_HOOK_ERROR_LOG"] = str(guard_err)
                bad = [merge_heartbeat_fields(t, {"names": ["x"]}) for t in ("tool_name_drift", "canary.ok", "hooks.tool_router", Path("tool_name_drift"), Path(""), "")]
                test("merge_heartbeat_fields rejects dotted/bare/empty paths without CWD files", all(r == {} for r in bad) and list(cwd_guard.iterdir()) == [])
            finally:
                os.chdir(prev_cwd)
                if orig_ge is None:
                    os.environ.pop("K3_HOOK_ERROR_LOG", None)
                else:
                    os.environ["K3_HOOK_ERROR_LOG"] = orig_ge

            lock_dir = ws / "locks"
            lock_dir.mkdir(parents=True, exist_ok=True)
            with heartbeat_lock(lock_dir / "foo.json") as l1:
                pass
            with heartbeat_lock(lock_dir / "foo.txt") as l2:
                pass
            empty_err = False
            try:
                with heartbeat_lock(Path("")):
                    pass
            except ValueError:
                empty_err = True
            test(
                "heartbeat_lock separates foo.json.lock vs foo.txt.lock and rejects Path('')",
                l1 and l2 and (lock_dir / "foo.json.lock").is_file() and (lock_dir / "foo.txt.lock").is_file() and not (lock_dir / "foo.lock").exists() and empty_err,
            )
        finally:
            if orig_hb is None:
                os.environ.pop("K3_HEARTBEAT_PATH", None)
            else:
                os.environ["K3_HEARTBEAT_PATH"] = orig_hb


def test_tool_router_and_telemetry() -> None:
    print("\n=== 3. Testing Hybrid Tool Router, Redirects & BOM Hardening ===")
    tr = _load_tool_router()
    tr._BM25_CACHE.clear()

    meta = {
        f"mcp:s{i}.t{i}::main": {
            "kind": "mcp",
            "server": f"s{i}",
            "name": f"s{i}.t{i}",
            "purpose": "obsidian vault graph export" if i == 0 else f"generic helper {i}",
            "text": "obsidian vault graph export" if i == 0 else f"generic helper {i}",
            "call": "call_mcp_tool {}",
        }
        for i in range(22)
    }
    keys = list(meta)
    mat = np.zeros((22, 4), dtype=np.float32)
    mat[:, 0] = 1.0
    q_above = np.array([tr.BM25_DENSE_GATE + 0.03, 0.0, 0.0, 0.0], dtype=np.float32)
    q_below = np.array([max(0.10, tr.BM25_DENSE_GATE - 0.12), 0.0, 0.0, 0.0], dtype=np.float32)
    sc_above = tr.score_cards("export obsidian graph", q_above, keys, meta, mat)
    sc_below = tr.score_cards("export obsidian graph", q_below, keys, meta, mat)
    sc_sub = tr.score_cards("You are the auditor. export obsidian graph", q_above, keys, meta, mat)
    test("BM25 boost fires above BM25_DENSE_GATE", float(sc_above[0]) > float(sc_above[1]) + 0.01)
    test("BM25 boost gated out below BM25_DENSE_GATE", abs(float(sc_below[0]) - float(q_below[0])) < 1e-5)
    test("BM25 boost suppressed on subagent prompts", abs(float(sc_sub[0]) - float(sc_sub[1])) < 1e-5)

    with tempfile.TemporaryDirectory() as tmp:
        orig_log, orig_embed, orig_router = tr._get_log_path, tr.embed, tr.ROUTER_FILE
        try:
            sub_log = Path(tmp) / "router.jsonl"
            tr._get_log_path = lambda: sub_log
            tr.embed = lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("embed skipped on subagent"))
            out_sub = tr.run({"invocationNum": 0, "conversationId": "sub", "rootConversationId": "root", "lastUserInput": ""})
            rec = json.loads(sub_log.read_text(encoding="utf-8").splitlines()[-1])
            test("O(1) subagent short-circuit logs no_prompt:subagent_skip", out_sub == {"injectSteps": []} and rec.get("status") == "no_prompt:subagent_skip")

            fake_vec = [3.0] + [0.0] * (tr.DIM - 1)
            fake_resp = mock.MagicMock()
            fake_resp.__enter__.return_value = fake_resp
            fake_resp.read.return_value = json.dumps({"data": [{"embedding": fake_vec}]}).encode("utf-8")
            with mock.patch.object(tr.urllib.request, "urlopen", return_value=fake_resp) as m_open:
                tr.embed = orig_embed
                vec = tr.embed("hello world")
                sent_req = m_open.call_args.args[0]
                sent = json.loads(sent_req.data.decode("utf-8"))
            test(
                "Loopback embed() normalizes 768d vector and sends Connection: close",
                sent.get("input") == "task: search result | query: hello world"
                and sent_req.get_header("Connection") == "close"
                and abs(float(np.linalg.norm(vec)) - 1.0) < 1e-4,
            )

            redir = evaluate_redirect({"toolCall": {"name": "run_command", "args": {"CommandLine": "Get-NetTCPConnection -LocalPort 8080"}}}, log_file=Path(tmp) / "redir.jsonl")
            test("mcp_redirect suggests ops_check_ports on Get-NetTCPConnection", redir.get("decision") == "allow" and "ops_check_ports" in redir.get("reason", ""))
            sk = evaluate_skill_open({"toolCall": {"name": "read_file", "args": {"Path": "skills/pitfall-log/SKILL.md"}}}, log_file=Path(tmp) / "skills.jsonl")
            test("skill_open_logger allows SKILL.md read", sk == {"decision": "allow"})

            sk_meta = {
                f"mcp:m{idx}.t{idx}::main": {
                    "kind": "mcp", "server": f"m{idx}", "name": f"m{idx}.t{idx}",
                    "purpose": f"helper {idx}", "text": f"helper {idx}", "call": "call_mcp_tool {}",
                }
                for idx in range(20)
            }
            sk_meta["skill:why::main"] = {
                "kind": "skill", "name": "why", "server": "",
                "purpose": "Investigate code intent", "text": "why git blame intent",
                "call": ".agent/skills/_archived/why/SKILL.md", "archived": True,
            }
            sk_meta["skill:plan-writing::main"] = {
                "kind": "skill", "name": "plan-writing", "server": "",
                "purpose": "Implementation plan", "text": "implementation plan",
                "call": ".agent/skills/plan-writing/SKILL.md", "archived": False,
            }
            sk_meta["skill:postgresql::main"] = {
                "kind": "skill", "name": "postgresql", "server": "",
                "purpose": "PostgreSQL schemas and RLS", "text": "postgresql rls row level security gin index",
                "call": ".agent/skills/_archived/postgresql/SKILL.md", "archived": True,
            }
            sk_keys = list(sk_meta)
            zero_mat = np.zeros((len(sk_keys), tr.DIM), dtype=np.float32)
            q_zero = np.zeros(tr.DIM, dtype=np.float32)
            why_idx = sk_keys.index("skill:why::main")
            sc_url = tr.score_cards(
                "https://example.com/posts/why_loading_90_skills/",
                q_zero, sk_keys, sk_meta, zero_mat,
            )
            test("URL /why_ slug does NOT boost skill:why", float(sc_url[why_idx]) < tr.SKILL_FLOOR)
            sc_slash = tr.score_cards("/why did this build fail", q_zero, sk_keys, sk_meta, zero_mat)
            test("Explicit /why slash boosts skill:why >= 0.95", float(sc_slash[why_idx]) >= 0.949)

            eq_scores = np.zeros(len(sk_keys), dtype=np.float32)
            eq_scores[sk_keys.index("skill:plan-writing::main")] = 0.89
            eq_scores[sk_keys.index("skill:postgresql::main")] = 0.88
            eq_picks = tr.select(sk_keys, sk_meta, eq_scores)
            rendered = tr.render(eq_picks, sk_meta)
            test("Active and archived skills compete equally and [archived] tag renders cleanly",
                 "postgresql [archived]" in rendered and "plan-writing [archived]" not in rendered)

            with mock.patch.object(tr.urllib.request, "urlopen", side_effect=[ConnectionResetError("reset"), fake_resp]) as m_ret:
                with mock.patch.object(tr.time, "sleep"):
                    q_retried = tr.embed("retry test")
            test("Loopback embed() retries once on ConnectionResetError", m_ret.call_count == 2 and abs(float(np.linalg.norm(q_retried)) - 1.0) < 1e-4)

            fb_pkl = Path(tmp) / "fallback_router.pkl"
            with fb_pkl.open("wb") as fh:
                pickle.dump({"keys": sk_keys, "meta": sk_meta, "matrix": zero_mat}, fh)
            tr.ROUTER_FILE = fb_pkl
            with mock.patch.object(tr.urllib.request, "urlopen", side_effect=ConnectionResetError("down")):
                with mock.patch.object(tr.time, "sleep"):
                    fb_out = tr.run({
                        "invocationNum": 0, "conversationId": "c-fb", "rootConversationId": "c-fb",
                        "lastUserInput": "Write a postgresql row level security policy with GIN indexes",
                    })
            fb_rec = json.loads(sub_log.read_text(encoding="utf-8").splitlines()[-1])
            test("Loopback embed failure degrades to bm25_only and routes postgresql [archived]",
                 fb_rec.get("status") == "degraded:bm25_only"
                 and "postgresql [archived]" in fb_out["injectSteps"][0]["systemMessage"]["systemMessage"])
        finally:
            tr._get_log_path, tr.embed, tr.ROUTER_FILE = orig_log, orig_embed, orig_router

    test("parse_hook_stdin tolerates BOM and empty input", parse_hook_stdin(b"\xef\xbb\xbf{\"ok\": 1}") == {"ok": 1} and parse_hook_stdin("\ufeff  ") == {})


def test_plugin_topology() -> None:
    print("\n=== 4. Testing Plugin 1.1.0 Manifest & hooks.json Topology ===")
    plugin = json.loads((PLUGIN_ROOT / "plugin.json").read_text(encoding="utf-8"))
    hooks = json.loads((PLUGIN_ROOT / "hooks.json").read_text(encoding="utf-8"))
    test("plugin.json carries name, version, author", bool(plugin.get("name") and plugin.get("version") and plugin.get("author")))
    valid_events = {"PreToolUse", "PostToolUse", "PreInvocation", "PostInvocation", "SessionStart", "Stop"}
    bad_scripts: list[str] = []
    for hook_name, spec in hooks.items():
        if hook_name in valid_events or not isinstance(spec, dict):
            bad_scripts.append(f"invalid-top-level:{hook_name}")
            continue
        for evt, blocks in spec.items():
            if evt not in valid_events:
                bad_scripts.append(f"unknown-event:{evt}")
            for b in blocks:
                for h in b.get("hooks", []):
                    cmd = h.get("command", "")
                    m = re.search(r"(scripts/[A-Za-z0-9_.-]+\.py)", cmd)
                    if not m or not (PLUGIN_ROOT / m.group(1)).is_file():
                        bad_scripts.append(f"missing-script:{cmd}")
    test("hooks.json uses valid events and all scripts exist", bad_scripts == [], str(bad_scripts))


def main() -> int:
    is_canary = "--canary" in sys.argv
    test_protojson_contracts(is_canary)
    test_sgl_and_secrets(is_canary)
    test_memory_completion_and_stop(is_canary)
    if not is_canary:
        test_tool_router_and_telemetry()
    test_plugin_topology()

    mode = "FAST CANARY (--canary)" if is_canary else "FULL SUITE"
    print(f"\n{'=' * 50}\nMODE: {mode} | TOTAL RESULTS: {passed} passed, {failed} failed out of {passed + failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
