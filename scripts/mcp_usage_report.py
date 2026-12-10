#!/usr/bin/env python3
"""
K3 MCP Usage, Skill-Open Telemetry & Tool-Router Conversion Report

Scans conversation transcripts under ~/.gemini/antigravity/brain/*/.system_generated/logs/
and correlates them with:
  - .agents/logs/skill_opens.jsonl (live PreToolUse view_file telemetry)
  - .agents/logs/tool_router.jsonl (PreInvocation router suggestions)
  - .agents/logs/mcp_redirect.jsonl (PreToolUse run_command soft redirects)

Measures:
  1. Per-conversation MCP usage rate (call_mcp_tool or native mcp_*) and top servers/tools.
  2. Per-conversation Skill open rate (view_file on */SKILL.md backfilled from transcripts + skill_opens.jsonl)
     and top opened skills.
  3. Tool-Router conversion rate:
     - MCP: suggested -> called
     - Skill: suggested -> opened
  4. Soft Redirect telemetry from mcp_redirect.jsonl.

Usage:
  python .agents/scripts/mcp_usage_report.py [--limit 500] [--since YYYY-MM-DD]
"""

from __future__ import annotations

import argparse
import datetime
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

REPO_ROOT = Path(__file__).resolve().parents[2]
BRAIN_ROOT = Path.home() / ".gemini" / "antigravity" / "brain"
ROUTER_LOG = REPO_ROOT / ".agents" / "logs" / "tool_router.jsonl"
SKILL_LOG = REPO_ROOT / ".agents" / "logs" / "skill_opens.jsonl"
REDIRECT_LOG = REPO_ROOT / ".agents" / "logs" / "mcp_redirect.jsonl"


def _extract_skill_from_path(raw_path: str) -> str | None:
    if not raw_path or not isinstance(raw_path, str):
        return None
    norm = raw_path.strip().strip("\"'").replace("\\", "/")
    if not norm.lower().endswith("/skill.md") and norm.lower() != "skill.md":
        return None
    parts = [p for p in norm.split("/") if p]
    if len(parts) >= 2:
        parent = parts[-2]
        if parent.lower() == "skills" and len(parts) >= 3:
            return parts[-3].replace("_", "-")
        return parent.replace("_", "-")
    return "unknown"


def _parse_transcript_activity(transcript: Path) -> tuple[list[tuple[str, str]], list[str]]:
    """Return (mcp_calls, skill_opens) recorded in a conversation transcript."""
    mcp_calls: list[tuple[str, str]] = []
    skill_opens: list[str] = []
    try:
        text = transcript.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return mcp_calls, skill_opens

    has_mcp = "call_mcp_tool" in text or '"mcp_' in text
    has_skill = ("view_file" in text or "read_file" in text) and ("skill.md" in text.lower())
    if not has_mcp and not has_skill:
        return mcp_calls, skill_opens

    for line in text.splitlines():
        line_low = line.lower()
        if "call_mcp_tool" not in line and '"mcp_' not in line and "skill.md" not in line_low:
            continue
        try:
            step = json.loads(line)
        except json.JSONDecodeError:
            continue
        for tc in step.get("tool_calls") or []:
            name = tc.get("name") or tc.get("tool_name") or ""
            args = tc.get("arguments") or tc.get("args") or {}
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except Exception:
                    args = {}
            if not isinstance(args, dict):
                args = {}

            if name == "call_mcp_tool":
                srv = str(args.get("ServerName") or "unknown").strip("\"'")
                tool = str(args.get("ToolName") or "unknown").strip("\"'")
                mcp_calls.append((srv, tool))
            elif name.startswith("mcp_"):
                parts = name[4:].split("_", 1)
                srv = parts[0].strip("\"'")
                tool = (parts[1] if len(parts) > 1 else name).strip("\"'")
                mcp_calls.append((srv, tool))
            elif name in ("view_file", "read_file"):
                target = str(args.get("AbsolutePath") or args.get("TargetFile") or args.get("Path") or args.get("path") or "")
                sk = _extract_skill_from_path(target)
                if sk:
                    skill_opens.append(sk)

    return mcp_calls, skill_opens


def _parse_iso_ts(raw_ts: str) -> datetime.datetime | None:
    try:
        return datetime.datetime.fromisoformat(str(raw_ts).replace("Z", "+00:00")).replace(tzinfo=None)
    except Exception:
        return None


def _load_skill_open_log(since_dt: datetime.datetime | None) -> dict[str, list[str]]:
    """Map conversation_id -> list of skill names from .agents/logs/skill_opens.jsonl."""
    by_conv: dict[str, list[str]] = defaultdict(list)
    if not SKILL_LOG.is_file():
        return by_conv
    for raw in SKILL_LOG.read_text(encoding="utf-8", errors="replace").splitlines():
        if not raw.strip():
            continue
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if since_dt is not None and rec.get("ts"):
            ts = _parse_iso_ts(str(rec["ts"]))
            if ts and ts < since_dt:
                continue
        conv = str(rec.get("conversation_id") or rec.get("conv") or "")
        sk = str(rec.get("skill") or "").strip().replace("_", "-")
        if sk:
            by_conv[conv].append(sk)
    return by_conv


def _load_router_events(since_dt: datetime.datetime | None) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    """Return (mcp_by_conv, skill_by_conv) from .agents/logs/tool_router.jsonl."""
    mcp_by_conv: dict[str, set[str]] = defaultdict(set)
    skill_by_conv: dict[str, set[str]] = defaultdict(set)
    if not ROUTER_LOG.is_file():
        return mcp_by_conv, skill_by_conv
    for raw in ROUTER_LOG.read_text(encoding="utf-8", errors="replace").splitlines():
        if not raw.strip():
            continue
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if since_dt is not None and rec.get("ts"):
            ts = _parse_iso_ts(str(rec["ts"]))
            if ts and ts < since_dt:
                continue
        conv = str(rec.get("conv") or "")
        for item in rec.get("suggested") or []:
            key = item[0] if isinstance(item, list) and item else ""
            if key.startswith("mcp:"):
                name = key.split(":", 1)[1].split("::", 1)[0]
                mcp_by_conv[conv].add(name)
            elif key.startswith("skill:"):
                name = key.split(":", 1)[1].split("::", 1)[0].replace("_", "-")
                skill_by_conv[conv].add(name)
    return mcp_by_conv, skill_by_conv


def _load_redirect_events(since_dt: datetime.datetime | None) -> list[dict]:
    """Load redirect hit records from .agents/logs/mcp_redirect.jsonl."""
    events: list[dict] = []
    if not REDIRECT_LOG.is_file():
        return events
    for raw in REDIRECT_LOG.read_text(encoding="utf-8", errors="replace").splitlines():
        if not raw.strip():
            continue
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if since_dt is not None and rec.get("ts"):
            ts = _parse_iso_ts(str(rec["ts"]))
            if ts and ts < since_dt:
                continue
        events.append(rec)
    return events


def main() -> int:
    ap = argparse.ArgumentParser(description="Report K3 MCP usage, Skill opens, and Tool-Router conversion")
    ap.add_argument("--limit", type=int, default=500, help="Max recent conversations to scan (default: 500)")
    ap.add_argument("--since", type=str, default=None, help="Only include conversations/events on/after YYYY-MM-DD")
    args = ap.parse_args()

    since_dt = datetime.datetime.fromisoformat(args.since) if args.since else None
    if not BRAIN_ROOT.is_dir():
        print(f"Brain directory not found: {BRAIN_ROOT}")
        return 1

    transcripts: list[tuple[str, Path, float]] = []
    for cdir in BRAIN_ROOT.iterdir():
        try:
            if not cdir.is_dir():
                continue
            logs = cdir / ".system_generated" / "logs"
            tpath = logs / "transcript.jsonl"
            if not tpath.is_file():
                tpath = logs / "transcript_full.jsonl"
            if not tpath.is_file():
                continue
            mtime = tpath.stat().st_mtime
        except OSError:
            continue
        if since_dt is not None and datetime.datetime.fromtimestamp(mtime) < since_dt:
            continue
        transcripts.append((cdir.name, tpath, mtime))

    transcripts.sort(key=lambda x: x[2], reverse=True)
    transcripts = transcripts[: args.limit]

    skill_log_by_conv = _load_skill_open_log(since_dt)

    total_convs = len(transcripts)
    convs_with_mcp = 0
    convs_with_skill = 0
    server_counts: Counter[str] = Counter()
    tool_counts: Counter[str] = Counter()
    skill_counts: Counter[str] = Counter()
    conv_calls: dict[str, set[str]] = {}
    conv_skills: dict[str, set[str]] = {}

    for cid, tpath, _ in transcripts:
        calls, t_skills = _parse_transcript_activity(tpath)
        conv_calls[cid] = {f"{s}.{t}" for s, t in calls}
        if calls:
            convs_with_mcp += 1
            for s, t in calls:
                server_counts[s] += 1
                tool_counts[f"{s}.{t}"] += 1

        # Merge transcript skill opens with skill_opens.jsonl for this conversation
        combined_skills = list(t_skills)
        for logged_sk in skill_log_by_conv.get(cid, []):
            if logged_sk not in combined_skills:
                combined_skills.append(logged_sk)
        conv_skills[cid] = set(combined_skills)
        if combined_skills:
            convs_with_skill += 1
            for sk in combined_skills:
                skill_counts[sk] += 1

    mcp_pct = (100.0 * convs_with_mcp / total_convs) if total_convs else 0.0
    skill_pct = (100.0 * convs_with_skill / total_convs) if total_convs else 0.0

    print("=== K3 MCP & Skill Telemetry Report ===")
    if args.since:
        print(f"Filter            : --since {args.since}")
    print(f"Conversations     : {total_convs} scanned")
    print(f"MCP Usage Rate    : {convs_with_mcp} / {total_convs} ({mcp_pct:.1f}%) with >= 1 MCP call ({sum(server_counts.values())} total calls)")
    print(f"Skill Open Rate   : {convs_with_skill} / {total_convs} ({skill_pct:.1f}%) with >= 1 SKILL.md open ({sum(skill_counts.values())} total opens)")

    if server_counts:
        print("\n--- Calls by MCP Server ---")
        for srv, cnt in server_counts.most_common():
            print(f"  {srv:<30} {cnt:>5}")

    if tool_counts:
        print("\n--- Top 15 MCP Tools ---")
        for tl, cnt in tool_counts.most_common(15):
            print(f"  {tl:<45} {cnt:>5}")

    if skill_counts:
        print("\n--- Top 15 Opened Skills (SKILL.md) ---")
        for sk, cnt in skill_counts.most_common(15):
            print(f"  {sk:<45} {cnt:>5}")

    mcp_router, skill_router = _load_router_events(since_dt)
    print("\n--- Tool-Router Conversion ---")
    if mcp_router or skill_router:
        suggested_mcp_convs = [c for c in mcp_router if c in conv_calls and mcp_router[c]]
        converted_mcp = [
            c for c in suggested_mcp_convs
            if (mcp_router[c] & conv_calls[c])
            or ({x.split(".", 1)[0] for x in mcp_router[c]} & {x.split(".", 1)[0] for x in conv_calls[c]})
        ]
        mcp_conv_rate = (100.0 * len(converted_mcp) / len(suggested_mcp_convs)) if suggested_mcp_convs else 0.0
        print(f"  MCP suggested -> called   : {len(converted_mcp)} / {len(suggested_mcp_convs)} ({mcp_conv_rate:.1f}%)")

        suggested_skill_convs = [c for c in skill_router if c in conv_skills and skill_router[c]]
        converted_skill = [
            c for c in suggested_skill_convs
            if skill_router[c] & conv_skills[c]
        ]
        skill_conv_rate = (100.0 * len(converted_skill) / len(suggested_skill_convs)) if suggested_skill_convs else 0.0
        print(f"  Skill suggested -> opened : {len(converted_skill)} / {len(suggested_skill_convs)} ({skill_conv_rate:.1f}%)")
    else:
        print("  No router suggestion events recorded in tool_router.jsonl for this window.")

    redirect_events = _load_redirect_events(since_dt)
    print("\n--- PreToolUse Soft Redirects (mcp_redirect.jsonl) ---")
    if redirect_events:
        redir_counts = Counter(str(r.get("suggested_tool") or "unknown") for r in redirect_events)
        redir_convs = {str(r.get("conv") or "") for r in redirect_events if r.get("conv")}
        converted_redir = [
            c for c in redir_convs
            if c in conv_calls and any(
                (r.get("suggested_tool") in conv_calls[c])
                or (str(r.get("suggested_tool") or "").split(".", 1)[0] in {x.split(".", 1)[0] for x in conv_calls[c]})
                for r in redirect_events if r.get("conv") == c
            )
        ]
        print(f"  Total shell-to-MCP redirect hints : {len(redirect_events)}")
        if redir_convs:
            r_rate = 100.0 * len(converted_redir) / len(redir_convs)
            print(f"  Redirected convs calling MCP      : {len(converted_redir)} / {len(redir_convs)} ({r_rate:.1f}%)")
        for tl, cnt in redir_counts.most_common(10):
            print(f"    {tl:<43} {cnt:>5}")
    else:
        print("  No shell-to-MCP redirect events recorded yet.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
