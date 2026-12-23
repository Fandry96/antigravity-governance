#!/usr/bin/env python3
"""
inject_pitfalls.py — Pitfall Log Utility

Reads a project's pitfalls.md and formats it for system prompt injection.
Can also append new entries programmatically.

Usage:
    # Read and format pitfalls for injection
    python inject_pitfalls.py read <project_root>

    # Append a new pitfall entry
    python inject_pitfalls.py append <project_root> \
        --tool "Gemini Batch API" \
        --error "SAFETY_BLOCK" \
        --cause "Explicit content triggers filters" \
        --fix "Merge system instruction into user content" \
        --context "batch_pipeline.py, gemini-4-argon" \
        --source "conversation-id-here"
"""

import argparse
import contextlib
import io
import os
import re
import sys
from datetime import datetime
from pathlib import Path

try:
    _SCRIPTS_DIR = Path(__file__).resolve().parents[3] / "scripts"
    if _SCRIPTS_DIR.is_dir() and str(_SCRIPTS_DIR) not in sys.path:
        sys.path.insert(0, str(_SCRIPTS_DIR))
    from _hook_io import heartbeat_lock
except Exception:
    @contextlib.contextmanager
    def heartbeat_lock(hb_path: Path | str, max_retries: int = 60, retry_delay: float = 0.004):
        yield True

PITFALLS_FILENAME = "pitfalls.md"
PITFALLS_DIR = ".agents"
MAX_ENTRIES = 50

HEADER = """# Pitfall Log
> Auto-accumulated failure lessons. Read on session start. Append on repeat failure.
> Pattern: 踩坑经验 (pit-stepping experience)

---
"""


def get_pitfalls_path(project_root: str) -> Path:
    """Resolve the pitfalls.md path for a given project root."""
    return Path(project_root) / PITFALLS_DIR / PITFALLS_FILENAME


def read_pitfalls(project_root: str) -> str | None:
    """Read pitfalls.md and return its contents, or None if not found."""
    path = get_pitfalls_path(project_root)
    if not path.exists():
        return None
    return path.read_text(encoding="utf-8")


def format_for_injection(content: str) -> str:
    """Format pitfalls content for system prompt injection."""
    if not content or content.strip() == HEADER.strip():
        return ""

    lines = content.strip().split("\n")
    # Count entries (lines starting with ###)
    entry_count = sum(1 for line in lines if line.startswith("### "))

    return (
        f"<pitfall_context count=\"{entry_count}\">\n"
        f"{content.strip()}\n"
        f"</pitfall_context>"
    )


def count_entries(content: str) -> int:
    """Count the number of pitfall entries in the file (including line 1)."""
    return len(re.findall(r"(?m)^###\s+\[", content))


def append_entry(
    project_root: str,
    tool: str,
    error: str,
    cause: str,
    fix: str,
    context: str = "",
    source: str = "",
) -> str:
    """Append a new pitfall entry. Returns the path written to."""
    path = get_pitfalls_path(project_root)

    # Ensure directory exists
    path.parent.mkdir(parents=True, exist_ok=True)

    # Append atomically under advisory lock
    with heartbeat_lock(path):
        # Create file with header if it doesn't exist
        if not path.exists():
            path.write_text(HEADER, encoding="utf-8")

        content = path.read_text(encoding="utf-8")

        # Check entry count — distill if over MAX_ENTRIES
        if count_entries(content) >= MAX_ENTRIES:
            print(
                f"[pitfall-log] WARNING: {path} has {MAX_ENTRIES}+ entries. "
                f"Manual distillation recommended.",
                file=sys.stderr,
            )

        # Format the new entry
        date = datetime.now().strftime("%Y-%m-%d")
        entry = f"\n### [{date}] {tool} — {error}\n"
        entry += f"- **Root Cause**: {cause}\n"
        entry += f"- **Fix**: {fix}\n"
        if context:
            entry += f"- **Context**: {context}\n"
        if source:
            entry += f"- **Source**: conversation {source}\n"

        with open(path, "a", encoding="utf-8", newline="\n") as f:
            f.write(entry)

    return str(path)


def main():
    if sys.platform == "win32" and hasattr(sys.stdout, "buffer"):
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(
        description="Pitfall Log — Self-accumulating failure memory"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Read command
    read_parser = subparsers.add_parser("read", help="Read and format pitfalls")
    read_parser.add_argument("project_root", help="Project root directory")

    # Append command
    append_parser = subparsers.add_parser("append", help="Append a new pitfall entry")
    append_parser.add_argument("project_root", help="Project root directory")
    append_parser.add_argument("--tool", required=True, help="Tool or API name")
    append_parser.add_argument("--error", required=True, help="Error type")
    append_parser.add_argument("--cause", required=True, help="Root cause")
    append_parser.add_argument("--fix", required=True, help="Fix applied")
    append_parser.add_argument("--context", default="", help="Additional context")
    append_parser.add_argument("--source", default="", help="Conversation ID")

    args = parser.parse_args()

    if args.command == "read":
        content = read_pitfalls(args.project_root)
        if content is None:
            print("[pitfall-log] No pitfalls.md found.", file=sys.stderr)
            sys.exit(0)
        formatted = format_for_injection(content)
        if formatted:
            print(formatted)
        else:
            print("[pitfall-log] Pitfalls file exists but is empty.", file=sys.stderr)

    elif args.command == "append":
        path = append_entry(
            args.project_root,
            tool=args.tool,
            error=args.error,
            cause=args.cause,
            fix=args.fix,
            context=args.context,
            source=args.source,
        )
        print(f"[pitfall-log] Entry appended to {path}")


if __name__ == "__main__":
    main()
