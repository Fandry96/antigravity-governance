# Antigravity Governance — Portable Rules

When the `antigravity-governance` plugin is active:

1. **Protected governance locks**: Never modify `*/SOUL-LOCK.md` without explicit human authorization.
2. **Trash, never permanently delete**: Prefer moving deprecated files to `_Trash_Review/` rather than permanent deletion.
3. **Batch limit**: Avoid mutating more than 10 files in a single tool call without user confirmation.
4. **No shallow recursive delete on workspace roots**: Recursive deletion commands targeting paths fewer than 3 levels deep from the workspace root require confirmation.
5. **Read before rewrite**: Always read existing files before modifying them.
6. **Backup before bulk mutate**: Create a snapshot before modifying more than 5 files in one session.
