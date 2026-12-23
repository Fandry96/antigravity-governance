# Governance Quick Reference

- All PreToolUse gates must exit 0 and return `{"decision": "allow" | "deny" | "ask" | "force_ask"}`.
- `PostToolUse` supports string `overwriteResult` to redact secrets before reaching the model.
- `PreInvocation` `secret_gate` returns `terminationBehavior: "terminate"` on high-confidence secret matches.
- Supported lifecycle events: `PreToolUse`, `PostToolUse`.
