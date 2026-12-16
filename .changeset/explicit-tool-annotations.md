---
"restricted-sql-mcp": patch
---

Advertise explicit MCP tool annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, and `openWorldHint`) on every registered tool so read-only tools satisfy `readOnlyHint: true` and `destructiveHint: false` instead of omitting `destructiveHint` (which defaults to `true` in MCP), and transaction write tools declare accurate non-null annotations.
