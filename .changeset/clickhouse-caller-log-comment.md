---
"restricted-sql-mcp": minor
---

Add `--require-caller-identity` to verify the signed tunnel identity on every request outside replica mode, log tool calls with the caller, and tag ClickHouse queries with the caller in `log_comment` so `system.query_log` attributes queries made through one shared login.
