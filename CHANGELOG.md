# Changelog

## 0.1.0 (unreleased)

First version.

- Stdio MCP server for read-only MySQL access, wrapping `@bytebase/dbhub` pinned at 2.1.0.
- Fixed guardrails, not configurable: read-only `execute_sql`, 500-row limit, 30 s query timeout, 15 s connection timeout, pool of 2, lazy connection, only the `execute_sql` and `search_objects` tools.
- Configuration from `DB_TYPE` (default `mysql`; `postgres` reserved and rejected), `DB_HOST`, `DB_PORT` (default 3306), `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_SSLMODE` (`require` default, `disable`; `verify-full` is refused in this version) and `DB_MCP_LOG_LEVEL`, validated at startup with readable errors that never contain the password.
- Refuses loopback, private, link-local, CGNAT, cloud-metadata and reserved hosts, checking every resolved address; always connects to a checked address (first IPv4, else IPv6), never by name, so DNS rebinding cannot redirect the connection.
- Stdio JSON-RPC proxy in front of DBHub: `tools/call` requests containing MySQL executable comments (`/*!`, `/*M!`) or optimizer hints (`/*+`) are rejected with a tool error, because they bypassed DBHub's 500-row limit.
- Generated DBHub config in a private temp dir (0700 / 0600) with no credentials in it; removed on exit and on signals. DBHub runs with a minimal environment and an empty working directory.
- DBHub's stderr is redacted (password and DSN credentials).
- Readable error on Node.js older than 22.5.
- DBHub security review in SECURITY.md.
- Not included: account privilege self-check, local query log, PostgreSQL (see SECURITY.md follow-ups).
