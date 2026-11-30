# Changelog

## 0.1.0 (unreleased)

First version.

- Stdio MCP server for read-only MySQL access, wrapping `@bytebase/dbhub` pinned at 2.1.0.
- Fixed guardrails, not configurable: read-only `execute_sql`, 500-row limit, 30 s query timeout, 15 s connection timeout, pool of 2, lazy connection, only the `execute_sql` and `search_objects` tools.
- Configuration from `DB_TYPE` (default `mysql`; `postgres` reserved and rejected), `DB_HOST`, `DB_PORT` (default 3306), `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_SSLMODE` (`verify-full` default, `disable`; `require` is refused), `DB_SSL_CA`, `DB_MCP_LOG_LEVEL` and `DB_MCP_GRANT_CHECK`, validated at startup with readable errors that never contain the password.
- Refuses loopback, private, link-local, CGNAT, cloud-metadata and reserved hosts, checking every resolved address; always connects to a checked address (first IPv4, else IPv6), so DNS rebinding cannot redirect the connection: the privilege check dials the address directly, and DBHub, which gets the name for certificate verification, runs with a preloaded DNS pin (`dist/dns-pin.js`) under which only the database name resolves, and only to that address.
- TLS certificate verification by default (owner decision: the certificate must be verified): `DB_SSLMODE=verify-full` makes both the privilege check and DBHub verify the server certificate against Node's bundled CAs plus the optional `DB_SSL_CA` (PEM text or file path, for provider CAs such as AWS RDS or Alibaba Cloud RDS) and against the `DB_HOST` name. `require` (encrypted without verification) is a configuration error; an IP-address `DB_HOST` needs `DB_SSLMODE=disable`.
- Stdio JSON-RPC proxy in front of DBHub: `tools/call` requests containing any SQL comment introducer (`#`, `--`, `/*`, which includes `/*!`, `/*M!` executable comments and `/*+` hints), anywhere including string literals, are rejected with a `COMMENTS_NOT_ALLOWED` tool error. DBHub's MySQL tokenizer does not recognise `#` comments, which let a batch hide `COMMIT; SET SESSION TRANSACTION READ WRITE; DELETE ...` from the classifier and bypass the 500-row limit (R2 review).
- Startup privilege check: db-mcp runs `SHOW GRANTS` (which, unlike `SHOW GRANTS FOR CURRENT_USER()`, also lists MariaDB `TO PUBLIC` grants and MySQL mandatory roles) and reads `@@global.mandatory_roles` over the pinned connection before starting DBHub, and accepts only `SELECT`, `SHOW VIEW`, `SHOW DATABASES` and `USAGE`, whether held directly or granted to `PUBLIC`. `DB_MCP_GRANT_CHECK=warn` (default, by owner decision: accounts that are not read-only may connect, the tool only offers reads) starts on a write-capable or unverifiable account (role grants, a non-empty server-wide `mandatory_roles`, unparseable output, connection failure) and logs a warning once; `refuse` (opt-in) exits with code 2 instead. With a write-capable account write protection rests only on DBHub's classifier, its read-only transaction and the comment ban, which are best effort; a read-only account is still strongly recommended.
- Generated DBHub config in a private temp dir (0700 / 0600) with no credentials in it; removed on exit and on signals. DBHub runs with a minimal environment and an empty working directory.
- DBHub's stderr is redacted (password and DSN credentials).
- Readable error on Node.js older than 22.5.
- DBHub security review in SECURITY.md.
- Not included: local query log, PostgreSQL (see SECURITY.md follow-ups).
