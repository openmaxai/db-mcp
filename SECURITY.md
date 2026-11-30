# Security

## Reporting a vulnerability

Please report security problems privately to the OpenMax team rather than in a public issue.

## Threat model in one paragraph

db-mcp runs on the machine where an AI agent runs, as a local stdio MCP server, and connects from there to a customer's MySQL database with credentials the customer entered in a connection form. The agent (and anything that can steer it, such as prompt injection inside query results) can call `execute_sql` with arbitrary SQL. **The permission boundary is the customer's read-only database account.** db-mcp and DBHub add a second line of defence (read-only enforcement, row and time limits, host restrictions) so that a mistake or a manipulated agent cannot easily write to the database, overload it, or reach addresses inside the agent's own network.

## What db-mcp itself enforces

| Control | How |
|---|---|
| Fixed guardrails | `readonly = true`, `max_rows = 500`, `query_timeout = 30`, `connection_timeout = 15`, `pool_max_connections = 2`, `lazy = true`, and only the `execute_sql` and `search_objects` tools. Written into a generated TOML; no env var or argument can change them. |
| Pinned DBHub | `@bytebase/dbhub` at an exact version, locked in `package-lock.json`. `mysql2` (only an *optional* dependency of DBHub) is a pinned direct dependency so it is always installed. |
| No credentials on disk | The TOML (mode 0600, in a `mkdtemp` directory with mode 0700) references `${DB_USER}`, `${DB_NAME}`, `${DB_PASSWORD}`; DBHub resolves them from its environment. DBHub's interpolation is single-pass, so a literal `${...}` inside a password or user name is not expanded. The directory is deleted when DBHub exits (including when the MCP client closes stdin) and on SIGINT / SIGTERM / SIGHUP. After a SIGKILL it stays behind, but it holds no credentials. |
| Minimal child environment | DBHub gets only `PATH`, `HOME`, temp-dir, locale / TZ and CA-bundle variables, plus the three values above. DBHub reads `DSN`, `DB_*`, `TRANSPORT`, `PORT`, `DBHUB_*`, `READONLY`, `MAX_ROWS`, `SSH_*` from its environment; none of these, nor `NODE_OPTIONS` or platform API keys, reach it. |
| No `.env` pick-up | DBHub calls `dotenv` on `<cwd>/.env` even with `--config`. Its working directory is the empty private temp dir, so an `.env` in the agent's working directory (which may hold platform secrets) is never read. |
| Public hosts only | `DB_HOST` and every resolved address must be public: loopback, RFC 1918, ULA, link-local, CGNAT, cloud metadata (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`, `metadata*`), multicast / reserved ranges, IPv4 embedded in IPv6 (mapped, NAT64, 6to4) and `.local` / `.internal` / `localhost` names are refused. Unresolvable hosts are refused (fail closed). |
| No DNS rebinding window | For `sslmode` `disable` / `require`, DBHub is given the checked IPv4 address, not the name. For `verify-full` the name is kept (needed for certificate verification); a rebinding attack would then also need a certificate valid for that name. |
| Strict host syntax | DBHub inserts `host` into its DSN without encoding, so `DB_HOST` is limited to a host name or IPv4 literal (no `@`, `/`, `:`, `?`, URL, IPv6 literal). |
| No secrets in logs | Config errors never echo the password (also when it was pasted into another variable). DBHub's stderr is piped through a line-buffered redactor that removes the password (raw, percent-encoded and JSON-escaped) and masks the user-info part of any DSN (`mysql://***@host`). |
| Node.js check | Node.js < 22.5 exits with a readable message before anything else is loaded. |

## DBHub review

Reviewed: `@bytebase/dbhub@2.1.0` (npm tarball `sha512-4JMGW80lEJZCgWDg2sivdWJWGdEaSOXkrsaNDWFvtvv994lJ4vhaet8x+L4k3N7FNZ4bwSWBOEpyLrHDxnPrFQ==`), by reading the published `dist/` (the code that actually runs), 2026-11-30. MySQL path only.

### How MySQL statements are classified

`execute_sql` with `readonly = true` maps to a policy that allows only the `read` class (`src/tools/execute-sql.ts`, `src/utils/allowed-keywords.ts` in DBHub). For MySQL the classifier is lexical, not a parser:

1. The SQL is split on `;` into statements, and each statement is checked. This is done three times with three tokenizers (default backslash escapes, `NO_BACKSLASH_ESCAPES`, `ANSI_QUOTES`); a statement is read-only only if it passes under all three, so quoting tricks that depend on the server's `sql_mode` do not help.
2. Comments and string literals are blanked. MySQL executable comments (`/*! ... */`, `/*M! ... */`) are **not** treated as comments: their content is checked as code, and a `;` inside them splits statements. This is the safe choice.
3. The first word must be one of `select`, `with`, `explain`, `show`, `describe`, `desc`. Everything else (`insert`, `update`, `delete`, `replace`, DDL, `set`, `commit`, `call`, `do`, `handler`, `lock`, `prepare` / `execute`, `load data`, `kill`, ...) is rejected. This is default-deny.
4. Extra rejections: `with ...` containing `insert|update|delete|drop|alter|create|truncate|merge|grant|revoke|rename|replace into`; `select ... into` (covers `INTO OUTFILE`, `INTO DUMPFILE`, `INTO @var`); `explain analyze <stmt>` is checked recursively; calls to `load_file(`, `get_lock(`, `release_lock(`, `release_all_locks(`.

### Engine backstop (read-only transaction)

For every `execute_sql` call DBHub takes one pooled connection, reads `@@session.transaction_read_only` (`tx_read_only` before 5.7.20 and on MariaDB), runs `SET SESSION TRANSACTION READ ONLY; START TRANSACTION READ ONLY`, sends the whole batch, then `COMMIT` and restores the saved session value (`ROLLBACK` on error). So even a write that slipped past the classifier fails with `ER_CANT_EXECUTE_IN_READ_ONLY_TRANSACTION`, and because the *session* default is also read-only, a statement that ended the transaction early would still start the next one read-only.

- **TiDB**: detected from `VERSION()`; falls back to a plain transaction that is rolled back. DDL is then guarded only by the classifier (DDL commits implicitly).
- **Apache Doris**: detected from `@@version_comment`; no backstop at all, classifier only (a warning is logged).
- Neither is supported by db-mcp; use MySQL 5.7+/8.x.

### Multi-statements

The mysql2 pool is created with `multipleStatements: true`. Each statement in a batch is classified, the batch runs inside the read-only transaction in one round trip, and `max_rows` is applied per statement. `SELECT 1; DELETE ...` and `SELECT 1 /*!50000 ; DELETE ... */` are rejected by the classifier.

### Limits

- `max_rows` rewrites the `LIMIT` of `SELECT` / `WITH` statements (500 + 1 probe row, smaller user `LIMIT`s are kept). `SHOW`, `DESCRIBE` and `EXPLAIN` output is not capped.
- `query_timeout` sets `SET SESSION max_execution_time = 30000` on every new connection (MySQL applies it to `SELECT` only) and a client-side timeout a little above it; on client timeout the connection is destroyed and `KILL QUERY <id>` is sent from another pooled connection.
- `connection_timeout` is mysql2 `connectTimeout`, also used as the wait for a free pool connection.

### Known gaps and bypass risks

| # | Risk | Severity with a correct read-only account | Notes / mitigation |
|---|---|---|---|
| 1 | **Function-name obfuscation.** The escape-hatch check is the regex `\b(load_file\|get_lock\|...)\s*\(`. A backtick-quoted name (`` `load_file`('/etc/passwd') ``) is blanked by the tokenizer, and `load_file/*!*/(` is not matched by `\s*`. Whether MySQL accepts these spellings has not been verified on a live server yet (integration test 3b probes them). `LOAD_FILE` is a read, so the read-only transaction does **not** stop it. | Low | Requires the `FILE` privilege and a readable path within `secure_file_priv`. The account SQL in the README grants neither. |
| 2 | **Side effects inside functions.** `SELECT f()` is classified read. Writes by stored functions to normal tables fail in the read-only transaction, but writes to `TEMPORARY` tables are allowed, and loadable UDFs (e.g. `sys_exec` from lib_mysqludf_sys) or functions with non-transactional effects are not stopped. | Low | Do not grant `EXECUTE` / `CREATE ROUTINE`; do not install UDFs on databases you expose. |
| 3 | **Locking reads.** `SELECT ... FOR UPDATE` / `FOR SHARE` pass the classifier and take row locks until the transaction commits (at most the query timeout). | Low | Can briefly block writers. Since MySQL 8.0.22 `FOR SHARE` needs only `SELECT`; `FOR UPDATE` also needs `UPDATE`, `DELETE` or `LOCK TABLES`, which the README account does not have. |
| 4 | **Resource use.** `SLEEP()`, `BENCHMARK()`, large joins and sorts run up to 30 s; `SHOW` / `EXPLAIN` are outside `max_execution_time` (client cancel still applies). The pool caps concurrency at 2. | Low | Add `MAX_USER_CONNECTIONS` / `MAX_QUERIES_PER_HOUR` on the account if needed. |
| 5 | **Information within the granted privileges.** `SHOW GRANTS`, `information_schema`, `performance_schema`, `@@global` variables, and with `PROCESS` also `SHOW PROCESSLIST` / `EXPLAIN FOR CONNECTION` (other sessions' SQL). | Depends on grants | Grant only `SELECT, SHOW VIEW` on one schema. |
| 6 | **Lexical classifier.** It is not a MySQL parser (PostgreSQL gets a real parser, MySQL does not). New MySQL syntax could be misclassified. | Low | Default-deny on the first keyword plus the engine backstop make a write bypass require two independent failures. |
| 7 | **MySQL-compatible servers** (TiDB, Doris, some proxies) have a weaker or no backstop. | Medium on those servers | Documented as unsupported. Not detected / refused by db-mcp in this version. |
| 8 | **`require` does not verify certificates** (mysql2 `rejectUnauthorized: false`). An active network attacker could intercept the connection and the password. | Medium | Offer `verify-full`; README recommends it when the server has a CA-signed certificate. `require` stays the default because many managed MySQL servers use private CAs. |

### Other DBHub behaviour checked

- **Network calls / telemetry**: none found in `dist/` (no `fetch`, HTTP clients or analytics). The only outbound connections are to the configured database (and SSH / AWS / Azure endpoints when those features are configured, which db-mcp never does).
- **Listeners**: in stdio mode no HTTP server is started. (HTTP mode binds `0.0.0.0` by default with an optional shared bearer token; db-mcp always passes `--transport stdio` and strips `TRANSPORT` / `PORT` / `DBHUB_*` from the environment.)
- **Files**: reads the `--config` file and `.env` files (see above); watches the config file with `fs.watch` and hot-reloads it on change, which is why it lives in a private 0700 directory. No files are written for MySQL sources. Recent SQL texts (last 100) are kept in memory only, for the HTTP workbench.
- **Environment interpolation**: every string in the TOML is `${VAR}`-interpolated from DBHub's environment. db-mcp relies on this for credentials, and keeps the child environment minimal so nothing else is reachable through it.
- **Logging**: DBHub logs the DSN with the password masked (but with the user name) and full driver errors to stderr. db-mcp masks the DSN user info too and redacts the password.
- **Dependencies**: runtime `@iarna/toml`, `@modelcontextprotocol/node`, `@modelcontextprotocol/server`, `dotenv`, `express`, `libpg-query` (WebAssembly, no native build), `ssh-config`, `ssh2`, `zod`. Optional: `mysql2`, `pg`, `mariadb`, `mssql`, `oracledb`, `@clickhouse/client`, `@aws-sdk/*`, `@azure/identity`. npm installs the optional ones by default, so a first `npx` install downloads roughly 95 MB. Install scripts: `ssh2` (tries to build the optional native `cpu-features`, falls back to pure JS), `oracledb` (`install.js`). db-mcp needs neither.

## Follow-ups (not in 0.1.0)

- **Privilege self-check (plan Q4).** Warning when the account can write (`SHOW GRANTS` after the first connection). DBHub has no hook for this. Options for a later version: a separate short `mysql2` probe in db-mcp before or after start, or an MCP proxy layer that adds the warning to the first tool result. Not done by forking DBHub.
- **Local query log (plan Q5).** Not implemented: db-mcp does not see the MCP traffic (stdin/stdout pass straight through to DBHub), so a log needs the same proxy layer. Customers should use their database's audit log.
- **PostgreSQL.** `DB_TYPE=postgres` is reserved (default port 5432) and rejected in this version.
- Re-run this review for every DBHub upgrade, and run the integration suite (including the 3b probes) against a live MySQL 8 before the first release.
