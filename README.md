# @openmaxai/db-mcp

A read-only stdio [MCP](https://modelcontextprotocol.io) server that lets an AI agent explore and query a **MySQL** database in natural language. It wraps a pinned version of [DBHub](https://github.com/bytebase/dbhub) (MIT) and starts it with guardrails that cannot be changed from the outside:

| Guardrail | Value |
|---|---|
| Read-only | `execute_sql` runs only statements DBHub classifies as read-only, inside a read-only transaction |
| Row limit | 500 rows per `SELECT` / `WITH` statement (DBHub rewrites the `LIMIT`); capped results carry `"truncated": true`. `SHOW` / `DESCRIBE` / `EXPLAIN` output is not capped. It is a guardrail against oversized results, not a hard guarantee (see [SECURITY.md](SECURITY.md)) |
| Executable comments | SQL containing MySQL executable comments (`/*! ... */`, `/*M! ... */`) or optimizer hints (`/*+ ... */`) is rejected before it reaches DBHub, because MySQL runs them but DBHub's row limit ignores them. This also applies inside string literals |
| Query timeout | 30 seconds (server-side `max_execution_time` plus a client-side cancel) |
| Connection timeout | 15 seconds |
| Connection pool | at most 2 connections |
| Tools | only `execute_sql` and `search_objects` |

- The guardrails are hard-coded in the package. No environment variable, argument or file changes them.
- All configuration comes from environment variables. `DB_PASSWORD` is the only secret.
- The database must be reachable over the public internet. Loopback, private, link-local and cloud-metadata addresses are refused.
- Logs go to stderr only (stdout carries the MCP protocol). Passwords and DSNs are never logged.

> **Read-only mode is a guardrail, not a permission boundary.** Always connect with a dedicated read-only database account (see [Create a read-only account](#create-a-read-only-account)). See [SECURITY.md](SECURITY.md) for what DBHub's read-only mode does and does not stop.

Requires Node.js 22.5 or newer (DBHub uses the built-in `node:sqlite` module). On older versions the server exits with a readable error.

## Install (Claude Code)

```bash
claude mcp add-json database '{
  "command": "npx",
  "args": ["-y", "@openmaxai/db-mcp@0.1.0"],
  "env": {
    "DB_TYPE": "mysql",
    "DB_HOST": "db.example.com",
    "DB_PORT": "3306",
    "DB_NAME": "shop",
    "DB_USER": "ai_readonly",
    "DB_PASSWORD": "<password of the read-only account>",
    "DB_SSLMODE": "require",
    "npm_config_omit": "optional",
    "npm_config_ignore_scripts": "true"
  }
}'
```

Any other MCP client works the same way: run `npx -y @openmaxai/db-mcp` with the environment below.

The two `npm_config_*` entries only affect how `npx` installs the package. DBHub declares drivers for many databases (Oracle, SQL Server, PostgreSQL, MariaDB, ClickHouse…) as optional dependencies, and `ssh2` runs a native build script. This package brings its own MySQL driver and needs neither, so skipping optional dependencies and install scripts cuts the first install from about 95 MB to about 37 MB and runs no third-party install scripts on the agent's machine. The OpenMax connector template sets both.

After adding the connection, ask the agent to list the tables once (`search_objects`). The server connects lazily, so a wrong password, a missing firewall rule or an unreachable host only shows up on the first tool call, as a readable tool error.

## Configuration

| Variable | Required | Default | Notes |
|---|---|---|---|
| `DB_TYPE` | no | `mysql` | Only `mysql` in this version. `postgres` is reserved for a later version and is rejected for now. |
| `DB_HOST` | yes | | Public host name or IPv4 address. No URL, no `user@`, no `:port`. IPv6 literals are not supported (a host name that resolves to IPv6 is fine). |
| `DB_PORT` | no | `3306` | Empty means the default. |
| `DB_NAME` | yes | | The database (schema) to query. |
| `DB_USER` | yes | | A read-only account. |
| `DB_PASSWORD` | yes | | The only secret. Any characters are allowed; it is not trimmed. |
| `DB_SSLMODE` | no | `require` | `require`: encrypted, certificate not verified. `disable`: plaintext, logs a warning. `verify-full` is not available in this version (see [Host check](#host-check)). |
| `DB_MCP_LOG_LEVEL` | no | `info` | `debug`, `info`, `warn`, or `error` (stderr). |

The configuration is checked at startup. If something is missing or invalid, the server exits with code 2 and lists every problem it found. The password is never printed, even when it was pasted into the wrong variable.

### Host check

`DB_HOST` and every address it resolves to must be public. These are refused: loopback (`127.0.0.0/8`, `::1`, `localhost`), private networks (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`), link-local (`169.254/16`, `fe80::/10`), carrier-grade NAT (`100.64/10`), cloud metadata endpoints (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`, `metadata.google.internal`, ...), multicast and reserved ranges, IPv4 addresses embedded in IPv6, and `.local` / `.internal` names. A host name that cannot be resolved is also refused.

The host name is resolved once, at startup. The server then connects only to an address it checked (the first IPv4 address, otherwise the first IPv6 address); DBHub is never given the name, so a DNS answer that changes after the check (DNS rebinding) cannot redirect the connection. Two consequences:

- `DB_SSLMODE=verify-full` is refused in this version. The bundled DBHub cannot verify the certificate against the host name while connecting to an IP address, and connecting by name would reopen the rebinding window.
- If your database's DNS record changes (for example after a managed-database failover), restart the agent session so the server resolves the name again.

Private databases, SSH tunnels and VPNs are out of scope for this version. If you need one, run DBHub yourself inside your network and connect to it as a remote MCP server.

## Create a read-only account

Create a dedicated account that can only read the database you connect, and connect with that account only. db-mcp's read-only mode is the second line of defence; the account is the first.

```sql
-- Replace shop with your database name. Use a long random password.
CREATE USER 'ai_readonly'@'%' IDENTIFIED BY '<long random password>' REQUIRE SSL;
GRANT SELECT, SHOW VIEW ON shop.* TO 'ai_readonly'@'%';
ALTER USER 'ai_readonly'@'%' WITH MAX_USER_CONNECTIONS 5;
```

- Do **not** grant `FILE`, `SUPER`, `PROCESS`, `EXECUTE`, `CREATE ROUTINE` or any privilege on `mysql.*` or `*.*`. Read-only transactions do not stop functions such as `LOAD_FILE()`; only the missing privilege does.
- To expose only some columns (for example to keep phone numbers and addresses out), create views with just those columns and grant `SELECT` on the views only, not on the tables:

  ```sql
  CREATE VIEW shop.orders_for_ai AS SELECT id, created_at, status, total FROM shop.orders;
  GRANT SELECT, SHOW VIEW ON shop.orders_for_ai TO 'ai_readonly'@'%';
  ```

## Network access (egress)

The connection to your database is opened **from the machine where the agent runs**, not from an OpenMax server. Your database must be reachable from that machine over the public internet. Keep `DB_SSLMODE` at `require` (the default) so the traffic is encrypted.

## Data and credential caveats

- **Query results go to the AI model.** Everything the agent reads (rows, column names, table names) becomes part of the model context, is sent to the model provider and may appear in the conversation history. Customer tables often contain personal data (names, phone numbers, addresses). Limit what the account can read (views, see above). The 500-row limit reduces, but does not prevent, exposure.
- **The password is stored in plaintext on the agent machine.** The MCP client keeps the server configuration, including `DB_PASSWORD`, in its own config file (for Claude Code `~/.claude.json`, for Codex `~/.codex/config.toml`). Anyone with access to that machine account can read it. This is why the account must be read-only and narrowly scoped.
- **Never type the database password into a chat.** Enter it only in the connection form. An agent should never ask for it.
- db-mcp does not keep a query log. Use your database's own audit log if you need one.

## Tools

| Tool | Description |
|---|---|
| `search_objects` | Lists schemas, tables, views, columns, indexes and routines, with a LIKE pattern. Use it first to learn the schema. |
| `execute_sql` | Runs read-only SQL: `SELECT`, `WITH`, `SHOW`, `DESCRIBE` / `DESC`, `EXPLAIN`. Several statements separated by `;` are allowed if every one is read-only. Writes, DDL, `SET`, `CALL`, `LOAD_FILE()`, `INTO OUTFILE` and so on are rejected, usually by DBHub's check with `READONLY_VIOLATION`; a few forms that pass that check (such as `DESC ANALYZE DELETE ...`) are stopped by the read-only transaction instead and come back as an execution error. SQL with executable comments or optimizer hints is rejected with `EXECUTABLE_COMMENT_NOT_ALLOWED`. |

Results and errors are DBHub's JSON format. Connection problems (wrong password, unreachable host, missing allow-list entry) come back as tool errors such as `SOURCE_UNREACHABLE`, not as a server crash.

## How it works

On start, db-mcp:

1. checks the Node.js version, validates the environment and checks the host;
2. writes a DBHub config file (`dbhub.toml`, mode 0600) into a new private temporary directory (mode 0700). The file holds the guardrails, the host, the port and the SSL mode. The user name, database name and password are not written to disk: the file references `${DB_USER}`, `${DB_NAME}` and `${DB_PASSWORD}`, which DBHub reads from its environment;
3. starts the pinned DBHub with `--transport stdio --config <file>`, inside that directory, with a minimal environment (no `DSN`, `DB_*`, `TRANSPORT`, `NODE_OPTIONS`, API keys or other variables from the agent's environment);
4. relays the MCP messages between the client and DBHub through a small JSON-RPC proxy: everything passes through unchanged, except `tools/call` requests containing MySQL executable comments or optimizer hints, which are answered with a tool error and never reach DBHub. The SQL text is not logged;
5. redacts DBHub's stderr, and deletes the directory when DBHub exits (DBHub exits when the client closes stdin) or on `SIGINT` / `SIGTERM` / `SIGHUP`.

## Development

```bash
npm install
npm run build
npm test                                # unit tests
DB_MCP_IT=1 npm run test:integration    # needs Docker: starts mysql:8.4 automatically
```

Without `DB_MCP_IT=1` the integration tests are skipped. To use an existing MySQL 8 server instead of Docker, set `DB_MCP_IT_HOST` (and optionally `DB_MCP_IT_PORT`, `DB_MCP_IT_ROOT_USER`, `DB_MCP_IT_ROOT_PASSWORD`). The tests create a `dbmcp_it` database and three `dbmcp_*` accounts.

DBHub is pinned to an exact version in `package.json` and `package-lock.json`. To upgrade it, change the version, re-run the security review in [SECURITY.md](SECURITY.md) against the new release, run both test suites, and release a new db-mcp version.

### Releasing

Pushing a `v*` tag starts the Release workflow. It needs one approval (the `publish` job, `release` environment); provenance verification, dist-tag promotion and holding-tag cleanup then run automatically. A stuck, waiting or failed release does not notify anyone: after tagging, check the Actions tab until the run is green.

Releases are serialized (`concurrency` with `queue: max`): if a run's `publish` approval is never given, that run holds the queue for up to 30 days and every later tag's run waits behind it. To recover, cancel the stuck run in the Actions tab (nothing was published, so nothing needs cleaning up); the next queued run then starts. When re-running an older run's `cleanup` job by hand, do so only if no newer release run has started since: with that run's publish outputs missing or invalid it removes the `publish-staging` dist-tag whatever version it points at.

## 中文说明（摘要）

- 用途：让 AI Agent 用自然语言**只读**查询 MySQL。底层是锁定版本的 DBHub，护栏写死：只读、每条 `SELECT` 最多 500 行（尽力而为的护栏，不是硬保证；`SHOW` / `DESCRIBE` / `EXPLAIN` 不限行）、查询 30 秒超时、连接 15 秒超时、最多 2 个连接。含 MySQL 可执行注释（`/*! */`、`/*M! */`）或优化器提示（`/*+ */`）的 SQL 一律拒绝（字符串里出现也拒绝）。
- 环境变量：`DB_TYPE`（默认 `mysql`，本版只支持 MySQL）、`DB_HOST`、`DB_PORT`（默认 3306）、`DB_NAME`、`DB_USER`、`DB_PASSWORD`、`DB_SSLMODE`（默认 `require`，可选 `disable`；本版不支持 `verify-full`）。
- 启动时只解析一次 `DB_HOST`，之后只连接校验过的 IP（优先 IPv4，否则 IPv6），防止 DNS rebinding；数据库 DNS 变更（如主备切换）后需重启 Agent 会话。
- **必须使用只读账号**，建号 SQL 见上文「Create a read-only account」：只授 `SELECT, SHOW VIEW`，不要给 `FILE` / `SUPER` 等权限；敏感列可用视图隔离。
- 连接从 **Agent 所在机器**发起，数据库需能从公网访问；请保持 SSL 开启（`DB_SSLMODE=require`）。内网、回环、云元数据地址会被拒绝。
- 查询结果会进入模型上下文（发往模型服务商，可能留在对话记录里），注意个人信息。
- 密码以明文保存在 Agent 机器的 MCP 配置里；不要在聊天里发送数据库密码。

## License

MIT
