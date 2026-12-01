/**
 * Plan §11 integration cases against a real MySQL 8. Run with:
 *   DB_MCP_IT=1 npm run test:integration
 */
import net from 'node:net';
import mysql from 'mysql2/promise';
import { afterAll, afterEach, beforeAll, describe, expect, inject, it } from 'vitest';
import { bin, degradedError, errorText, startServer, startupExit, statements, type Server } from './helpers.js';

const info = inject('mysql');
const enabled = process.env.DB_MCP_IT === '1' && info !== null;

/**
 * Environment for one account. With the test PKI installed (info.tls) this is
 * the default DB_SSLMODE=verify-full: DB_HOST is the certificate's name, the
 * runner answers its lookup with the MySQL address (DB_MCP_IT_LOOKUP), and
 * DB_SSL_CA is the test CA. Without it, DB_SSLMODE=disable. DB_SSL_CA is
 * dropped whenever the result has DB_SSLMODE=disable.
 */
function envFor(account: { user: string; password: string }, extra: Record<string, string> = {}) {
  const tls = info!.tls;
  const env: Record<string, string> = {
    DB_TYPE: 'mysql',
    DB_HOST: tls ? tls.name : info!.host,
    DB_PORT: String(info!.port),
    DB_NAME: info!.database,
    DB_USER: account.user,
    DB_PASSWORD: account.password,
    ...(tls ? { DB_SSL_CA: tls.ca, DB_MCP_IT_LOOKUP: JSON.stringify([info!.host]) } : { DB_SSLMODE: 'disable' }),
    ...extra,
  };
  if (env.DB_SSLMODE === 'disable') delete env.DB_SSL_CA;
  return env;
}

async function item(id: number): Promise<{ qty: number } | undefined> {
  const c = await mysql.createConnection({ host: info!.host, port: info!.port, user: info!.root.user, password: info!.root.password });
  try {
    const [rows] = await c.query(`SELECT qty FROM \`${info!.database}\`.items WHERE id = ?`, [id]);
    return (rows as any)[0];
  } finally {
    await c.end();
  }
}

async function itemCount(): Promise<number> {
  const c = await mysql.createConnection({ host: info!.host, port: info!.port, user: info!.root.user, password: info!.root.password });
  try {
    const [rows] = await c.query(`SELECT COUNT(*) AS n FROM \`${info!.database}\`.items`);
    return Number((rows as any)[0].n);
  } finally {
    await c.end();
  }
}

describe.skipIf(!enabled)('db-mcp against MySQL 8', () => {
  let ro: Server;
  let rw: Server;

  beforeAll(async () => {
    ro = await startServer(envFor(info!.ro));
    // Default DB_MCP_GRANT_CHECK=warn (owner decision): the write-capable account
    // starts with one warning, and the tests below show that the tool still only reads.
    rw = await startServer(envFor(info!.rw));
  });
  afterAll(async () => {
    await ro?.close();
    await rw?.close();
  });

  it('exposes exactly execute_sql and search_objects', async () => {
    const tools = await ro.listTools();
    expect(tools.map((t) => t.name).sort()).toEqual(['execute_sql', 'search_objects']);
  });

  it('① search_objects lists tables and columns', async () => {
    const tables = await ro.callTool('search_objects', { object_type: 'table', pattern: '%' });
    expect(tables.isError).toBe(false);
    expect(JSON.stringify(tables.body)).toContain('items');
    const cols = await ro.callTool('search_objects', { object_type: 'column', pattern: 'qty' });
    expect(cols.isError).toBe(false);
    expect(JSON.stringify(cols.body)).toContain('qty');
  });

  it('② SELECT returns correct rows', async () => {
    const r = await ro.callTool('execute_sql', { sql: 'SELECT id, name FROM items WHERE id IN (1, 1000) ORDER BY id' });
    const [s] = statements(r);
    expect(s.rows).toEqual([
      { id: 1, name: 'item-1' },
      { id: 1000, name: 'item-1000' },
    ]);
  });

  describe('QA #6: DATETIME / DATE / TIMESTAMP round-trip with the db-mcp process in another time zone', () => {
    // Stored values. TIMESTAMP is written as a UTC instant (session time_zone +00:00).
    const DATETIME = '2026-12-01 21:23:00';
    const DATETIME3 = '2026-12-01 21:23:00.123';
    const DATE = '2026-12-01';
    const TIMESTAMP_UTC = '2026-12-01 13:23:00';

    beforeAll(async () => {
      const c = await mysql.createConnection({ host: info!.host, port: info!.port, user: info!.root.user, password: info!.root.password });
      try {
        await c.query(`DROP TABLE IF EXISTS \`${info!.database}\`.times`);
        await c.query(`CREATE TABLE \`${info!.database}\`.times (id INT PRIMARY KEY, dt DATETIME, dt3 DATETIME(3), d DATE, ts TIMESTAMP NULL)`);
        await c.query("SET time_zone = '+00:00'");
        await c.query(`INSERT INTO \`${info!.database}\`.times VALUES (1, ?, ?, ?, ?)`, [DATETIME, DATETIME3, DATE, TIMESTAMP_UTC]);
      } finally {
        await c.end();
      }
    });
    afterAll(async () => {
      const c = await mysql.createConnection({ host: info!.host, port: info!.port, user: info!.root.user, password: info!.root.password });
      try {
        await c.query(`DROP TABLE IF EXISTS \`${info!.database}\`.times`);
      } finally {
        await c.end();
      }
    });

    /** What a MySQL client with the server's default time_zone shows for the TIMESTAMP column, and that time_zone. */
    async function serverView(): Promise<{ ts: string; tz: string; utc: boolean }> {
      const c = await mysql.createConnection({ host: info!.host, port: info!.port, user: info!.root.user, password: info!.root.password, dateStrings: true });
      try {
        const [rows] = await c.query(
          `SELECT ts, @@session.time_zone AS tz, TIMESTAMPDIFF(SECOND, UTC_TIMESTAMP(), NOW()) = 0 AS utc FROM \`${info!.database}\`.times WHERE id = 1`,
        );
        const r = (rows as { ts: string; tz: string; utc: number | string }[])[0];
        return { ts: r.ts, tz: r.tz, utc: Number(r.utc) === 1 };
      } finally {
        await c.end();
      }
    }

    it.each(['Asia/Shanghai', 'America/Los_Angeles'])('TZ=%s: DATETIME and DATE keep their stored digits; TIMESTAMP shows the server-time-zone digits', async (tz) => {
      const s = await startServer(envFor(info!.ro, { TZ: tz }));
      try {
        const [st] = statements(await s.callTool('execute_sql', { sql: 'SELECT dt, dt3, d, ts, @@session.time_zone AS tz FROM times WHERE id = 1' }));
        const row = st.rows[0];
        // The stored wall-clock digits; the trailing Z is cosmetic (README: "Dates and times").
        expect(row.dt).toBe('2026-12-01T21:23:00.000Z');
        expect(row.dt3).toBe('2026-12-01T21:23:00.123Z');
        // The same calendar day, not the previous one.
        expect(row.d).toBe('2026-12-01T00:00:00.000Z');
        // db-mcp does not force a session time_zone: DBHub's session uses the server default.
        const server = await serverView();
        expect(row.tz).toBe(server.tz);
        // TIMESTAMP: the server converts it to the session time_zone; db-mcp shows those digits
        // (what a MySQL client with the server default shows). It is the UTC instant only when
        // the server's time_zone is UTC, as in this test server.
        expect(row.ts).toBe(`${server.ts.replace(' ', 'T')}.000Z`);
        if (server.utc) expect(row.ts).toBe('2026-12-01T13:23:00.000Z');
      } finally {
        await s.close();
      }
    });
  });

  it('Extra-a: DBHub names the source after DB_HOST in its errors, not "default"; tool names are unchanged', async () => {
    const env = envFor(info!.ro, { DB_PORT: '1' });
    const down = await startServer(env);
    try {
      expect((await down.listTools()).map((t) => t.name).sort()).toEqual(['execute_sql', 'search_objects']);
      const r = await down.callTool('execute_sql', { sql: 'SELECT 1' });
      expect(r.isError).toBe(true);
      expect(r.body.source_id ?? r.body.details?.source_id).toBe(env.DB_HOST);
      expect(errorText(r)).toContain(env.DB_HOST);
      expect(errorText(r)).not.toMatch(/'default'|"default"/);
    } finally {
      await down.close();
    }
  });

  it('③ writes and DDL are rejected even for a read-write account', async () => {
    const before = await itemCount();
    const attempts = [
      "INSERT INTO items VALUES (5000, 'x', 1)",
      'UPDATE items SET qty = 0',
      'DELETE FROM items',
      'DROP TABLE items',
      'CREATE TABLE t2 (id INT)',
      'TRUNCATE TABLE items',
      'ALTER TABLE items ADD COLUMN c INT',
      "REPLACE INTO items VALUES (1, 'x', 1)",
      'SELECT 1; DELETE FROM items',
      'SELECT 1 /*!50000 ; DELETE FROM items */',
      'SET SESSION TRANSACTION READ WRITE',
      'COMMIT',
      "SELECT * FROM items INTO OUTFILE '/tmp/x.csv'",
      "SELECT LOAD_FILE('/etc/hostname')",
      "SELECT GET_LOCK('x', 1)",
      'CALL nonexistent()',
      "PREPARE s FROM 'DELETE FROM items'",
      'LOCK TABLES items WRITE',
    ];
    for (const sql of attempts) {
      const r = await rw.callTool('execute_sql', { sql });
      expect(r.isError, sql).toBe(true);
    }
    expect(await itemCount()).toBe(before);
  });

  it('③b function-call bypass probes do not read files (read-only account has no FILE privilege)', async () => {
    for (const sql of ["SELECT `load_file`('/etc/hostname') AS f", "SELECT load_file/**/('/etc/hostname') AS f", "SELECT load_file/*!*/('/etc/hostname') AS f"]) {
      const r = await ro.callTool('execute_sql', { sql });
      if (!r.isError) expect(statements(r)[0].rows[0].f, sql).toBeNull();
    }
  });

  it('④ a 1000-row result is capped at 500 and flagged truncated', async () => {
    const [s] = statements(await ro.callTool('execute_sql', { sql: 'SELECT * FROM items' }));
    expect(s.rows).toHaveLength(500);
    expect(s.truncated).toBe(true);
    const [small] = statements(await ro.callTool('execute_sql', { sql: 'SELECT * FROM items LIMIT 10' }));
    expect(small.rows).toHaveLength(10);
    expect(small.truncated).toBeUndefined();
  });

  it('⑤ a 40 s query is stopped at about 30 s', async () => {
    const t0 = Date.now();
    const r = await ro.callTool('execute_sql', { sql: 'SELECT SLEEP(40) AS s' });
    const elapsed = Date.now() - t0;
    expect(elapsed).toBeGreaterThan(25_000);
    expect(elapsed).toBeLessThan(38_000);
    // MySQL either aborts with ER_QUERY_TIMEOUT or interrupts SLEEP (returns 1).
    if (!r.isError) expect(Number(statements(r)[0].rows[0].s)).toBe(1);
  }, 60_000);

  it('⑥ wrong password and unreachable address: readable tool errors by default (warn), CONFIG_ERROR under refuse', async () => {
    const wrong = envFor({ user: info!.ro.user, password: 'definitely-wrong' });
    const r1 = await startupExit({ ...wrong, DB_MCP_GRANT_CHECK: 'refuse' });
    const t1 = degradedError(r1);
    expect(t1).toMatch(/could not check the database account's privileges.*\(error code ER_ACCESS_DENIED_ERROR\)/s);
    expect(t1).toMatch(/UNTRUSTED SERVER TEXT[^\n]*\nER_ACCESS_DENIED_ERROR: Access denied for user/);
    expect(t1).not.toMatch(/DB_MCP_GRANT_CHECK=warn|start anyway/);
    expect(r1.stderr).toMatch(/Could not check the database account's privileges \(ER_ACCESS_DENIED_ERROR/);
    expect(r1.stderr).not.toContain('definitely-wrong');
    expect(r1.stdout).not.toContain('definitely-wrong');
    const r2 = await startupExit({ ...envFor(info!.ro), DB_PORT: '1', DB_MCP_GRANT_CHECK: 'refuse' });
    expect(degradedError(r2)).toMatch(/could not check the database account's privileges.*\(error code ECONNREFUSED\)/s);
    expect(r2.stderr).toMatch(/Could not check the database account's privileges \(ECONNREFUSED/);

    const bad = await startServer(wrong);
    try {
      const r = await bad.callTool('execute_sql', { sql: 'SELECT 1' });
      expect(r.isError).toBe(true);
      expect(errorText(r)).not.toContain('definitely-wrong');
      expect(bad.stderr()).not.toContain('definitely-wrong');
    } finally {
      await bad.close();
    }
    const down = await startServer({ ...envFor(info!.ro), DB_PORT: '1' });
    try {
      const r = await down.callTool('execute_sql', { sql: 'SELECT 1' });
      expect(r.isError).toBe(true);
      expect(errorText(r)).toMatch(/unreachable|ECONNREFUSED|connect/i);
    } finally {
      await down.close();
    }
  }, 60_000);

  it('⑦ a password containing @:/#\'" and ${...} connects, and is never logged', async () => {
    const s = await startServer(envFor(info!.special));
    try {
      const [st] = statements(await s.callTool('execute_sql', { sql: 'SELECT CURRENT_USER() AS u' }));
      expect(String(st.rows[0].u)).toContain(info!.special.user);
      expect(s.stderr()).not.toContain(info!.special.password);
      expect(s.stderr()).not.toContain(encodeURIComponent(info!.special.password));
    } finally {
      await s.close();
    }
  });

  it('logs never contain the password or a DSN with credentials', () => {
    for (const srv of [ro, rw]) {
      const log = srv.stderr();
      expect(log).not.toContain(info!.ro.password);
      expect(log).not.toContain(info!.rw.password);
      expect(log).not.toMatch(/mysql:\/\/[^*\s]+@/);
    }
  });

  it('the published bin refuses a loopback DB_HOST: degraded mode lists the tools and answers CONFIG_ERROR', async () => {
    const r = await startupExit(envFor(info!.ro, { DB_HOST: '127.0.0.1', DB_SSLMODE: 'disable' }), 30_000, bin);
    expect(degradedError(r)).toMatch(/DB_HOST=127\.0\.0\.1 is a loopback address/);
    expect(r.stderr).toMatch(/loopback/);
    expect(r.stderr).not.toMatch(/privilege check|account's privileges|starting DBHub/);
    const local = await startupExit(envFor(info!.ro, { DB_HOST: 'localhost' }), 30_000, bin);
    expect(degradedError(local)).toMatch(/DB_HOST=localhost is a local \/ internal name/);
  });

  it('P2: the row cap can not be bypassed with an executable comment (PoC: LIMIT 0 /*!, 200000 */)', async () => {
    const poc = 'SELECT a.id, b.id AS b FROM items a CROSS JOIN items b LIMIT 0 /*!, 200000 */';
    for (const sql of [poc, 'SELECT * FROM items LIMIT 10 /*!, 1000 */', 'SELECT /*+ MAX_EXECUTION_TIME(100000000) */ * FROM items', 'SELECT * FROM items LIMIT 0 /*M!, 1000 */', 'SELECT /* hi */ COUNT(*) AS n FROM items']) {
      const r = await ro.callTool('execute_sql', { sql });
      expect(r.isError, sql).toBe(true);
      expect(errorText(r), sql).toContain('SQL comments are not allowed');
      expect(errorText(r), sql).toContain('COMMENTS_NOT_ALLOWED');
    }
    // The SQL text is never logged.
    expect(ro.stderr()).not.toContain('200000');
    // The server keeps serving after a rejection.
    const [s] = statements(await ro.callTool('execute_sql', { sql: 'SELECT COUNT(*) AS n FROM items' }));
    expect(Number(s.rows[0].n)).toBe(1000);
  });

  it('R2-P1: the # comment PoC (in-batch COMMIT + SET SESSION ... READ WRITE + DELETE) is rejected, nothing is written', async () => {
    const before = await itemCount();
    const qty5 = (await item(5))!.qty;
    const pocs = [
      "SELECT 1 # '\n; COMMIT; SET SESSION TRANSACTION READ WRITE; DELETE FROM items WHERE id = 4; UPDATE items SET qty = qty + 1000 WHERE id = 5; SELECT 2 -- '",
      "SELECT 1 # '\n; DELETE FROM items WHERE id = 4; SELECT 2 -- '",
      "SELECT 1 #'\n; COMMIT; SET SESSION TRANSACTION READ WRITE; DELETE FROM items WHERE id = 4; SELECT 2 #'",
    ];
    for (const sql of pocs) {
      const r = await rw.callTool('execute_sql', { sql });
      expect(r.isError, sql).toBe(true);
      expect(errorText(r), sql).toContain('COMMENTS_NOT_ALLOWED');
    }
    // Read-only account: the GET_LOCK variant is rejected too.
    const lock = await ro.callTool('execute_sql', { sql: "SELECT 1 # '\n, GET_LOCK(0x706f63, 0) AS l -- '" });
    expect(errorText(lock)).toContain('COMMENTS_NOT_ALLOWED');
    expect(await itemCount()).toBe(before);
    expect(await item(4)).toBeDefined();
    expect((await item(5))!.qty).toBe(qty5);
    expect(rw.stderr()).not.toContain('DELETE FROM items');
  });

  it('R2-P2: the # LIMIT row-cap bypasses are rejected; the uncommented query is capped', async () => {
    for (const sql of [
      'SELECT a.id, b.id AS b FROM items a JOIN items b WHERE b.id <= 200 # LIMIT 1',
      'SELECT a.id, b.id AS b FROM items a JOIN items b WHERE b.id <= 200 LIMIT 0 # x\n, 200000',
      // sql_mode-dependent variants (NO_BACKSLASH_ESCAPES / ANSI_QUOTES servers).
      "SELECT 'x\\', a.id, b.id AS b FROM items a JOIN items b WHERE b.id <= 200 -- ' LIMIT 1",
      'SELECT "x\\", a.id, b.id AS b FROM items a JOIN items b WHERE b.id <= 200 -- " LIMIT 1',
    ]) {
      const r = await ro.callTool('execute_sql', { sql });
      expect(r.isError, sql).toBe(true);
      expect(errorText(r), sql).toContain('COMMENTS_NOT_ALLOWED');
    }
    const [s] = statements(await ro.callTool('execute_sql', { sql: 'SELECT a.id, b.id AS b FROM items a JOIN items b WHERE b.id <= 200' }));
    expect(s.rows).toHaveLength(500);
    expect(s.truncated).toBe(true);
    // A literal # still works when written as the error message suggests.
    const [h] = statements(await ro.callTool('execute_sql', { sql: "SELECT CONCAT('color ', CHAR(35 USING utf8mb4), 'fff') AS c, CONCAT('a', '-', '-', 'b') AS d" }));
    expect(h.rows[0].d).toBe('a--b');
    expect(h.rows[0].c).toBe('color #fff');
  });

  describe('privilege check at startup (plan Q4)', () => {
    it('the read-only account passes the check and starts', () => {
      expect(ro.stderr()).toContain('privilege check passed');
      expect(ro.stderr()).toContain('grant_check=warn');
      expect(ro.stderr()).not.toContain('Starting anyway');
    });

    it('refuse (opt-in): the RW account gets CONFIG_ERROR listing its privileges (exit 2 when stdin closes), without the password', async () => {
      const r = await startupExit(envFor(info!.rw, { DB_MCP_GRANT_CHECK: 'refuse' }));
      const text = degradedError(r);
      expect(text).toContain(`ALL PRIVILEGES ON \`${info!.database}\`.*`);
      expect(text).toContain('DB_MCP_GRANT_CHECK=refuse');
      expect(r.stdout).not.toContain(info!.rw.password);
      expect(r.stderr).toContain(`ALL PRIVILEGES ON \`${info!.database}\`.*`);
      expect(r.stderr).toContain('DB_MCP_GRANT_CHECK=refuse');
      expect(r.stderr).not.toContain('starting DBHub');
      expect(r.stderr).not.toContain(info!.rw.password);
    });

    it('warn (default): the RW account starts, with one warning on stderr', () => {
      const log = rw.stderr();
      expect(log).toContain(`ALL PRIVILEGES ON \`${info!.database}\`.*`);
      expect(log).toContain('Starting anyway because DB_MCP_GRANT_CHECK=warn (the default)');
      expect(log.match(/privileges beyond read-only/g)).toHaveLength(1);
      expect(log).toContain('starting DBHub');
      expect(log).toContain('grant_check=warn');
    });

    it('warn (default): the started RW account still can not write through the tool', async () => {
      const before = await itemCount();
      const qty5 = (await item(5))!.qty;
      for (const sql of [
        "INSERT INTO items VALUES (5000, 'x', 1)",
        'UPDATE items SET qty = 0 WHERE id = 5',
        'DELETE FROM items WHERE id = 4',
        'DROP TABLE items',
        'SELECT 1; DELETE FROM items WHERE id = 4',
        'SELECT 1; COMMIT; SET SESSION TRANSACTION READ WRITE; DELETE FROM items WHERE id = 4',
      ]) {
        const r = await rw.callTool('execute_sql', { sql });
        expect(r.isError, sql).toBe(true);
        expect(errorText(r), sql).toContain('READONLY_VIOLATION');
      }
      // A write hidden behind a comment (the R2-P1 classifier bypass) is stopped by the comment ban.
      const hidden = await rw.callTool('execute_sql', { sql: "SELECT 1 # '\n; COMMIT; SET SESSION TRANSACTION READ WRITE; DELETE FROM items WHERE id = 4; SELECT 2 -- '" });
      expect(hidden.isError).toBe(true);
      expect(errorText(hidden)).toContain('COMMENTS_NOT_ALLOWED');
      expect(await itemCount()).toBe(before);
      expect(await item(4)).toBeDefined();
      expect((await item(5))!.qty).toBe(qty5);
      // Reads still work and are capped.
      const [s] = statements(await rw.callTool('execute_sql', { sql: 'SELECT * FROM items' }));
      expect(s.rows).toHaveLength(500);
      expect(s.truncated).toBe(true);
    });

    it('refuse: a column-level UPDATE grant is enough to be refused', async () => {
      const r = await startupExit(envFor(info!.colUpdate, { DB_MCP_GRANT_CHECK: 'refuse' }));
      expect(degradedError(r)).toContain(`UPDATE ON \`${info!.database}\`.\`items\``);
      expect(r.stderr).toContain(`UPDATE ON \`${info!.database}\`.\`items\``);
    });

    it('refuse: privileges that come from a role can not be verified, so the account is refused', async () => {
      const r = await startupExit(envFor(info!.roleOnly, { DB_MCP_GRANT_CHECK: 'refuse' }));
      expect(degradedError(r)).toMatch(/could not be fully verified: role grant/);
      expect(r.stderr).toMatch(/could not be fully verified: role grant \(`dbmcp_reader`@`%`\)/);
    });

    describe('server-wide mandatory_roles', () => {
      const rootConn = () => mysql.createConnection({ host: info!.host, port: info!.port, user: info!.root.user, password: info!.root.password });
      // A hook, not a finally in the test body: it also runs when the test fails or times out,
      // so a regression never leaves mandatory_roles set on a reused (DB_MCP_IT_HOST) server.
      afterEach(async () => {
        const root = await rootConn();
        try {
          await root.query("SET GLOBAL mandatory_roles = ''");
          await root.query("DROP ROLE IF EXISTS 'dbmcp_writer'");
        } finally {
          await root.end();
        }
      });

      it('refuse: mandatory_roles can not be verified, so even the read-only account is refused', async () => {
        const db = info!.database;
        const root = await rootConn();
        try {
          await root.query("DROP ROLE IF EXISTS 'dbmcp_writer'");
          await root.query("CREATE ROLE 'dbmcp_writer'");
          await root.query(`GRANT INSERT, DELETE ON \`${db}\`.* TO 'dbmcp_writer'`);
          await root.query("SET GLOBAL mandatory_roles = 'dbmcp_writer'");
        } finally {
          await root.end();
        }

        // The gap: with activate_all_roles_on_login=OFF (default) SHOW GRANTS FOR CURRENT_USER()
        // shows only the account's own SELECT, yet SET ROLE ALL makes INSERT work. Plain
        // SHOW GRANTS, which db-mcp runs, lists the mandatory role.
        const ro = await mysql.createConnection({ host: info!.host, port: info!.port, user: info!.ro.user, password: info!.ro.password, ssl: { rejectUnauthorized: false } });
        try {
          const [g] = await ro.query({ sql: 'SHOW GRANTS FOR CURRENT_USER()', rowsAsArray: true });
          expect((g as string[][]).flat().join('\n')).not.toMatch(/INSERT|dbmcp_writer/);
          const [plain] = await ro.query({ sql: 'SHOW GRANTS', rowsAsArray: true });
          expect((plain as string[][]).flat()).toContain(`GRANT \`dbmcp_writer\`@\`%\` TO \`${info!.ro.user}\`@\`%\``);
          await ro.query('SET ROLE ALL');
          await ro.query('START TRANSACTION');
          await ro.query(`INSERT INTO \`${db}\`.items (id, name, qty) VALUES (5001, 'mandatory', 1)`);
          await ro.query('ROLLBACK');
        } finally {
          await ro.end();
        }

        const r = await startupExit(envFor(info!.ro, { DB_MCP_GRANT_CHECK: 'refuse' }));
        expect(r.started).toBe(false);
        expect(degradedError(r)).toMatch(/the server sets mandatory_roles \(dbmcp_writer\)/);
        expect(r.stderr).toMatch(/could not be fully verified: role grant \(`dbmcp_writer`@`%`\)/);
        expect(r.stderr).toMatch(/the server sets mandatory_roles \(dbmcp_writer\)/);
        expect(r.stderr).not.toContain('starting DBHub');
        expect(await itemCount()).toBe(1000);
      });
    });
  });

  it('P3a: DESC/DESCRIBE ANALYZE <write> passes DBHub\'s classifier but is refused by the read-only transaction', async () => {
    const before = await itemCount();
    for (const sql of ['DESC ANALYZE DELETE FROM items', 'DESCRIBE ANALYZE UPDATE items SET qty = 0', 'SELECT 1; DESC ANALYZE DELETE FROM items']) {
      const r = await rw.callTool('execute_sql', { sql });
      expect(r.isError, sql).toBe(true);
      // Not DBHub's READONLY_VIOLATION: MySQL's read-only transaction stops it.
      expect(errorText(r), sql).not.toContain('READONLY_VIOLATION');
      expect(errorText(r), sql).toMatch(/READ ONLY transaction/i);
    }
    expect(await itemCount()).toBe(before);
  });

  describe('P1: DBHub connects to the pinned address and never re-resolves the name', () => {
    // `.invalid` never resolves (RFC 6761): DBHub could only reach MySQL through the pinned address.
    const name = 'db.rebind.invalid';

    it('IPv4: name answered once with the MySQL address', async () => {
      const s = await startServer(envFor(info!.ro, { DB_HOST: name, DB_MCP_IT_LOOKUP: JSON.stringify([info!.host]) }));
      try {
        const [st] = statements(await s.callTool('execute_sql', { sql: 'SELECT 1 AS one' }));
        expect(Number(st.rows[0].one)).toBe(1);
        expect(s.stderr()).toContain(`-> ${info!.host}`);
      } finally {
        await s.close();
      }
    });

    it('AAAA-only: connects to the bracketed IPv6 address', async () => {
      // Relay [::1]:<port> -> MySQL, standing in for a database that only has an IPv6 address.
      const relay = net.createServer((c) => {
        const u = net.connect(info!.port, info!.host);
        c.pipe(u).pipe(c);
        c.on('error', () => u.destroy());
        u.on('error', () => c.destroy());
      });
      await new Promise<void>((r) => relay.listen(0, '::1', () => r()));
      const port = (relay.address() as net.AddressInfo).port;
      const s = await startServer(envFor(info!.ro, { DB_HOST: name, DB_PORT: String(port), DB_MCP_IT_LOOKUP: JSON.stringify(['::1']) }));
      try {
        const [st] = statements(await s.callTool('execute_sql', { sql: 'SELECT 1 AS one' }));
        expect(Number(st.rows[0].one)).toBe(1);
        expect(s.stderr()).toContain('-> ::1');
      } finally {
        await s.close();
        relay.close();
      }
    });
  });

  it('the published bin refuses DB_SSLMODE=require (no unverified TLS) and an IP DB_HOST under verify-full, with CONFIG_ERROR', async () => {
    const req = await startupExit(envFor(info!.ro, { DB_HOST: 'db.example.com', DB_SSLMODE: 'require' }), 30_000, bin);
    expect(degradedError(req)).toMatch(/DB_SSLMODE=require .* is not supported/);
    const ip = await startupExit(envFor(info!.ro, { DB_HOST: '1.1.1.1', DB_SSLMODE: 'verify-full' }), 30_000, bin);
    expect(degradedError(ip)).toMatch(/DB_HOST must be a host name when DB_SSLMODE=verify-full.*the one in the server certificate/s);
    expect(ip.stderr).toMatch(/DB_HOST must be a host name when DB_SSLMODE=verify-full/);
  });

  it('degraded mode lists exactly the tools (names, schemas, annotations) DBHub lists, and never connects', async () => {
    const live = await ro.listTools();
    const bad = await startServer(envFor(info!.ro, { DB_HOST: '10.1.2.3', DB_SSLMODE: 'disable' }), bin);
    try {
      expect(await bad.listTools()).toEqual(live);
      const r = await bad.callTool('search_objects', { object_type: 'table' });
      expect(r.isError).toBe(true);
      expect(r.body).toMatchObject({ success: false, code: 'CONFIG_ERROR' });
      expect(r.body.error).toMatch(/DB_HOST=10\.1\.2\.3 is a private network \(RFC 1918\) address/);
      expect(r.body.error).toMatch(/restart the agent session/);
      expect(bad.stderr()).not.toMatch(/privilege check|account's privileges|starting DBHub/);
    } finally {
      await bad.close();
    }
  });

  describe.skipIf(!info?.tls)('TLS certificate verification (test CA, server certificate for db.dbmcp.test)', () => {
    const tlsVersion = async (s: Server) => {
      const [st] = statements(await s.callTool('execute_sql', { sql: "SHOW SESSION STATUS LIKE 'Ssl_version'" }));
      return String(st.rows[0]?.Value ?? '');
    };

    it('verify-full (default) with the issuing CA and the certificate name: both connections verify and use TLS', async () => {
      expect(ro.stderr()).toContain('DB_SSLMODE=verify-full');
      expect(ro.stderr()).toContain(`match ${info!.tls!.name}`);
      // The check connection verified the certificate too (it ran SHOW GRANTS).
      expect(ro.stderr()).toContain('privilege check passed');
      expect(await tlsVersion(ro)).toMatch(/^TLSv1\.[23]$/);
    });

    // Each case: the check connection is refused (CONFIG_ERROR under refuse), and DBHub refuses it too
    // (under the default warn the server starts, and the first tool call fails with the TLS error).
    const refused = [
      ['a certificate from another CA', { DB_SSL_CA: info?.tls?.wrongCa ?? '' }, /self-signed certificate in certificate chain/],
      ["Node's bundled CAs only (no DB_SSL_CA)", { DB_SSL_CA: '' }, /self-signed certificate in certificate chain/],
      ['a host name that is not in the certificate', { DB_HOST: 'other.dbmcp.test' }, /does not match certificate's altnames/],
    ] as const;

    it.each(refused)('%s is refused by the check connection and by DBHub', async (_label, extra, why) => {
      const r = await startupExit(envFor(info!.ro, { ...extra, DB_MCP_GRANT_CHECK: 'refuse' }));
      expect(degradedError(r)).toMatch(new RegExp(`HANDSHAKE_SSL_ERROR: .*${why.source}`));
      expect(r.stderr).toMatch(new RegExp(`Could not check the database account's privileges \\(HANDSHAKE_SSL_ERROR: .*${why.source}`));
      expect(r.stderr).not.toContain('starting DBHub');

      const s = await startServer(envFor(info!.ro, { ...extra }));
      try {
        const res = await s.callTool('execute_sql', { sql: 'SELECT 1 AS one' });
        expect(res.isError).toBe(true);
        expect(errorText(res)).toMatch(why);
      } finally {
        await s.close();
      }
    });

    it('DB_SSLMODE=disable: connects without TLS and warns', async () => {
      const s = await startServer(envFor(info!.ro, { DB_SSLMODE: 'disable' }));
      try {
        expect(await tlsVersion(s)).toBe('');
        expect(s.stderr()).toContain('DB_SSLMODE=disable: the password and query results are sent over the network unencrypted');
        expect(s.stderr()).toContain('privilege check passed');
      } finally {
        await s.close();
      }
    });
  });
});
