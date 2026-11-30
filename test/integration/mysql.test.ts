/**
 * Plan §11 integration cases against a real MySQL 8. Run with:
 *   DB_MCP_IT=1 npm run test:integration
 */
import net from 'node:net';
import mysql from 'mysql2/promise';
import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest';
import { bin, errorText, startServer, statements, type Server } from './helpers.js';

const info = inject('mysql');
const enabled = process.env.DB_MCP_IT === '1' && info !== null;

function envFor(account: { user: string; password: string }, extra: Record<string, string> = {}) {
  return {
    DB_TYPE: 'mysql',
    DB_HOST: info!.host,
    DB_PORT: String(info!.port),
    DB_NAME: info!.database,
    DB_USER: account.user,
    DB_PASSWORD: account.password,
    // The throwaway container has a self-signed certificate.
    DB_SSLMODE: 'require',
    ...extra,
  };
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

  it('⑥ wrong password and unreachable address come back as readable tool errors', async () => {
    const bad = await startServer(envFor({ user: info!.ro.user, password: 'definitely-wrong' }));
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

  it('the published bin refuses a loopback DB_HOST', async () => {
    await expect(startServer(envFor(info!.ro, { DB_HOST: '127.0.0.1' }), bin)).rejects.toThrow(/loopback/);
  });

  it('P2: the row cap can not be bypassed with an executable comment (PoC: LIMIT 0 /*!, 200000 */)', async () => {
    const poc = 'SELECT a.id, b.id AS b FROM items a CROSS JOIN items b LIMIT 0 /*!, 200000 */';
    for (const sql of [poc, 'SELECT * FROM items LIMIT 10 /*!, 1000 */', 'SELECT /*+ MAX_EXECUTION_TIME(100000000) */ * FROM items', 'SELECT * FROM items LIMIT 0 /*M!, 1000 */']) {
      const r = await ro.callTool('execute_sql', { sql });
      expect(r.isError, sql).toBe(true);
      expect(errorText(r), sql).toContain('MySQL executable comments (/*! ... */)');
      expect(errorText(r), sql).toContain('EXECUTABLE_COMMENT_NOT_ALLOWED');
    }
    // The SQL text is never logged.
    expect(ro.stderr()).not.toContain('200000');
    // Ordinary comments still work, and the server keeps serving after a rejection.
    const [s] = statements(await ro.callTool('execute_sql', { sql: 'SELECT /* hi */ COUNT(*) AS n FROM items' }));
    expect(Number(s.rows[0].n)).toBe(1000);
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

  it('the published bin refuses DB_SSLMODE=verify-full', async () => {
    await expect(startServer(envFor(info!.ro, { DB_HOST: '1.1.1.1', DB_SSLMODE: 'verify-full' }), bin)).rejects.toThrow(/verify-full is not supported/);
  });
});
