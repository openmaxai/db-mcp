import { PassThrough } from 'node:stream';
import { describe, expect, it } from 'vitest';
import {
  LineSplitter,
  REJECT_CODE,
  containsComment,
  inspectLine,
  startProxy,
} from '../../src/proxy.js';

const call = (sql: string, id: unknown = 1) => JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name: 'execute_sql', arguments: { sql } } });

describe('containsComment', () => {
  // R1: executable comments and optimizer hints (kept as a subset of the comment ban).
  it.each([
    'SELECT * FROM t LIMIT 0 /*!, 200000 */',
    'SELECT 1 /*!50000 ; DELETE FROM t */',
    'SELECT /*+ MAX_EXECUTION_TIME(999999) */ SLEEP(60)',
    'SELECT /*+SET_VAR(sql_mode="")*/ 1',
    'SELECT 1 /*M!100000 , 2 */',
    'select 1 /*m! x */',
    "SELECT '/*!' AS s", // inside a string literal: rejected too (accepted false positive)
    'SELECT 1; SELECT 2 /*! , 3 */', // second statement after splitting
  ])('flags executable comment / hint %s', (sql) => {
    expect(containsComment(sql)).toBe(true);
  });

  // R2: every comment introducer, anywhere.
  it.each([
    // R2-P1 PoC: one SELECT to DBHub, five statements to MySQL.
    "SELECT 1 # '\n; COMMIT; SET SESSION TRANSACTION READ WRITE; DELETE FROM items WHERE id = 4; UPDATE items SET qty = qty + 1000 WHERE id = 5; SELECT 2 -- '",
    // R2-P2 PoCs: a LIMIT that only DBHub sees.
    'SELECT a.id, b.id AS b FROM items a JOIN items b WHERE b.id <= 200 # LIMIT 1',
    'SELECT a.id, b.id AS b FROM items a JOIN items b LIMIT 0 # x\n, 200000',
    // sql_mode variants (NO_BACKSLASH_ESCAPES / ANSI_QUOTES).
    "SELECT 'x\\', a.id FROM items a JOIN items b -- ' LIMIT 1",
    'SELECT "x\\", a.id FROM items a JOIN items b -- " LIMIT 1',
    'SELECT 1 #',
    'SELECT 1#x',
    'SELECT 1 -- x',
    'SELECT 1 --x', // MySQL needs "-- " for a comment; still rejected
    'SELECT 1--1', // arithmetic, false positive (accepted)
    'SELECT 1 /* plain comment */',
    'SELECT 1 /**/',
    'SELECT 1 /* ! not executable */',
    'SELECT 1 -- /*',
    "SELECT * FROM t WHERE color = '#fff'", // false positive (use CHAR(35))
    "SELECT * FROM t WHERE note LIKE '%--%'", // false positive (use CONCAT)
    'SELECT `a#b` FROM t', // inside a quoted identifier, too
  ])('flags %s', (sql) => {
    expect(containsComment(sql)).toBe(true);
  });

  it.each([
    'SELECT 2/3*4',
    'SELECT "*!/"',
    'SELECT 1 - -1',
    'SELECT 1 * / 2',
    "SELECT CONCAT('color ', CHAR(35 USING utf8mb4), 'fff')",
    "SELECT * FROM t WHERE note LIKE CONCAT('%', '-', '-', '%')",
    'SELECT id, name FROM items WHERE id IN (1, 1000) ORDER BY id',
  ])('allows %s', (sql) => {
    expect(containsComment(sql)).toBe(false);
  });

  it('walks nested values and keys', () => {
    expect(containsComment({ a: [{ b: 'x /*! y */' }] })).toBe(true);
    expect(containsComment({ a: [{ b: 'x # y' }] })).toBe(true);
    expect(containsComment({ '/*+': 1 })).toBe(true);
    expect(containsComment({ '--': 1 })).toBe(true);
    expect(containsComment({ a: [1, null, true, 'ok'] })).toBe(false);
  });
});

describe('inspectLine', () => {
  const v = (s: string) => inspectLine(Buffer.from(s, 'utf8'));

  it('reproduces the PoC and answers with a normal MCP tool error, keeping the id', () => {
    const r = v(call('SELECT * FROM items LIMIT 0 /*!, 200000 */', 7));
    expect(r.forward).toBe(false);
    if (r.forward) return;
    expect(r.reply!.endsWith('\n')).toBe(true);
    const msg = JSON.parse(r.reply!);
    expect(msg).toMatchObject({ jsonrpc: '2.0', id: 7, result: { isError: true } });
    const body = JSON.parse(msg.result.content[0].text);
    expect(body).toMatchObject({ success: false, code: REJECT_CODE });
    expect(body.error).toContain('SQL comments are not allowed');
    expect(body.error).toContain('CHAR(35 USING utf8mb4)');
    expect(msg.result.content[0].text).not.toContain('200000');
  });

  it('keeps string ids', () => {
    const r = v(call('SELECT /*+ NO_INDEX(t) */ 1', 'abc'));
    expect(!r.forward && JSON.parse(r.reply!).id).toBe('abc');
  });

  it('sees through JSON escapes (\\u002f, \\/) exactly as JSON.parse does', () => {
    expect(v(call('x').replace('"x"', '"SELECT 1 \\u002f*! , 2 */"')).forward).toBe(false);
    expect(v(call('x').replace('"x"', '"SELECT 1 \\/*! , 2 */"')).forward).toBe(false);
    expect(v(call('x').replace('"tools/call"', '"\\u0074ools\\/call"').replace('"x"', '"/*!*/"')).forward).toBe(false);
  });

  it('R2 PoCs (# line comments) are rejected, also when # or - are JSON-escaped', () => {
    const p1 = "SELECT 1 # '\n; COMMIT; SET SESSION TRANSACTION READ WRITE; DELETE FROM items WHERE id = 4; SELECT 2 -- '";
    const r = v(call(p1, 11));
    expect(r.forward).toBe(false);
    if (r.forward) return;
    expect(JSON.parse(JSON.parse(r.reply!).result.content[0].text)).toMatchObject({ success: false, code: 'COMMENTS_NOT_ALLOWED' });
    expect(r.reply).not.toContain('DELETE');
    expect(v(call('x').replace('"x"', '"SELECT 1 \\u0023 LIMIT 1"')).forward).toBe(false);
    expect(v(call('x').replace('"x"', '"SELECT 1 \\u002d- x"')).forward).toBe(false);
    expect(v(call('x').replace('"x"', '"SELECT 1 \\u002D\\u002d x"')).forward).toBe(false);
  });

  it('handles a CRLF-terminated line like the SDK (trailing \\r ignored)', () => {
    expect(v(`${call('SELECT /*! 1 */')}\r`).forward).toBe(false);
  });

  it('blocks a tools/call notification (no id) without replying', () => {
    const r = v(JSON.stringify({ jsonrpc: '2.0', method: 'tools/call', params: { name: 'execute_sql', arguments: { sql: '/*!*/' } } }));
    expect(r).toEqual({ forward: false, reply: undefined, blocked: 1 });
  });

  it('applies to any tool, not only execute_sql', () => {
    const line = JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'search_objects', arguments: { pattern: '/*!x*/' } } });
    expect(v(line).forward).toBe(false);
  });

  it('batches: a batch with a blocked call is not forwarded; blocked requests get a batch reply', () => {
    const batch = `[${call('SELECT 1', 1)},${call('SELECT /*! 2 */', 2)}]`;
    const r = v(batch);
    expect(r.forward).toBe(false);
    if (r.forward) return;
    const reply = JSON.parse(r.reply!);
    expect(Array.isArray(reply)).toBe(true);
    expect(reply.map((m: { id: number }) => m.id)).toEqual([2]);
    expect(v(`[${call('SELECT 1', 1)}]`).forward).toBe(true);
  });

  it.each([
    call('SELECT * FROM items LIMIT 10'),
    call("SELECT CONCAT('a', CHAR(35), 'b') AS s"),
    JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { note: '/*! not a tool call */' } }),
    JSON.stringify({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 1 } }),
    JSON.stringify({ jsonrpc: '2.0', id: 9, result: {} }),
    'not json at all /*!',
    '',
    '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":', // truncated JSON: the SDK skips it too
  ])('forwards %s', (line) => {
    expect(v(line).forward).toBe(true);
  });
});

describe('LineSplitter', () => {
  function collect(max?: number) {
    const lines: string[] = [];
    const dropped: number[] = [];
    const s = new LineSplitter((l) => lines.push(l.toString('utf8')), (n) => dropped.push(n), max);
    return { s, lines, dropped };
  }

  it('joins partial lines and splits several lines per chunk, keeping "\\n"', () => {
    const { s, lines } = collect();
    s.push(Buffer.from('{"a":'));
    s.push(Buffer.from('1}\n{"b":2}\n{"c"'));
    expect(lines).toEqual(['{"a":1}\n', '{"b":2}\n']);
    s.push(Buffer.from(':3}\r\n'));
    expect(lines[2]).toBe('{"c":3}\r\n');
    s.push(Buffer.from('tail without newline'));
    expect(lines).toHaveLength(3);
    expect(s.pending).toBe(20);
  });

  it('splits on the byte 0x0A only, so multi-byte UTF-8 split across chunks survives', () => {
    const { s, lines } = collect();
    const buf = Buffer.from('{"s":"数据库 ✓"}\n', 'utf8');
    for (let i = 0; i < buf.length; i++) s.push(buf.subarray(i, i + 1));
    expect(lines).toEqual(['{"s":"数据库 ✓"}\n']);
  });

  it('passes a large (5 MiB) message intact', () => {
    const { s, lines } = collect();
    const big = `{"x":"${'a'.repeat(5 * 1024 * 1024)}"}\n`;
    const buf = Buffer.from(big);
    for (let i = 0; i < buf.length; i += 65536) s.push(buf.subarray(i, i + 65536));
    expect(lines).toHaveLength(1);
    expect(lines[0].length).toBe(big.length);
  });

  it('drops an oversized line and recovers at the next one', () => {
    const { s, lines, dropped } = collect(16);
    s.push(Buffer.from('x'.repeat(10)));
    s.push(Buffer.from('y'.repeat(20)));
    s.push(Buffer.from('z\n{"ok":1}\n'));
    expect(dropped).toEqual([32]);
    expect(lines).toEqual(['{"ok":1}\n']);
  });
});

describe('startProxy', () => {
  function wire() {
    const clientIn = new PassThrough();
    const clientOut = new PassThrough();
    const serverIn = new PassThrough();
    const serverOut = new PassThrough();
    const logs: string[] = [];
    startProxy({ clientIn, clientOut, serverIn, serverOut, log: { warn: (m) => logs.push(m) } });
    const read = (s: PassThrough) => {
      const chunks: Buffer[] = [];
      s.on('data', (c: Buffer) => chunks.push(c));
      return () => Buffer.concat(chunks);
    };
    return { clientIn, clientOut, serverIn, serverOut, logs, toServer: read(serverIn), toClient: read(clientOut) };
  }
  const tick = () => new Promise((r) => setImmediate(r));

  it('forwards everything else byte-for-byte, in order, and never the blocked line', async () => {
    const w = wire();
    const a = '{ "jsonrpc" : "2.0", "id":1, "method":"initialize","params":{}}\r\n';
    const b = `${call('SELECT * FROM items LIMIT 0 /*!, 200000 */', 2)}\n`;
    const c = 'garbage line\n';
    const d = `${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`;
    const all = Buffer.from(a + b + c + d);
    w.clientIn.write(all.subarray(0, 17));
    w.clientIn.write(all.subarray(17, 90));
    w.clientIn.write(all.subarray(90));
    await tick();
    expect(w.toServer().toString()).toBe(a + c + d);
    const reply = JSON.parse(w.toClient().toString());
    expect(reply).toMatchObject({ id: 2, result: { isError: true } });
    expect(w.logs).toHaveLength(1);
    expect(w.logs.join('')).not.toMatch(/SELECT|200000|items/);
  });

  it('copies DBHub output unchanged and never splits one of its messages with a reply', async () => {
    const w = wire();
    w.serverOut.write('{"jsonrpc":"2.0","id":1,"res');
    await tick();
    w.clientIn.write(`${call('/*! x */', 5)}\n`);
    await tick();
    expect(w.toClient().toString()).toBe('{"jsonrpc":"2.0","id":1,"res');
    w.serverOut.write('ult":{}}\n');
    await tick();
    const lines = w.toClient().toString().split('\n').filter(Boolean);
    expect(lines[0]).toBe('{"jsonrpc":"2.0","id":1,"result":{}}');
    expect(JSON.parse(lines[1]).id).toBe(5);
  });

  it('end of client input ends DBHub stdin (DBHub then shuts down, as before)', async () => {
    const w = wire();
    let ended = false;
    w.serverIn.on('end', () => (ended = true));
    w.clientIn.end('{"jsonrpc":"2.0","id":1,"method":"ping"}\npartial');
    await tick();
    await tick();
    expect(w.toServer().toString()).toBe('{"jsonrpc":"2.0","id":1,"method":"ping"}\n');
    expect(ended).toBe(true);
  });
});
