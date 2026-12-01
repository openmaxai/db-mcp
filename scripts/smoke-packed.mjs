#!/usr/bin/env node
// Runtime smoke test for the PACKED artifact, meant to run on the minimum
// supported Node version (package.json engines) with no dev toolchain.
// Usage: node scripts/smoke-packed.mjs <path-to-installed-bin>
// First checks that the packed DNS pin (dist/dns-pin.js, preloaded into DBHub)
// loads on this Node and makes net.connect dial the pinned address for the
// name. Then spawns the stdio MCP server with dummy config (a public
// documentation IP, so no DNS lookup; DB_SSLMODE=disable because verify-full
// needs a host name). The startup privilege check cannot reach that address (it
// gives up after the 15 s connect timeout); under the default
// DB_MCP_GRANT_CHECK=warn the check is attempted (exercising the packed
// mysql2 import) and the server then starts; DBHub itself connects lazily.
// An inherited DB_MCP_GRANT_CHECK is dropped so the smoke runs the default.
// sends `initialize` + `tools/list` over stdin, and asserts both
// JSON-RPC responses arrive and are well-formed (initialize: jsonrpc 2.0,
// dated protocolVersion, serverInfo name/version, tools capability;
// tools/list: exactly execute_sql + search_objects). Finally starts the bin
// misconfigured (a private DB_HOST) and checks degraded mode: it must answer
// initialize and tools/list with the same tool definitions DBHub listed, and
// return a CONFIG_ERROR tool result on tools/call. Uses only Node built-ins.
import { spawn, spawnSync } from 'node:child_process';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const bin = process.argv[2];
if (!bin) {
  console.error('usage: smoke-packed.mjs <path-to-db-mcp-bin>');
  process.exit(2);
}

// serverInfo.name the wrapped DBHub announces, and the only tools db-mcp exposes.
const EXPECT_NAME = 'DBHub MCP Server';
const EXPECT_TOOLS = ['execute_sql', 'search_objects'];

const { DB_MCP_GRANT_CHECK: _inherited, ...inherited } = process.env;
// DNS pin: `db.smoke.invalid` never resolves (RFC 6761); with the pin it must reach a local listener.
const pinProbe = `
import net from 'node:net';
const srv = net.createServer((s) => s.destroy());
await new Promise((r) => srv.listen(0, '127.0.0.1', r));
const got = await new Promise((r) => {
  const s = net.connect(srv.address().port, 'db.smoke.invalid');
  s.on('connect', () => { r(s.remoteAddress); s.destroy(); });
  s.on('error', (e) => r(e.code));
});
srv.close();
console.log(got);
`;
const pin = spawnSync(
  process.execPath,
  ['--import', pathToFileURL(path.join(path.dirname(path.resolve(bin)), 'dns-pin.js')).href, '--input-type=module', '-e', pinProbe],
  { env: { PATH: process.env.PATH, DBMCP_PIN_HOST: 'db.smoke.invalid', DBMCP_PIN_ADDRESS: '127.0.0.1' }, encoding: 'utf8', timeout: 20_000 },
);
if (pin.status !== 0 || pin.stdout.trim() !== '127.0.0.1') {
  console.error(`smoke FAILED: dns-pin: status=${pin.status} stdout=${JSON.stringify(pin.stdout)} stderr=${JSON.stringify(pin.stderr)}`);
  process.exit(1);
}
console.log('dns-pin ok: the pinned name dials 127.0.0.1');

const env = {
  ...inherited,
  DB_HOST: '203.0.113.10',
  DB_SSLMODE: 'disable',
  DB_NAME: 'smoke',
  DB_USER: 'smoke',
  DB_PASSWORD: 'dummy',
};

const child = spawn(process.execPath, [bin], { env, stdio: ['pipe', 'pipe', 'inherit'] });
const pending = new Map([[1, 'initialize'], [2, 'tools/list']]);
let buf = '';
let failed = false;

const fail = (msg) => {
  if (failed) return;
  failed = true;
  console.error(`smoke FAILED: ${msg}`);
  child.kill('SIGKILL');
  process.exit(1);
};
const timer = setTimeout(() => fail('timed out waiting for MCP responses'), 60_000);

child.stdin.on('error', () => {}); // EPIPE if the server dies; reported via 'exit'
const send = (msg) => child.stdin.write(`${JSON.stringify(msg)}\n`);

child.on('exit', (code, signal) => {
  if (pending.size) fail(`server exited early (code=${code}, signal=${signal})`);
});

child.stdout.setEncoding('utf8');
child.stdout.on('data', (chunk) => {
  buf += chunk;
  let nl;
  while ((nl = buf.indexOf('\n')) >= 0) {
    const line = buf.slice(0, nl).trim();
    buf = buf.slice(nl + 1);
    if (!line) continue;
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      fail(`non-JSON on stdout: ${line.slice(0, 200)}`);
      return;
    }
    if (!pending.has(msg.id)) continue;
    if (msg.error) fail(`${pending.get(msg.id)} returned error: ${JSON.stringify(msg.error)}`);
    if (msg.id === 1) {
      const r = msg.result;
      if (msg.jsonrpc !== '2.0') { fail(`initialize: jsonrpc is ${JSON.stringify(msg.jsonrpc)}, want "2.0"`); return; }
      if (!r || typeof r !== 'object') { fail(`initialize: no result object: ${line.slice(0, 200)}`); return; }
      if (typeof r.protocolVersion !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(r.protocolVersion)) {
        fail(`initialize: bad protocolVersion ${JSON.stringify(r.protocolVersion)}`); return;
      }
      if (r.serverInfo?.name !== EXPECT_NAME) {
        fail(`initialize: serverInfo.name is ${JSON.stringify(r.serverInfo?.name)}, want ${JSON.stringify(EXPECT_NAME)}`); return;
      }
      if (typeof r.serverInfo?.version !== 'string' || !r.serverInfo.version) {
        fail(`initialize: serverInfo.version missing: ${JSON.stringify(r.serverInfo)}`); return;
      }
      if (!r.capabilities || typeof r.capabilities !== 'object' || !r.capabilities.tools) {
        fail(`initialize: capabilities.tools missing: ${JSON.stringify(r.capabilities)}`); return;
      }
      const name = r.serverInfo.name;
      console.log(`initialize ok: server=${name} version=${msg.result?.serverInfo?.version} protocol=${msg.result?.protocolVersion}`);
      pending.delete(1);
      send({ jsonrpc: '2.0', method: 'notifications/initialized' });
      send({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
    } else if (msg.id === 2) {
      const tools = (msg.result?.tools ?? []).map((t) => t.name);
      if (JSON.stringify([...tools].sort()) !== JSON.stringify(EXPECT_TOOLS)) {
        fail(`tools/list returned ${JSON.stringify(tools)}, want ${JSON.stringify(EXPECT_TOOLS)}`); return;
      }
      console.log(`tools/list ok: ${tools.join(', ')}`);
      pending.delete(2);
      clearTimeout(timer);
      child.kill('SIGTERM');
      degradedSmoke(msg.result.tools);
    }
  }
});

send({
  jsonrpc: '2.0',
  id: 1,
  method: 'initialize',
  params: {
    protocolVersion: '2025-06-18',
    capabilities: {},
    clientInfo: { name: 'smoke', version: '0.0.0' },
  },
});

/**
 * Degraded mode: a misconfigured server (private DB_HOST) must still list the
 * same tools as DBHub and answer tools/call with CONFIG_ERROR, without ever
 * trying the address. stdin is then closed: it must exit with code 2.
 */
function degradedSmoke(dbhubTools) {
  const bad = spawn(process.execPath, [bin], {
    env: { ...inherited, DB_HOST: '10.0.0.7', DB_SSLMODE: 'disable', DB_NAME: 'smoke', DB_USER: 'smoke', DB_PASSWORD: 'dummy-secret' },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  let out = '';
  let err = '';
  const t = setTimeout(() => fail(`degraded: timed out\nstderr: ${err}`), 30_000);
  bad.stdout.setEncoding('utf8');
  bad.stdout.on('data', (d) => (out += d));
  bad.stderr.setEncoding('utf8');
  bad.stderr.on('data', (d) => (err += d));
  bad.stdin.on('error', () => {});
  bad.stdin.end(
    [
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'smoke', version: '0.0.0' } } },
      { jsonrpc: '2.0', method: 'notifications/initialized' },
      { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
      { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'execute_sql', arguments: { sql: 'SELECT 1' } } },
    ]
      .map((m) => `${JSON.stringify(m)}\n`)
      .join(''),
  );
  bad.on('close', (code) => {
    clearTimeout(t);
    const replies = new Map();
    for (const line of out.split('\n').filter((l) => l.trim())) {
      try {
        const m = JSON.parse(line);
        replies.set(m.id, m);
      } catch {
        fail(`degraded: non-JSON on stdout: ${line.slice(0, 200)}`);
        return;
      }
    }
    const init = replies.get(1)?.result;
    if (!init?.capabilities?.tools || init.protocolVersion !== '2025-06-18') { fail(`degraded: bad initialize: ${JSON.stringify(replies.get(1))}`); return; }
    // instructions: db-mcp's fixed sentence only, never the problem text.
    if (typeof init.instructions !== 'string' || !init.instructions.includes('CONFIG_ERROR') || /10\.0\.0\.7|private/.test(init.instructions)) {
      fail(`degraded: initialize instructions carry problem text: ${JSON.stringify(init.instructions)}`); return;
    }
    const tools = replies.get(2)?.result?.tools;
    if (JSON.stringify(tools) !== JSON.stringify(dbhubTools)) {
      fail(`degraded: tools/list differs from DBHub's:\n${JSON.stringify(tools)}\n${JSON.stringify(dbhubTools)}`); return;
    }
    const call = replies.get(3)?.result;
    let body;
    try {
      body = JSON.parse(call?.content?.[0]?.text ?? '');
    } catch {
      body = undefined;
    }
    if (call?.isError !== true || body?.code !== 'CONFIG_ERROR' || !/private network/.test(body?.error ?? '')) {
      fail(`degraded: tools/call did not return CONFIG_ERROR: ${JSON.stringify(replies.get(3))}`); return;
    }
    if (out.includes('dummy-secret') || err.includes('dummy-secret')) { fail('degraded: the password was printed'); return; }
    if (/starting DBHub|account's privileges/.test(err)) { fail(`degraded: db-mcp went past the host check:\n${err}`); return; }
    if (code !== 2) { fail(`degraded: exit code ${code}, want 2 after stdin closed`); return; }
    console.log(`degraded mode ok: tools/list matches DBHub, tools/call -> CONFIG_ERROR, exit ${code}`);
    console.log(`smoke OK on node ${process.version}`);
  });
}
