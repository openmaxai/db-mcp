import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterAll, afterEach, describe, expect, it } from 'vitest';
import { loadConfig } from '../../src/config.js';
import { CHILD_ONLY_ENV, PASSTHROUGH_ENV, childEnv, launchDbhub, resolveDbhub, writeConfig, type PreparedConfig } from '../../src/launcher.js';
import { clearSecrets, registerSecret } from '../../src/redact.js';

const PASSWORD = `p@ss:/#'"w0rd\${HOME}`;
const cfg = loadConfig({
  DB_HOST: '203.0.113.10',
  DB_NAME: 'shop_db',
  DB_USER: 'ro_user_x',
  DB_PASSWORD: PASSWORD,
  // An IP DB_HOST needs disable (verify-full verifies against a name).
  DB_SSLMODE: 'disable',
});
const CA_BUNDLE = readFileSync(new URL('../fixtures/test-ca-bundle.pem', import.meta.url), 'utf8');

const base = mkdtempSync(path.join(os.tmpdir(), 'db-mcp-test-'));
afterAll(() => rmSync(base, { recursive: true, force: true }));
const prepared: PreparedConfig[] = [];
afterEach(() => {
  for (const p of prepared.splice(0)) p.cleanup();
  clearSecrets();
});

const isPosix = process.platform !== 'win32';

describe('writeConfig', () => {
  it.runIf(isPosix)('creates a private 0700 dir with a 0600 dbhub.toml', () => {
    const p = writeConfig(cfg, {}, base);
    prepared.push(p);
    expect(path.dirname(p.file)).toBe(p.dir);
    expect(path.basename(p.file)).toBe('dbhub.toml');
    expect(statSync(p.dir).mode & 0o777).toBe(0o700);
    expect(statSync(p.file).mode & 0o777).toBe(0o600);
  });

  it('keeps the permissions even under a permissive umask', () => {
    const old = process.umask(0);
    try {
      const p = writeConfig(cfg, {}, base);
      prepared.push(p);
      if (isPosix) {
        expect(statSync(p.dir).mode & 0o777).toBe(0o700);
        expect(statSync(p.file).mode & 0o777).toBe(0o600);
      }
    } finally {
      process.umask(old);
    }
  });

  it('never writes the password, user or database name to disk', () => {
    const p = writeConfig(cfg, {}, base);
    prepared.push(p);
    const text = readFileSync(p.file, 'utf8');
    expect(text).not.toContain('p@ss');
    expect(text).not.toContain('ro_user_x');
    expect(text).not.toContain('shop_db');
    expect(text).toContain('password = "${DB_PASSWORD}"');
  });

  it('records the pin (DB_HOST without the trailing dot -> checked address); a name without an address is an error', () => {
    const named = loadConfig({ DB_HOST: 'db.example.com.', DB_NAME: 'x', DB_USER: 'u', DB_PASSWORD: 'p' });
    const p = writeConfig(named, { connectHost: '1.1.1.1' }, base);
    prepared.push(p);
    expect(p.pin).toEqual({ host: 'db.example.com', address: '1.1.1.1' });
    expect(p.caFile).toBeUndefined();
    expect(() => writeConfig(named, {}, base)).toThrow(/checked address for DB_HOST is required/);
    const ipOnly = writeConfig(cfg, {}, base);
    prepared.push(ipOnly);
    expect(ipOnly.pin).toEqual({ host: '203.0.113.10', address: '203.0.113.10' });
  });

  it.runIf(isPosix)('writes DB_SSL_CA as a 0600 ca.pem next to the TOML', () => {
    const withCa = loadConfig({ DB_HOST: 'db.example.com', DB_NAME: 'x', DB_USER: 'u', DB_PASSWORD: 'p', DB_SSL_CA: CA_BUNDLE });
    const p = writeConfig(withCa, { connectHost: '1.1.1.1' }, base);
    prepared.push(p);
    expect(p.caFile).toBe(path.join(p.dir, 'ca.pem'));
    expect(readFileSync(p.caFile!, 'utf8')).toBe(withCa.sslCa!.join(''));
    expect(statSync(p.caFile!).mode & 0o777).toBe(0o600);
  });

  it('cleanup removes the directory and is idempotent', () => {
    const p = writeConfig(cfg, {}, base);
    p.cleanup();
    expect(existsSync(p.dir)).toBe(false);
    expect(() => p.cleanup()).not.toThrow();
  });
});

describe('childEnv', () => {
  it('passes only the allow-listed variables plus DB_USER / DB_NAME / DB_PASSWORD', () => {
    const parent = {
      PATH: '/usr/bin',
      HOME: '/home/x',
      NODE_EXTRA_CA_CERTS: '/etc/ca.pem',
      DSN: 'mysql://root:root@10.0.0.1/x',
      TRANSPORT: 'http',
      PORT: '8080',
      DBHUB_HOST: '0.0.0.0',
      READONLY: 'false',
      MAX_ROWS: '1000000',
      DB_HOST: '10.0.0.1',
      DB_TYPE: 'postgres',
      SSH_HOST: 'jump',
      ANTHROPIC_API_KEY: 'sk-secret',
      NODE_OPTIONS: '--require /tmp/evil.js',
    };
    expect(childEnv(cfg, parent)).toEqual({
      PATH: '/usr/bin',
      HOME: '/home/x',
      NODE_EXTRA_CA_CERTS: '/etc/ca.pem',
      DB_USER: 'ro_user_x',
      DB_NAME: 'shop_db',
      DB_PASSWORD: PASSWORD,
    });
    for (const k of Object.keys(childEnv(cfg, parent))) {
      expect([...PASSTHROUGH_ENV, 'DB_USER', 'DB_NAME', 'DB_PASSWORD']).toContain(k);
    }
  });

  it('adds the DNS pin; DB_SSL_CA replaces an inherited NODE_EXTRA_CA_CERTS', () => {
    const parent = { PATH: '/usr/bin', NODE_EXTRA_CA_CERTS: '/etc/ca.pem' };
    const pin = { host: 'db.example.com', address: '1.1.1.1' };
    expect(childEnv(cfg, parent, { pin })).toMatchObject({ NODE_EXTRA_CA_CERTS: '/etc/ca.pem', DBMCP_PIN_HOST: 'db.example.com', DBMCP_PIN_ADDRESS: '1.1.1.1' });
    expect(childEnv(cfg, parent, { pin, caFile: '/tmp/x/ca.pem' }).NODE_EXTRA_CA_CERTS).toBe('/tmp/x/ca.pem');
    expect(CHILD_ONLY_ENV).toEqual(['DBMCP_PIN_HOST', 'DBMCP_PIN_ADDRESS']);
  });
});

describe('pinned DBHub', () => {
  const pkg = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8'));
  const lock = JSON.parse(readFileSync(new URL('../../package-lock.json', import.meta.url), 'utf8'));

  it('is an exact version, matching the lockfile and the installed copy', () => {
    const want = pkg.dependencies['@bytebase/dbhub'];
    expect(want).toMatch(/^\d+\.\d+\.\d+$/);
    expect(lock.packages['node_modules/@bytebase/dbhub'].version).toBe(want);
    expect(resolveDbhub().version).toBe(want);
    expect(existsSync(resolveDbhub().bin)).toBe(true);
  });

  it('mysql2 (an optional dependency of DBHub) is a pinned direct dependency', () => {
    expect(pkg.dependencies.mysql2).toMatch(/^\d+\.\d+\.\d+$/);
    expect(lock.packages['node_modules/mysql2'].version).toBe(pkg.dependencies.mysql2);
  });
});

/** Minimal newline-delimited JSON-RPC exchange with a child process. */
function rpc(child: ReturnType<typeof launchDbhub>) {
  let buf = '';
  const waiters = new Map<number, (m: any) => void>();
  child.stdout!.setEncoding('utf8');
  child.stdout!.on('data', (d: string) => {
    buf += d;
    let nl;
    while ((nl = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      waiters.get(msg.id)?.(msg);
    }
  });
  let id = 0;
  return {
    request(method: string, params: unknown = {}) {
      const n = ++id;
      return new Promise<any>((resolve) => {
        waiters.set(n, resolve);
        child.stdin!.write(`${JSON.stringify({ jsonrpc: '2.0', id: n, method, params })}\n`);
      });
    },
    notify(method: string) {
      child.stdin!.write(`${JSON.stringify({ jsonrpc: '2.0', method })}\n`);
    },
  };
}

describe('launchDbhub (real DBHub, lazy source, no network)', () => {
  it('serves exactly execute_sql (read-only, 500 rows) and search_objects, and stderr has no credentials', async () => {
    registerSecret(PASSWORD);
    const p = writeConfig(cfg, {}, base);
    prepared.push(p);
    const stderr: string[] = [];
    const child = launchDbhub(cfg, p, { stderr: (s) => stderr.push(s), parentEnv: { PATH: process.env.PATH } });
    try {
      const c = rpc(child);
      const init = await c.request('initialize', {
        protocolVersion: '2025-06-18',
        capabilities: {},
        clientInfo: { name: 'unit', version: '0' },
      });
      expect(init.result.serverInfo.version).toBe(resolveDbhub().version);
      c.notify('notifications/initialized');
      const list = await c.request('tools/list');
      const tools = list.result.tools as { name: string; description: string }[];
      expect(tools.map((t) => t.name).sort()).toEqual(['execute_sql', 'search_objects']);
      const exec = tools.find((t) => t.name === 'execute_sql')!;
      expect(exec.description).toContain('READ-ONLY');
      expect(exec.description).toContain('500 rows');
    } finally {
      child.kill('SIGTERM');
      await new Promise((r) => child.once('exit', r));
    }
    const log = stderr.join('');
    expect(log).toContain('dbhub.toml');
    expect(log).not.toContain('p@ss');
    expect(log).not.toContain(encodeURIComponent(PASSWORD));
    expect(log).not.toContain('ro_user_x');
    expect(log).toMatch(/mysql:\/\/\*\*\*@203\.0\.113\.10:3306/);
  }, 30_000);
});

describe('DBHub connects to the pinned address, whatever DNS says about the host name', () => {
  // A TCP listener standing in for MySQL: it records the peer and hangs up,
  // so the tool call fails, but only after DBHub connected to *this* address.
  async function listener(host: string) {
    const peers: string[] = [];
    const srv = net.createServer((sock) => {
      peers.push(sock.remoteAddress ?? '?');
      sock.destroy();
    });
    await new Promise<void>((r) => srv.listen(0, host, () => r()));
    return { srv, port: (srv.address() as net.AddressInfo).port, peers };
  }

  it.each([
    ['IPv6 (AAAA-only name)', '::1'],
    ['IPv4', '127.0.0.1'],
  ])('%s: DBHub dials the pinned address', async (_label, addr) => {
    const l = await listener(addr);
    try {
      // `.invalid` never resolves (RFC 6761): if DBHub used the name, it could not connect at all.
      const c = loadConfig({ DB_HOST: 'db.rebind.invalid', DB_PORT: String(l.port), DB_NAME: 'x', DB_USER: 'u', DB_PASSWORD: 'p' });
      const p = writeConfig(c, { connectHost: addr }, base);
      prepared.push(p);
      // DBHub gets the name (for certificate verification); dns-pin makes it resolve to the address.
      expect(readFileSync(p.file, 'utf8')).toContain('host = "db.rebind.invalid"');
      const child = launchDbhub(c, p, { stderr: () => {}, parentEnv: { PATH: process.env.PATH } });
      try {
        const r = rpc(child);
        await r.request('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'unit', version: '0' } });
        r.notify('notifications/initialized');
        const res = await r.request('tools/call', { name: 'execute_sql', arguments: { sql: 'SELECT 1' } });
        expect(res.result.isError).toBe(true);
        expect(JSON.stringify(res.result)).not.toMatch(/ENOTFOUND|EAI_AGAIN/);
        expect(l.peers.length).toBeGreaterThan(0);
        expect(l.peers.every((a) => a === addr || a === `::ffff:${addr}`)).toBe(true);
      } finally {
        child.kill('SIGTERM');
        await new Promise((r) => child.once('exit', r));
      }
    } finally {
      l.srv.close();
    }
  }, 30_000);
});

describe('bin entry', () => {
  it('imports nothing but version.ts before the Node.js version check', () => {
    const src = readFileSync(new URL('../../src/index.ts', import.meta.url), 'utf8');
    const staticImports = [...src.matchAll(/^import .* from '([^']+)';$/gm)].map((m) => m[1]);
    expect(staticImports).toEqual(['./version.js']);
    expect(src.indexOf('nodeVersionProblem(process.versions.node)')).toBeLessThan(src.indexOf("await import('./main.js')"));
  });
});
