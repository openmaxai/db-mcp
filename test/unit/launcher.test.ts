import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, afterEach, describe, expect, it } from 'vitest';
import { loadConfig } from '../../src/config.js';
import { PASSTHROUGH_ENV, childEnv, launchDbhub, resolveDbhub, writeConfig, type PreparedConfig } from '../../src/launcher.js';
import { clearSecrets, registerSecret } from '../../src/redact.js';

const PASSWORD = `p@ss:/#'"w0rd\${HOME}`;
const cfg = loadConfig({
  DB_HOST: '203.0.113.10',
  DB_NAME: 'shop_db',
  DB_USER: 'ro_user_x',
  DB_PASSWORD: PASSWORD,
});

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
    const child = launchDbhub(cfg, p, { stdio: 'pipe', stderr: (s) => stderr.push(s), parentEnv: { PATH: process.env.PATH } });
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

describe('bin entry', () => {
  it('imports nothing but version.ts before the Node.js version check', () => {
    const src = readFileSync(new URL('../../src/index.ts', import.meta.url), 'utf8');
    const staticImports = [...src.matchAll(/^import .* from '([^']+)';$/gm)].map((m) => m[1]);
    expect(staticImports).toEqual(['./version.js']);
    expect(src.indexOf('nodeVersionProblem(process.versions.node)')).toBeLessThan(src.indexOf("await import('./main.js')"));
  });
});
