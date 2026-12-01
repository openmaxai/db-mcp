import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  ConfigError,
  DB_TYPES,
  DEFAULT_GRANT_CHECK,
  REQUIRE_UNSUPPORTED,
  SUPPORTED_ENV_KEYS,
  VERIFY_NEEDS_HOST_NAME,
  describeConfig,
  hostSyntaxProblem,
  loadConfig,
  parseCaBundle,
} from '../../src/config.js';
import { CHILD_ONLY_ENV, PASSTHROUGH_ENV } from '../../src/launcher.js';

const CA_BUNDLE = readFileSync(new URL('../fixtures/test-ca-bundle.pem', import.meta.url), 'utf8');
const CA_PEMS = [...CA_BUNDLE.matchAll(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----\n/g)].map((m) => m[0]);

const PASSWORD = `p@ss:/#'"w0rd\${HOME}`;
const base = {
  DB_HOST: 'db.example.com',
  DB_NAME: 'shop',
  DB_USER: 'readonly_user',
  DB_PASSWORD: PASSWORD,
};

function problems(env: Record<string, string | undefined>): string[] {
  try {
    loadConfig(env);
  } catch (err) {
    expect(err).toBeInstanceOf(ConfigError);
    expect((err as Error).message).not.toContain(PASSWORD);
    return (err as ConfigError).problems;
  }
  throw new Error('expected a ConfigError');
}

describe('env key naming (platform credential detection)', () => {
  it('exactly one supported env key contains a credential token, and it is DB_PASSWORD', () => {
    const tokens = ['TOKEN', 'KEY', 'SECRET', 'PASSWORD', 'PAT', 'AUTHORIZATION'];
    const hits = SUPPORTED_ENV_KEYS.filter((k) => tokens.some((t) => k.toUpperCase().includes(t)));
    expect(hits).toEqual(['DB_PASSWORD']);
  });

  it('every env key read by the source is declared in SUPPORTED_ENV_KEYS', async () => {
    const { readdir, readFile } = await import('node:fs/promises');
    const dir = new URL('../../src/', import.meta.url);
    const found = new Set<string>();
    for (const f of await readdir(dir)) {
      const src = await readFile(new URL(f, dir), 'utf8');
      for (const m of src.matchAll(/(?:env|process\.env)\.([A-Z0-9_]+)/g)) found.add(m[1]);
      for (const m of src.matchAll(/str\(env, '([A-Z0-9_]+)'\)/g)) found.add(m[1]);
    }
    expect(found.size).toBeGreaterThan(5);
    // Variables db-mcp only sets for (or passes through to) the DBHub child are not configuration.
    const childOnly = new Set<string>([...CHILD_ONLY_ENV, ...PASSTHROUGH_ENV]);
    for (const k of found) if (!childOnly.has(k)) expect(SUPPORTED_ENV_KEYS as readonly string[]).toContain(k);
  });
});

describe('loadConfig', () => {
  it('applies defaults: mysql, port 3306, sslmode verify-full, no extra CA', () => {
    expect(loadConfig(base)).toEqual({
      type: 'mysql',
      host: 'db.example.com',
      port: 3306,
      database: 'shop',
      user: 'readonly_user',
      password: PASSWORD,
      sslmode: 'verify-full',
      grantCheck: 'warn',
    });
  });

  it('DB_MCP_GRANT_CHECK: warn (default, owner decision) or refuse (opt-in), anything else is a config error', () => {
    expect(DEFAULT_GRANT_CHECK).toBe('warn');
    expect(loadConfig(base).grantCheck).toBe('warn');
    expect(loadConfig({ ...base, DB_MCP_GRANT_CHECK: '' }).grantCheck).toBe('warn');
    expect(loadConfig({ ...base, DB_MCP_GRANT_CHECK: 'WARN' }).grantCheck).toBe('warn');
    expect(loadConfig({ ...base, DB_MCP_GRANT_CHECK: ' refuse ' }).grantCheck).toBe('refuse');
    expect(loadConfig({ ...base, DB_MCP_GRANT_CHECK: 'REFUSE' }).grantCheck).toBe('refuse');
    expect(problems({ ...base, DB_MCP_GRANT_CHECK: 'off' })).toEqual(['DB_MCP_GRANT_CHECK must be one of refuse | warn (got "off")']);
  });

  it('an empty DB_PORT (form left blank) uses the default port', () => {
    expect(loadConfig({ ...base, DB_PORT: '' }).port).toBe(3306);
    expect(loadConfig({ ...base, DB_PORT: '  ' }).port).toBe(3306);
    expect(loadConfig({ ...base, DB_TYPE: 'MySQL' }).type).toBe('mysql');
  });

  it('accepts an explicit port and sslmode', () => {
    const c = loadConfig({ ...base, DB_PORT: '13306', DB_SSLMODE: 'Verify-Full' });
    expect(c.port).toBe(13306);
    expect(c.sslmode).toBe('verify-full');
    expect(loadConfig({ ...base, DB_SSLMODE: 'DISABLE' }).sslmode).toBe('disable');
    expect(loadConfig({ ...base, DB_SSLMODE: '' }).sslmode).toBe('verify-full');
  });

  it('rejects invalid ports', () => {
    for (const p of ['0', '65536', '-1', '3306.5', '33o6', '1e3', '0x10']) {
      expect(problems({ ...base, DB_PORT: p })[0]).toMatch(/^DB_PORT must be an integer between 1 and 65535/);
    }
  });

  it('PostgreSQL is known but not enabled in this version; unknown types are rejected', () => {
    expect(DB_TYPES.postgres.defaultPort).toBe(5432);
    expect(problems({ ...base, DB_TYPE: 'postgres' })).toEqual([
      'DB_TYPE=postgres is not supported in this version of db-mcp (supported: mysql)',
    ]);
    expect(problems({ ...base, DB_TYPE: 'oracle' })[0]).toMatch(/^DB_TYPE must be one of mysql/);
  });

  it('rejects sslmode values outside verify-full | disable', () => {
    for (const m of ['verify-ca', 'prefer', 'true']) {
      expect(problems({ ...base, DB_SSLMODE: m })[0]).toMatch(/^DB_SSLMODE must be one of verify-full \| disable \(got/);
    }
  });

  it('refuses require (TLS without certificate verification) with an explanation', () => {
    for (const m of ['require', 'REQUIRE', ' require ']) {
      expect(problems({ ...base, DB_SSLMODE: m })).toEqual([REQUIRE_UNSUPPORTED]);
    }
    expect(REQUIRE_UNSUPPORTED).toMatch(/not supported.*always verifies.*verify-full.*DB_SSL_CA.*disable/);
  });

  it('verify-full needs a host name: an IPv4 DB_HOST is refused unless DB_SSLMODE=disable', () => {
    expect(problems({ ...base, DB_HOST: '8.8.8.8' })).toEqual([VERIFY_NEEDS_HOST_NAME]);
    expect(problems({ ...base, DB_HOST: '8.8.8.8.' })).toEqual([VERIFY_NEEDS_HOST_NAME]);
    expect(loadConfig({ ...base, DB_HOST: '8.8.8.8', DB_SSLMODE: 'disable' }).host).toBe('8.8.8.8');
  });

  it('lists every missing required value at once', () => {
    expect(problems({})).toEqual([
      'DB_HOST is required (the public host name or IP address of your database)',
      'DB_NAME is required (the database / schema to query)',
      'DB_USER is required (use a read-only database account)',
      'DB_PASSWORD is required (the password of the read-only database account)',
    ]);
  });

  it('does not trim the password', () => {
    expect(loadConfig({ ...base, DB_PASSWORD: '  spaced  ' }).password).toBe('  spaced  ');
  });

  it('rejects control characters in user and database names', () => {
    expect(problems({ ...base, DB_USER: 'a\nb' })).toEqual(['DB_USER must not contain control characters']);
    expect(problems({ ...base, DB_NAME: 'a\u0001b' })).toEqual(['DB_NAME must not contain control characters']);
  });

  it('ignores env vars that look like guardrail overrides', () => {
    const c = loadConfig({ ...base, MAX_ROWS: '100000', READONLY: 'false', DB_MAX_ROWS: '1', DB_QUERY_TIMEOUT: '999' });
    expect(Object.keys(c).sort()).toEqual(['database', 'grantCheck', 'host', 'password', 'port', 'sslmode', 'type', 'user']);
  });
});

describe('DB_SSL_CA', () => {
  it('accepts PEM text with one or more certificates', () => {
    expect(loadConfig({ ...base, DB_SSL_CA: CA_BUNDLE }).sslCa).toEqual(CA_PEMS);
    expect(loadConfig({ ...base, DB_SSL_CA: CA_PEMS[0] }).sslCa).toEqual([CA_PEMS[0]]);
  });

  it('accepts a PEM whose newlines a form turned into spaces or a literal \\n', () => {
    expect(loadConfig({ ...base, DB_SSL_CA: CA_BUNDLE.replace(/\n/g, ' ') }).sslCa).toEqual(CA_PEMS);
    expect(loadConfig({ ...base, DB_SSL_CA: CA_BUNDLE.replace(/\n/g, '\\n') }).sslCa).toEqual(CA_PEMS);
    expect(loadConfig({ ...base, DB_SSL_CA: CA_BUNDLE.replace(/\n/g, '\r\n') }).sslCa).toEqual(CA_PEMS);
  });

  it('accepts the path of a PEM file; an unreadable path is a config error', () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'db-mcp-ca-'));
    try {
      const file = path.join(dir, 'bundle.pem');
      writeFileSync(file, CA_BUNDLE);
      expect(loadConfig({ ...base, DB_SSL_CA: file }).sslCa).toEqual(CA_PEMS);
      expect(problems({ ...base, DB_SSL_CA: path.join(dir, 'missing.pem') })).toEqual([
        'DB_SSL_CA must be PEM text or the path of a readable PEM file (could not read the file: ENOENT)',
      ]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('rejects text without a certificate and a corrupted certificate', () => {
    expect(problems({ ...base, DB_SSL_CA: '-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----' })[0]).toMatch(/contains no PEM certificate/);
    const broken = CA_PEMS[0].replace(/\n[A-Za-z0-9+/]{10}/, '\n!!!!!!!!!!');
    expect(problems({ ...base, DB_SSL_CA: broken })).toEqual(['DB_SSL_CA: certificate 1 is not a valid PEM certificate']);
    expect(parseCaBundle(`${CA_PEMS[0]}${broken}`)).toEqual({ problem: 'DB_SSL_CA: certificate 2 is not a valid PEM certificate' });
  });

  it('is a config error together with DB_SSLMODE=disable; an empty value means unset', () => {
    expect(problems({ ...base, DB_SSLMODE: 'disable', DB_SSL_CA: CA_BUNDLE })).toEqual([
      'DB_SSL_CA is set but DB_SSLMODE=disable: remove DB_SSL_CA, or use DB_SSLMODE=verify-full',
    ]);
    expect(loadConfig({ ...base, DB_SSL_CA: '  ' }).sslCa).toBeUndefined();
  });
});

describe('DB_HOST syntax', () => {
  it('accepts host names and IPv4 addresses', () => {
    for (const h of ['db.example.com', 'rm-abc_123.mysql.rds.aliyuncs.com', 'x', 'db.example.com.', '8.8.8.8']) {
      expect(hostSyntaxProblem(h), h).toBeUndefined();
    }
  });

  it('rejects URLs / DSNs without echoing credentials', () => {
    const p = problems({ ...base, DB_HOST: `mysql://root:${encodeURIComponent('hunter2')}@db.example.com/x` });
    expect(p[0]).toMatch(/not a URL\/DSN/);
    expect(p[0]).not.toContain('hunter2');
  });

  it('never echoes a URL-shaped or "@" DB_HOST, even when the password has "/" or "@" (stderr and agent text)', () => {
    for (const [host, secret] of [
      ['mysql://app:Hunter/2pass@db.example.com:3306/shop', 'Hunter/2pass'],
      ['mysql://app:p@ss@db.example.com/shop', 'p@ss'],
      ['MYSQL://app:x/y@z@db.example.com', 'x/y@z'],
      ['mysql://db.example.com/shop?user=app&password=Hunter2', 'Hunter2'],
      ['//app:Hunter/2@db.example.com', 'Hunter/2'],
      ['app:Hunter/2pass@db.example.com', 'Hunter/2pass'],
      ['@Hunter2pass', 'Hunter2pass'],
    ]) {
      let err: ConfigError | undefined;
      try {
        loadConfig({ ...base, DB_HOST: host, DB_PASSWORD: 'unrelated' });
      } catch (e) {
        err = e as ConfigError;
      }
      expect(err, host).toBeInstanceOf(ConfigError);
      for (const out of [err!.message, err!.agentMessage]) {
        expect(out, host).not.toContain(secret);
        expect(out, host).not.toContain(host);
      }
    }
  });

  it('agent text drops every "(got ...)" echo; stderr keeps the masked echo', () => {
    let err: ConfigError | undefined;
    try {
      loadConfig({ DB_HOST: 'db example', DB_NAME: 'x', DB_USER: 'u', DB_PASSWORD: 'pw', DB_PORT: 'abc', DB_SSLMODE: 'nope', DB_TYPE: 'oracle', DB_MCP_GRANT_CHECK: 'maybe' });
    } catch (e) {
      err = e as ConfigError;
    }
    expect(err!.problems.filter((p) => p.includes('(got '))).toHaveLength(5);
    expect(err!.agentProblems).toHaveLength(err!.problems.length);
    expect(err!.agentMessage).not.toContain('(got ');
    for (const v of ['db example', 'abc', 'nope', 'oracle', 'maybe']) expect(err!.agentMessage).not.toContain(`"${v}"`);
    expect(err!.agentMessage).toContain('DB_PORT must be an integer between 1 and 65535');
  });

  it('rejects user@host, host:port, IPv6 literals and junk', () => {
    expect(hostSyntaxProblem('root@db.example.com')).toMatch(/must not contain "@"/);
    expect(hostSyntaxProblem('db.example.com:3306')).toMatch(/set DB_PORT instead/);
    expect(hostSyntaxProblem('::1')).toMatch(/IPv6 address literals are not supported/);
    expect(hostSyntaxProblem('[2001:db8::1]')).toMatch(/IPv6 address literals are not supported/);
    for (const h of ['db example.com', 'db/x', 'a..b', '-db.example.com', 'db;drop', '${DB_PASSWORD}', 'a'.repeat(254)]) {
      expect(hostSyntaxProblem(h), h).toBeDefined();
    }
  });
});

describe('describeConfig', () => {
  it('never includes the password, user or database name', () => {
    const s = describeConfig(loadConfig(base));
    expect(s).toBe('type=mysql host=db.example.com port=3306 sslmode=verify-full');
    expect(describeConfig(loadConfig({ ...base, DB_SSL_CA: CA_BUNDLE }))).toBe('type=mysql host=db.example.com port=3306 sslmode=verify-full ssl_ca=custom(2)');
    expect(s).not.toContain(PASSWORD);
    expect(s).not.toContain('readonly_user');
    expect(s).not.toContain('shop');
  });
});
