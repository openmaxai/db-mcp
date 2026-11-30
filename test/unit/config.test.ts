import { describe, expect, it } from 'vitest';
import { ConfigError, DB_TYPES, DEFAULT_GRANT_CHECK, SUPPORTED_ENV_KEYS, VERIFY_FULL_UNSUPPORTED, describeConfig, hostSyntaxProblem, loadConfig } from '../../src/config.js';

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
    for (const k of found) expect(SUPPORTED_ENV_KEYS as readonly string[]).toContain(k);
  });
});

describe('loadConfig', () => {
  it('applies defaults: mysql, port 3306, sslmode require', () => {
    expect(loadConfig(base)).toEqual({
      type: 'mysql',
      host: 'db.example.com',
      port: 3306,
      database: 'shop',
      user: 'readonly_user',
      password: PASSWORD,
      sslmode: 'require',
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
    const c = loadConfig({ ...base, DB_PORT: '13306', DB_SSLMODE: 'Require' });
    expect(c.port).toBe(13306);
    expect(c.sslmode).toBe('require');
    expect(loadConfig({ ...base, DB_SSLMODE: 'DISABLE' }).sslmode).toBe('disable');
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

  it('rejects sslmode values outside disable | require', () => {
    for (const m of ['verify-ca', 'prefer', 'true']) {
      expect(problems({ ...base, DB_SSLMODE: m })[0]).toMatch(/^DB_SSLMODE must be one of disable \| require \(got/);
    }
  });

  it('refuses verify-full with an explanation (it can not be combined with the pinned address)', () => {
    for (const m of ['verify-full', 'VERIFY-FULL', ' verify-full ']) {
      expect(problems({ ...base, DB_SSLMODE: m })).toEqual([VERIFY_FULL_UNSUPPORTED]);
    }
    expect(VERIFY_FULL_UNSUPPORTED).toMatch(/not supported in this version.*DNS rebinding.*DB_SSLMODE=require/);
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
    expect(s).toBe('type=mysql host=db.example.com port=3306 sslmode=require');
    expect(s).not.toContain(PASSWORD);
    expect(s).not.toContain('readonly_user');
    expect(s).not.toContain('shop');
  });
});
