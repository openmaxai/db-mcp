import toml from '@iarna/toml';
import { describe, expect, it } from 'vitest';
import { loadConfig } from '../../src/config.js';
import { GUARDRAILS, MYSQL_TIMEZONE, SOURCE_DESCRIPTION, buildToml, dbhubHost, sourceId, tomlString } from '../../src/toml.js';

const PASSWORD = `p@ss:/#'"w0rd\${HOME}\\`;
const cfg = loadConfig({
  DB_HOST: 'db.example.com',
  DB_NAME: `shop's "db" #1`,
  DB_USER: `ro@user:/#'"`,
  DB_PASSWORD: PASSWORD,
});

type Parsed = { sources: Record<string, unknown>[]; tools: Record<string, unknown>[] };
const parse = (s: string) => toml.parse(s) as unknown as Parsed;

describe('tomlString', () => {
  it('round-trips awkward strings through a TOML parser', () => {
    const samples = [
      `p@ss:/#'"w0rd`,
      'back\\slash',
      'tab\tnew\nline\rcr',
      '\u0000\u0001\u001f\u007f\b\f',
      '${DB_PASSWORD}',
      '"""',
      "'''",
      '中文 密码 🔒',
      '',
    ];
    for (const s of samples) {
      const doc = parse(`v = ${tomlString(s)}`) as unknown as { v: string };
      expect(doc.v).toBe(s);
    }
  });

  it('never produces a raw newline or unescaped quote', () => {
    const out = tomlString('a"\nb');
    expect(out).toBe('"a\\"\\nb"');
  });
});

describe('buildToml', () => {
  const text = buildToml(cfg, { version: '0.1.0' });
  const doc = parse(text);

  it('defines exactly one MySQL source with the fixed guardrails', () => {
    expect(doc.sources).toHaveLength(1);
    expect(doc.sources[0]).toEqual({
      id: 'db.example.com',
      description: SOURCE_DESCRIPTION,
      type: 'mysql',
      host: 'db.example.com',
      port: 3306,
      database: '${DB_NAME}',
      user: '${DB_USER}',
      password: '${DB_PASSWORD}',
      sslmode: 'verify-full',
      timezone: 'Z',
      connection_timeout: 15,
      query_timeout: 30,
      pool_max_connections: 2,
      lazy: true,
    });
  });

  it('exposes only execute_sql (readonly, max_rows 500) and search_objects', () => {
    expect(doc.tools).toEqual([
      { name: 'execute_sql', source: 'db.example.com', readonly: true, max_rows: 500 },
      { name: 'search_objects', source: 'db.example.com' },
    ]);
    expect(GUARDRAILS).toMatchObject({
      readonly: true,
      maxRows: 500,
      queryTimeoutSeconds: 30,
      connectionTimeoutSeconds: 15,
      poolMaxConnections: 2,
      lazy: true,
    });
    expect(Object.isFrozen(GUARDRAILS)).toBe(true);
  });

  it('references the password only as ${DB_PASSWORD} and keeps user/database off disk', () => {
    expect(text).not.toContain(PASSWORD);
    expect(text).not.toContain('p@ss');
    expect(text).not.toContain(encodeURIComponent(PASSWORD));
    expect(text).not.toContain('ro@user');
    expect(text).not.toContain('shop');
    expect(text.match(/\$\{DB_PASSWORD\}/g)).toHaveLength(1);
  });

  it('writes the DB_HOST name (the certificate is verified against it; DBHub can only resolve it to the pinned address), port and sslmode', () => {
    const c = loadConfig({ ...{ DB_HOST: 'db.example.com.', DB_NAME: 'x', DB_USER: 'u', DB_PASSWORD: 'p' }, DB_PORT: '3307', DB_SSLMODE: 'disable' });
    const d = parse(buildToml(c));
    expect(d.sources[0]).toMatchObject({ host: 'db.example.com', port: 3307, sslmode: 'disable' });
    const ip = loadConfig({ DB_HOST: '93.184.216.34', DB_NAME: 'x', DB_USER: 'u', DB_PASSWORD: 'p', DB_SSLMODE: 'disable' });
    expect(parse(buildToml(ip)).sources[0].host).toBe('93.184.216.34');
  });

  it('dbhubHost brackets IPv6 addresses (DBHub puts host into a DSN unbracketed)', () => {
    expect(dbhubHost('2606:2800:220:1::1')).toBe('[2606:2800:220:1::1]');
    expect(dbhubHost('93.184.216.34')).toBe('93.184.216.34');
    expect(dbhubHost('::ffff:93.184.216.34')).toBe('[::ffff:93.184.216.34]');
  });

  it('cannot be influenced by guardrail-looking env vars', () => {
    const c = loadConfig({ DB_HOST: 'db.example.com', DB_NAME: 'x', DB_USER: 'u', DB_PASSWORD: 'p', MAX_ROWS: '99999', READONLY: 'false' });
    const d = parse(buildToml(c));
    expect(d.tools[0]).toMatchObject({ readonly: true, max_rows: 500 });
  });

  it('sets mysql2 timezone "Z" so DATETIME / DATE keep their stored digits (QA #6), whatever the sslmode or host', () => {
    expect(MYSQL_TIMEZONE).toBe('Z');
    for (const env of [
      { DB_HOST: 'db.example.com' },
      { DB_HOST: '93.184.216.34', DB_SSLMODE: 'disable' },
      { DB_HOST: 'db.example.com', DB_SSLMODE: 'disable', DB_PORT: '4000' },
    ]) {
      const d = parse(buildToml(loadConfig({ DB_NAME: 'x', DB_USER: 'u', DB_PASSWORD: 'p', ...env })));
      expect(d.sources[0].timezone, env.DB_HOST).toBe('Z');
    }
    // A value DBHub 2.1.0 accepts (chunk-RWDX2K4G.js: local | Z | +hh:mm), written exactly once.
    expect(MYSQL_TIMEZONE).toMatch(/^(?:local|Z|[+-]\d\d:\d\d)$/);
    expect(text.match(/^timezone = /gm)).toHaveLength(1);
  });

  it('does not set a session time_zone (no [sources.session] / init SQL)', () => {
    expect(text).not.toMatch(/time_zone|\[sources\.session\]|init_sql/i);
  });

  it('the TZ of the db-mcp process does not change the generated config', () => {
    const before = process.env.TZ;
    try {
      process.env.TZ = 'Asia/Shanghai';
      const a = buildToml(cfg);
      process.env.TZ = 'America/Los_Angeles';
      expect(buildToml(cfg)).toBe(a);
    } finally {
      if (before === undefined) delete process.env.TZ;
      else process.env.TZ = before;
    }
  });

  it('names the source after DB_HOST (not "default"); every tool references it', () => {
    const c = loadConfig({ DB_HOST: 'gateway01.ap-southeast-1.prod.aws.tidbcloud.com.', DB_NAME: 'x', DB_USER: 'u', DB_PASSWORD: 'p' });
    const d = parse(buildToml(c));
    expect(d.sources[0].id).toBe('gateway01.ap-southeast-1.prod.aws.tidbcloud.com');
    expect(d.tools.map((t) => t.source)).toEqual([d.sources[0].id, d.sources[0].id]);
    const ip = loadConfig({ DB_HOST: '93.184.216.34', DB_NAME: 'x', DB_USER: 'u', DB_PASSWORD: 'p', DB_SSLMODE: 'disable' });
    expect(parse(buildToml(ip)).sources[0].id).toBe('93.184.216.34');
  });
});

describe('sourceId', () => {
  it('keeps host-name characters, drops a trailing dot and replaces anything else', () => {
    expect(sourceId('db.example.com')).toBe('db.example.com');
    expect(sourceId('db.example.com.')).toBe('db.example.com');
    expect(sourceId('my_db-1.example.com')).toBe('my_db-1.example.com');
    expect(sourceId('a${DB_PASSWORD}"b\nc')).toBe('a__DB_PASSWORD__b_c');
    expect(sourceId('')).toBe('database');
    expect(sourceId('x'.repeat(300))).toHaveLength(253);
  });
});

describe('SOURCE_DESCRIPTION (tells the model the Z of DATETIME / DATE is formatting only)', () => {
  it('says so, and is fixed text DBHub will not interpolate', () => {
    expect(SOURCE_DESCRIPTION).toMatch(/DATETIME and DATE/);
    expect(SOURCE_DESCRIPTION).toMatch(/do not convert them to another time zone/);
    expect(SOURCE_DESCRIPTION).not.toContain('${');
  });
});
