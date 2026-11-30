import toml from '@iarna/toml';
import { describe, expect, it } from 'vitest';
import { loadConfig } from '../../src/config.js';
import { GUARDRAILS, buildToml, dbhubHost, tomlString } from '../../src/toml.js';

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
      id: 'default',
      type: 'mysql',
      host: 'db.example.com',
      port: 3306,
      database: '${DB_NAME}',
      user: '${DB_USER}',
      password: '${DB_PASSWORD}',
      sslmode: 'verify-full',
      connection_timeout: 15,
      query_timeout: 30,
      pool_max_connections: 2,
      lazy: true,
    });
  });

  it('exposes only execute_sql (readonly, max_rows 500) and search_objects', () => {
    expect(doc.tools).toEqual([
      { name: 'execute_sql', source: 'default', readonly: true, max_rows: 500 },
      { name: 'search_objects', source: 'default' },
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
});
