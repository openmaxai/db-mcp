import { afterEach, describe, expect, it } from 'vitest';
import { clearSecrets, createLineRedactor, redact, registerSecret } from '../../src/redact.js';

const PASSWORD = `p@ss:/#'"w0rd`;

afterEach(() => clearSecrets());

describe('redact', () => {
  it('removes the raw and the percent-encoded password', () => {
    registerSecret(PASSWORD);
    const s = redact(`raw=${PASSWORD} enc=${encodeURIComponent(PASSWORD)}`);
    expect(s).toBe('raw=*** enc=***');
  });

  it('masks credentials in any DSN / URL', () => {
    expect(redact('dsn mysql://root:hunter2@db.example.com:3306/x?sslmode=require')).toBe(
      'dsn mysql://***@db.example.com:3306/x?sslmode=require',
    );
    expect(redact('postgres://u@h/db')).toBe('postgres://***@h/db');
    expect(redact('see https://dbhub.ai/config')).toBe('see https://dbhub.ai/config');
  });

  it('line redactor catches a secret split across chunks', () => {
    registerSecret(PASSWORD);
    const out: string[] = [];
    const r = createLineRedactor((s) => out.push(s));
    r.push('error: password p@ss');
    r.push(`:/#'"w0rd was rejected\nnext `);
    r.push('line');
    r.flush();
    expect(out.join('')).toBe('error: password *** was rejected\nnext line');
  });
});

describe('redact (escaped forms)', () => {
  it('removes the JSON-escaped password too', () => {
    registerSecret(PASSWORD);
    expect(redact(`got ${JSON.stringify(PASSWORD)}`)).toBe('got "***"');
  });
});
