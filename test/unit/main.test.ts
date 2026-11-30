import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { LookupFn } from '../../src/host-guard.js';
import { main } from '../../src/main.js';
import { clearSecrets } from '../../src/redact.js';

const PASSWORD = `p@ss:/#'"w0rd`;
let stderr: string[];

beforeEach(() => {
  stderr = [];
  vi.spyOn(process.stderr, 'write').mockImplementation((chunk: string | Uint8Array) => {
    stderr.push(String(chunk));
    return true;
  });
});
afterEach(() => {
  vi.restoreAllMocks();
  clearSecrets();
});

const dns: LookupFn = async (host) => {
  if (host === 'internal.example.com') return [{ address: '10.0.0.7', family: 4 }];
  throw Object.assign(new Error('nope'), { code: 'ENOTFOUND' });
};

describe('main (startup failures)', () => {
  it('exits 2 on invalid config and never prints the password', async () => {
    const code = await main({
      env: { DB_HOST: 'db.example.com', DB_PASSWORD: PASSWORD, DB_PORT: PASSWORD, DB_SSLMODE: PASSWORD.toUpperCase(), DB_TYPE: PASSWORD },
      lookup: dns,
    });
    expect(code).toBe(2);
    const log = stderr.join('');
    expect(log).toContain('Invalid db-mcp configuration');
    expect(log).toContain('DB_NAME is required');
    expect(log).toContain('DB_PORT must be an integer');
    expect(log).not.toContain(PASSWORD);
    expect(log.toLowerCase()).not.toContain('p@ss');
    expect(log).toContain('(hidden: same as DB_PASSWORD)');
  });

  it('exits 2 when the host resolves to a private address, without printing credentials', async () => {
    const code = await main({
      env: { DB_HOST: 'internal.example.com', DB_NAME: 'shop', DB_USER: 'ro', DB_PASSWORD: PASSWORD },
      lookup: dns,
    });
    expect(code).toBe(2);
    const log = stderr.join('');
    expect(log).toMatch(/resolves to 10\.0\.0\.7, a private network/);
    expect(log).not.toContain(PASSWORD);
  });

  it('exits 2 for loopback and metadata literals', async () => {
    for (const host of ['127.0.0.1', '169.254.169.254', 'localhost']) {
      stderr = [];
      const code = await main({ env: { DB_HOST: host, DB_NAME: 'x', DB_USER: 'u', DB_PASSWORD: PASSWORD }, lookup: dns });
      expect(code, host).toBe(2);
      expect(stderr.join('')).not.toContain(PASSWORD);
    }
  });

  it('exits 2 when the host cannot be resolved', async () => {
    const code = await main({ env: { DB_HOST: 'nx.example.com', DB_NAME: 'x', DB_USER: 'u', DB_PASSWORD: PASSWORD }, lookup: dns });
    expect(code).toBe(2);
    expect(stderr.join('')).toMatch(/could not be resolved \(ENOTFOUND\)/);
  });
});
