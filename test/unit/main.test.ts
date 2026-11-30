import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { LookupFn } from '../../src/host-guard.js';
import { loadConfig } from '../../src/config.js';
import { main, resolveConnectHost } from '../../src/main.js';
import { buildToml } from '../../src/toml.js';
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

describe('DNS pinning (rebinding)', () => {
  /** First answer public, every later answer loopback: a rebinding name. */
  function rebinding(first: { address: string; family: number }[]): LookupFn & { calls: number } {
    const fn = (async () => {
      fn.calls++;
      return fn.calls === 1 ? first : [{ address: '127.0.0.1', family: 4 }];
    }) as unknown as LookupFn & { calls: number };
    fn.calls = 0;
    return fn;
  }
  const env = { DB_HOST: 'rebind.example.com', DB_NAME: 'x', DB_USER: 'u', DB_PASSWORD: PASSWORD };

  it('AAAA-only name: the TOML gets the checked IPv6 address, not the name; DNS is asked once', async () => {
    const lookup = rebinding([{ address: '2606:4700:4700::1111', family: 6 }]);
    const host = await resolveConnectHost('rebind.example.com', { lookup });
    expect(host).toBe('2606:4700:4700::1111');
    const text = buildToml(loadConfig(env), { connectHost: host });
    expect(text).toContain('host = "[2606:4700:4700::1111]"');
    expect(text).not.toContain('rebind.example.com');
    expect(lookup.calls).toBe(1);
  });

  it('mixed A + AAAA: the TOML gets the checked IPv4 address', async () => {
    const lookup = rebinding([
      { address: '2606:4700:4700::1111', family: 6 },
      { address: '1.1.1.1', family: 4 },
    ]);
    const host = await resolveConnectHost('rebind.example.com', { lookup });
    expect(host).toBe('1.1.1.1');
    expect(buildToml(loadConfig(env), { connectHost: host })).toContain('host = "1.1.1.1"');
    expect(lookup.calls).toBe(1);
  });

  it('a public IPv4 literal is used as is, without DNS', async () => {
    const lookup = rebinding([]);
    await expect(resolveConnectHost('1.1.1.1', { lookup })).resolves.toBe('1.1.1.1');
    expect(lookup.calls).toBe(0);
  });

  it('verify-full is refused at startup (exit 2), before any DNS lookup', async () => {
    const lookup = rebinding([{ address: '1.1.1.1', family: 4 }]);
    const code = await main({ env: { ...env, DB_SSLMODE: 'verify-full' }, lookup });
    expect(code).toBe(2);
    expect(stderr.join('')).toMatch(/DB_SSLMODE=verify-full is not supported in this version/);
    expect(lookup.calls).toBe(0);
  });
});

describe('privilege check at startup', () => {
  const publicDns: LookupFn = async () => [{ address: '1.1.1.1', family: 4 }];
  const env = { DB_HOST: 'db.example.com', DB_NAME: 'shop', DB_USER: 'u', DB_PASSWORD: PASSWORD };

  const refuse = { ...env, DB_MCP_GRANT_CHECK: 'refuse' };

  it('refuse (opt-in): a write-capable account exits 2 before DBHub starts; the password is never printed', async () => {
    let seenHost = '';
    const code = await main({
      env: refuse,
      lookup: publicDns,
      fetchGrants: async (_cfg, host) => {
        seenHost = host;
        return { grants: ['GRANT USAGE ON *.* TO `u`@`%`', 'GRANT ALL PRIVILEGES ON `shop`.* TO `u`@`%`'], mandatoryRoles: '' };
      },
    });
    expect(code).toBe(2);
    expect(seenHost).toBe('1.1.1.1');
    const log = stderr.join('');
    expect(log).toContain('ALL PRIVILEGES ON `shop`.*');
    expect(log).toContain('refuses to start');
    expect(log).not.toContain('starting DBHub');
    expect(log).not.toContain(PASSWORD);
  });

  it('refuse: a connection error during the check exits 2; a password echoed in the driver error is redacted', async () => {
    const code = await main({
      env: refuse,
      lookup: publicDns,
      fetchGrants: async () => {
        throw Object.assign(new Error(`boom ${PASSWORD}`), { code: 'ECONNREFUSED' });
      },
    });
    expect(code).toBe(2);
    const log = stderr.join('');
    expect(log).toMatch(/Could not check the database account's privileges \(ECONNREFUSED/);
    expect(log).not.toContain(PASSWORD);
  });
});
