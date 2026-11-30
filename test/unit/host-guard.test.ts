import { describe, expect, it } from 'vitest';
import { HostRejectedError, checkHost, forbiddenAddressReason, pinnableAddress, type LookupFn } from '../../src/host-guard.js';

const fakeDns =
  (table: Record<string, string[]>): LookupFn =>
  async (host) => {
    const ips = table[host];
    if (!ips) throw Object.assign(new Error(`getaddrinfo ENOTFOUND ${host}`), { code: 'ENOTFOUND' });
    return ips.map((address) => ({ address, family: address.includes(':') ? 6 : 4 }));
  };

describe('forbiddenAddressReason', () => {
  it.each([
    ['127.0.0.1', /loopback/],
    ['127.255.0.9', /loopback/],
    ['0.0.0.0', /unspecified/],
    ['10.1.2.3', /private/],
    ['172.16.0.1', /private/],
    ['172.31.255.255', /private/],
    ['192.168.1.10', /private/],
    ['169.254.169.254', /metadata/],
    ['169.254.170.2', /link-local/],
    ['100.100.100.200', /metadata/],
    ['100.64.0.1', /carrier-grade NAT/],
    ['192.0.0.192', /IETF/],
    ['198.18.0.1', /benchmarking/],
    ['224.0.0.1', /multicast/],
    ['255.255.255.255', /reserved/],
    ['::1', /loopback/],
    ['::', /unspecified/],
    ['fe80::1', /link-local/],
    ['fd00:ec2::254', /unique local/],
    ['fc00::1', /unique local/],
    ['ff02::1', /multicast/],
    ['::ffff:127.0.0.1', /loopback.*embedded/],
    ['::ffff:7f00:1', /loopback.*embedded/],
    ['::ffff:169.254.169.254', /metadata.*embedded/],
    ['64:ff9b::a00:1', /private.*embedded/],
    ['2002:c0a8:0101::1', /private.*embedded/],
  ])('rejects %s', (ip, why) => {
    expect(forbiddenAddressReason(ip)).toMatch(why);
  });

  it.each(['8.8.8.8', '1.1.1.1', '47.98.1.1', '172.32.0.1', '100.128.0.1', '203.0.113.10', '2606:4700:4700::1111', '::ffff:8.8.8.8'])(
    'allows public %s',
    (ip) => {
      expect(forbiddenAddressReason(ip)).toBeUndefined();
    },
  );
});

describe('checkHost', () => {
  const dns = fakeDns({
    'db.example.com': ['93.184.216.34', '2606:2800:220:1::1'],
    'v6only.example.com': ['2606:2800:220:1::1'],
    'evil.example.com': ['93.184.216.34', '10.0.0.5'],
    'meta.example.com': ['169.254.169.254'],
    'loop.example.com': ['::1'],
    'empty.example.com': [],
  });

  it('mixed A + AAAA: pins the first IPv4 address, whatever the answer order', async () => {
    await expect(checkHost('db.example.com', dns)).resolves.toEqual({
      addresses: ['93.184.216.34', '2606:2800:220:1::1'],
      pinned: '93.184.216.34',
    });
    const v6first = fakeDns({ 'mixed.example.com': ['2606:2800:220:1::1', '93.184.216.34', '93.184.216.35'] });
    await expect(checkHost('mixed.example.com', v6first)).resolves.toMatchObject({ pinned: '93.184.216.34' });
  });

  it('AAAA-only: pins the IPv6 address (never leaves the name for DBHub to resolve)', async () => {
    await expect(checkHost('v6only.example.com', dns)).resolves.toEqual({
      addresses: ['2606:2800:220:1::1'],
      pinned: '2606:2800:220:1::1',
    });
  });

  it('mixed A + AAAA with one private AAAA is rejected', async () => {
    const d = fakeDns({ 'mix.example.com': ['93.184.216.34', 'fd00:ec2::254'] });
    await expect(checkHost('mix.example.com', d)).rejects.toThrow(/fd00:ec2::254, a unique local/);
  });

  it('pinnableAddress prefers IPv4, skips zone-scoped IPv6, else undefined', () => {
    expect(pinnableAddress(['2606:4700:4700::1111', '1.1.1.1'])).toBe('1.1.1.1');
    expect(pinnableAddress(['2606:4700:4700::1111'])).toBe('2606:4700:4700::1111');
    expect(pinnableAddress(['2606:4700:4700::1111%eth0'])).toBeUndefined();
    expect(pinnableAddress([])).toBeUndefined();
  });

  it('accepts a public IPv4 literal without DNS', async () => {
    const noDns: LookupFn = async () => {
      throw new Error('must not be called');
    };
    await expect(checkHost('8.8.8.8', noDns)).resolves.toEqual({ addresses: ['8.8.8.8'], pinned: '8.8.8.8' });
  });

  it.each([
    ['127.0.0.1', /DB_HOST=127\.0\.0\.1 is a loopback address/],
    ['169.254.169.254', /cloud metadata/],
    ['10.0.0.8', /private network/],
    ['localhost', /local \/ internal name/],
    ['LOCALHOST.', /local \/ internal name/],
    ['db.localhost', /local \/ internal name/],
    ['metadata.google.internal', /local \/ internal name/],
    ['metadata', /local \/ internal name/],
    ['printer.local', /local \/ internal name/],
    ['evil.example.com', /resolves to 10\.0\.0\.5, a private network/],
    ['meta.example.com', /resolves to 169\.254\.169\.254/],
    ['loop.example.com', /resolves to ::1, a loopback/],
    ['missing.example.com', /could not be resolved \(ENOTFOUND\)/],
    ['empty.example.com', /did not resolve to any address/],
  ])('rejects %s', async (host, why) => {
    const p = checkHost(host, dns);
    await expect(p).rejects.toBeInstanceOf(HostRejectedError);
    await expect(checkHost(host, dns)).rejects.toThrow(why);
  });

  it('catches numeric host forms that resolve to loopback', async () => {
    const sys = fakeDns({ '2130706433': ['127.0.0.1'], '0x7f000001': ['127.0.0.1'] });
    await expect(checkHost('2130706433', sys)).rejects.toThrow(/loopback/);
    await expect(checkHost('0x7f000001', sys)).rejects.toThrow(/loopback/);
  });
});
