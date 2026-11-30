/**
 * Refuse database hosts that point back into the machine or network the agent
 * runs on: loopback, private (RFC 1918 / ULA), link-local, CGNAT, cloud
 * metadata endpoints and other non-routable ranges. The database must be
 * reachable over the public internet; private / tunnelled databases are out of
 * scope for this version.
 *
 * Both the literal DB_HOST and every address it resolves to are checked.
 */

import { BlockList, isIP } from 'node:net';
import dns from 'node:dns';

export class HostRejectedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'HostRejectedError';
  }
}

interface Range {
  net: string;
  prefix: number;
  why: string;
}

const V4_RANGES: Range[] = [
  { net: '0.0.0.0', prefix: 8, why: '"this network" / unspecified' },
  { net: '10.0.0.0', prefix: 8, why: 'private network (RFC 1918)' },
  { net: '100.64.0.0', prefix: 10, why: 'carrier-grade NAT / cloud metadata (e.g. 100.100.100.200)' },
  { net: '127.0.0.0', prefix: 8, why: 'loopback' },
  { net: '169.254.0.0', prefix: 16, why: 'link-local / cloud metadata (e.g. 169.254.169.254)' },
  { net: '172.16.0.0', prefix: 12, why: 'private network (RFC 1918)' },
  { net: '192.0.0.0', prefix: 24, why: 'IETF protocol assignments' },
  { net: '192.168.0.0', prefix: 16, why: 'private network (RFC 1918)' },
  { net: '198.18.0.0', prefix: 15, why: 'benchmarking network' },
  { net: '224.0.0.0', prefix: 4, why: 'multicast' },
  { net: '240.0.0.0', prefix: 4, why: 'reserved / broadcast' },
];

const V6_RANGES: Range[] = [
  { net: '::', prefix: 128, why: 'unspecified' },
  { net: '::1', prefix: 128, why: 'loopback' },
  { net: '100::', prefix: 64, why: 'discard prefix' },
  { net: 'fc00::', prefix: 7, why: 'unique local / private (incl. AWS metadata fd00:ec2::254)' },
  { net: 'fe80::', prefix: 10, why: 'link-local' },
  { net: 'fec0::', prefix: 10, why: 'site-local' },
  { net: 'ff00::', prefix: 8, why: 'multicast' },
];

function compile(ranges: Range[], type: 'ipv4' | 'ipv6') {
  return ranges.map((r) => {
    const list = new BlockList();
    list.addSubnet(r.net, r.prefix, type);
    return { list, why: r.why };
  });
}

const V4 = compile(V4_RANGES, 'ipv4');
const V6 = compile(V6_RANGES, 'ipv6');

function v4Reason(ip: string): string | undefined {
  return V4.find((r) => r.list.check(ip, 'ipv4'))?.why;
}

/** Host names that are never public, whatever they resolve to. */
const BLOCKED_NAMES = [
  /^localhost$/i,
  /\.localhost$/i,
  /\.local$/i,
  /\.internal$/i,
  /^metadata(\.|$)/i,
  /^metadata\.tencentyun\.com$/i,
  /^instance-data(\.|$)/i,
];

function ipv4ToInt(ip: string): number {
  return ip.split('.').reduce((acc, o) => ((acc << 8) | Number(o)) >>> 0, 0);
}

/** Expand an IPv6 address to 8 16-bit groups. */
function ipv6Groups(ip: string): number[] {
  let addr = ip.toLowerCase();
  const zone = addr.indexOf('%');
  if (zone >= 0) addr = addr.slice(0, zone);
  // Trailing dotted IPv4 (e.g. ::ffff:1.2.3.4) -> two hex groups.
  const dotted = /(\d+\.\d+\.\d+\.\d+)$/.exec(addr);
  if (dotted) {
    const n = ipv4ToInt(dotted[1]);
    addr = addr.slice(0, -dotted[1].length) + `${(n >>> 16).toString(16)}:${(n & 0xffff).toString(16)}`;
  }
  const [head, tail] = addr.split('::');
  const h = head ? head.split(':') : [];
  const t = tail !== undefined ? (tail ? tail.split(':') : []) : [];
  const fill = addr.includes('::') ? new Array(8 - h.length - t.length).fill('0') : [];
  return [...h, ...fill, ...t].map((g) => parseInt(g || '0', 16));
}

function groupsToV4(hi: number, lo: number): string {
  return [hi >>> 8, hi & 0xff, lo >>> 8, lo & 0xff].join('.');
}

/** IPv4 address embedded in an IPv6 address by a translation scheme, if any. */
function embeddedV4(g: number[]): string | undefined {
  // ::ffff:a.b.c.d (IPv4-mapped) and ::a.b.c.d (deprecated IPv4-compatible)
  if (g.slice(0, 5).every((x) => x === 0) && (g[5] === 0xffff || g[5] === 0) && (g[6] !== 0 || g[7] > 1)) {
    return groupsToV4(g[6], g[7]);
  }
  // 64:ff9b::/96 and 64:ff9b:1::/48 (NAT64)
  if (g[0] === 0x64 && g[1] === 0xff9b) return groupsToV4(g[6], g[7]);
  // 2002::/16 (6to4): address in groups 1-2
  if (g[0] === 0x2002) return groupsToV4(g[1], g[2]);
  return undefined;
}

/**
 * Why an IP address is not allowed as a database address, or undefined if it
 * is a public address.
 */
export function forbiddenAddressReason(ip: string): string | undefined {
  const family = isIP(ip);
  if (family === 4) return v4Reason(ip);
  if (family !== 6) return 'not an IP address';
  const g = ipv6Groups(ip);
  const v4 = embeddedV4(g);
  if (v4 !== undefined) {
    const r = v4Reason(v4);
    if (r) return `${r} (IPv4 ${v4} embedded in IPv6)`;
  }
  const canonical = g.map((x) => x.toString(16)).join(':');
  return V6.find((r) => r.list.check(canonical, 'ipv6'))?.why;
}

export interface LookupAddress {
  address: string;
  family: number;
}

export type LookupFn = (host: string) => Promise<LookupAddress[]>;

export const systemLookup: LookupFn = (host) => dns.promises.lookup(host, { all: true, verbatim: true });

export interface HostCheckResult {
  /** Every address DB_HOST resolved to (all public). */
  addresses: string[];
  /**
   * The checked address DBHub must connect to: the first IPv4 address, else
   * the first IPv6 address. DBHub never sees the host name, so it can not
   * resolve it again (no DNS-rebinding window).
   */
  pinned: string;
}

/**
 * Check DB_HOST and everything it resolves to. Throws HostRejectedError with
 * a readable message. DNS failure is also an error: an unresolvable host can
 * not be checked, and checking it later would race with DBHub.
 */
export async function checkHost(host: string, lookup: LookupFn = systemLookup): Promise<HostCheckResult> {
  const bare = host.replace(/\.$/, '');
  if (BLOCKED_NAMES.some((re) => re.test(bare))) {
    throw new HostRejectedError(
      `DB_HOST=${bare} is a local / internal name. The database must be reachable over the public internet.`,
    );
  }
  if (isIP(bare)) {
    const why = forbiddenAddressReason(bare);
    if (why) {
      throw new HostRejectedError(
        `DB_HOST=${bare} is a ${why} address. Only public database addresses are allowed (private networks, loopback and cloud metadata endpoints are blocked).`,
      );
    }
    return { addresses: [bare], pinned: bare };
  }

  let resolved: LookupAddress[];
  try {
    resolved = await lookup(bare);
  } catch (err) {
    const code = (err as { code?: string }).code ?? 'ERROR';
    throw new HostRejectedError(
      `DB_HOST=${bare} could not be resolved (${code}). Check the host name and this machine's DNS / network access.`,
    );
  }
  if (!resolved.length) {
    throw new HostRejectedError(`DB_HOST=${bare} did not resolve to any address.`);
  }
  for (const a of resolved) {
    const why = forbiddenAddressReason(a.address);
    if (why) {
      throw new HostRejectedError(
        `DB_HOST=${bare} resolves to ${a.address}, a ${why} address. Only public database addresses are allowed (private networks, loopback and cloud metadata endpoints are blocked).`,
      );
    }
  }
  const pinned = pinnableAddress(resolved.map((a) => a.address));
  if (!pinned) {
    // Defensive: every address passed forbiddenAddressReason, so each is an IP.
    throw new HostRejectedError(`DB_HOST=${bare} did not resolve to a usable IP address.`);
  }
  return { addresses: resolved.map((a) => a.address), pinned };
}

/** First IPv4 address, else first IPv6 address (without a zone id), else undefined. */
export function pinnableAddress(addresses: string[]): string | undefined {
  return addresses.find((a) => isIP(a) === 4) ?? addresses.find((a) => isIP(a) === 6 && !a.includes('%'));
}
