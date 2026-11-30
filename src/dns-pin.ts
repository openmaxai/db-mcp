/**
 * Preloaded into the DBHub process (`node --import dns-pin.js dbhub ...`, see
 * launcher.ts). DBHub is given the database host NAME so that mysql2 can
 * verify the TLS certificate against it (tls.ts); this module makes sure the
 * name can only lead to the address db-mcp already checked:
 *
 * - a lookup of DBMCP_PIN_HOST answers DBMCP_PIN_ADDRESS, nothing else;
 * - a lookup of any other name fails with ENOTFOUND;
 * - an IP literal is answered with itself, as dns.lookup does (no DNS involved).
 *
 * net.connect reads `dns.lookup` from the module object at connect time, so
 * replacing it here covers mysql2. Missing or invalid settings stop the
 * process before DBHub is loaded (fail closed).
 */

import dns from 'node:dns';
import { isIP } from 'node:net';

const host = (process.env.DBMCP_PIN_HOST ?? '').toLowerCase().replace(/\.$/, '');
const address = process.env.DBMCP_PIN_ADDRESS ?? '';
const family = isIP(address);
delete process.env.DBMCP_PIN_HOST;
delete process.env.DBMCP_PIN_ADDRESS;

if (!host || !family) {
  process.stderr.write('db-mcp: DBMCP_PIN_HOST / DBMCP_PIN_ADDRESS missing or invalid; refusing to start DBHub\n');
  process.exit(2);
}

type Callback = (err: NodeJS.ErrnoException | null, address?: string | dns.LookupAddress[], family?: number) => void;

function notFound(hostname: string, why: string): NodeJS.ErrnoException {
  return Object.assign(new Error(`getaddrinfo ENOTFOUND ${hostname} (db-mcp: ${why})`), {
    code: 'ENOTFOUND',
    errno: -3008,
    syscall: 'getaddrinfo',
    hostname,
  });
}

/** Same answer shape as dns.lookup: a single address, or `[{ address, family }]` with `all`. */
function answer(hostname: unknown, opts: dns.LookupOptions): { address: string; family: number } {
  const name = String(hostname).toLowerCase().replace(/\.$/, '');
  const literal = isIP(String(hostname));
  if (!literal && name !== host) throw notFound(String(hostname), 'only the checked database host can be resolved');
  const a = literal ? { address: String(hostname), family: literal } : { address, family };
  if (opts.family && opts.family !== a.family && opts.family !== `IPv${a.family}`) {
    throw notFound(String(hostname), `no IPv${opts.family === 'IPv6' || opts.family === 6 ? 6 : 4} address`);
  }
  return a;
}

function normalise(options: unknown): dns.LookupOptions {
  if (typeof options === 'number') return { family: options };
  return (options ?? {}) as dns.LookupOptions;
}

function pinnedLookup(hostname: string, options: unknown, callback?: Callback): void {
  if (typeof options === 'function') {
    callback = options as Callback;
    options = {};
  }
  const opts = normalise(options);
  try {
    const a = answer(hostname, opts);
    process.nextTick(() => (opts.all ? callback!(null, [a]) : callback!(null, a.address, a.family)));
  } catch (err) {
    process.nextTick(() => callback!(err as NodeJS.ErrnoException));
  }
}

async function pinnedLookupPromise(hostname: string, options?: unknown): Promise<dns.LookupAddress | dns.LookupAddress[]> {
  const opts = normalise(options);
  const a = answer(hostname, opts);
  return opts.all ? [a] : a;
}

(dns as unknown as { lookup: unknown }).lookup = pinnedLookup;
(dns.promises as unknown as { lookup: unknown }).lookup = pinnedLookupPromise;
