/**
 * Configuration is read exclusively from environment variables.
 *
 * Platform constraint: DB_PASSWORD is the only env key whose name contains
 * any of TOKEN / KEY / SECRET / PASSWORD / PAT / AUTHORIZATION
 * (case-insensitive). Do not add keys that break this rule; a unit test
 * enforces it against SUPPORTED_ENV_KEYS.
 *
 * Guardrails (read-only, row limit, timeouts, pool size) are NOT configurable:
 * they live in GUARDRAILS (toml.ts) and no env key can change them.
 */

import { isIP } from 'node:net';

/**
 * Database types this wrapper knows about. Only `supported` types are accepted
 * in this version; adding PostgreSQL later means flipping its flag and
 * covering it in the tests, without restructuring.
 */
export const DB_TYPES = {
  mysql: { defaultPort: 3306, supported: true },
  postgres: { defaultPort: 5432, supported: false },
} as const;

export type DbType = keyof typeof DB_TYPES;

export const SSL_MODES = ['disable', 'require'] as const;
export type SslMode = (typeof SSL_MODES)[number];

export const GRANT_CHECK_MODES = ['refuse', 'warn'] as const;
export type GrantCheckMode = (typeof GRANT_CHECK_MODES)[number];

/**
 * What happens when the startup privilege check (grants.ts) finds an account
 * that can write, or can not confirm that it is read-only.
 *
 * Default `warn`, by owner decision: an account that can write may connect,
 * and db-mcp still only offers reads (DBHub readonly, comment ban, row cap,
 * timeouts). Without a read-only account those layers are best effort, not a
 * hard boundary, so the account is reported once on stderr. `refuse` (exit 2)
 * is the opt-in for strict deployments.
 */
export const DEFAULT_GRANT_CHECK: GrantCheckMode = 'warn';

export interface Config {
  type: DbType;
  host: string;
  port: number;
  database: string;
  user: string;
  password: string;
  sslmode: SslMode;
  grantCheck: GrantCheckMode;
}

/**
 * Why DB_SSLMODE=verify-full is refused. db-mcp always connects to the IP
 * address it checked (see host-guard.ts), so DBHub never resolves the name
 * again. DBHub 2.1.0 cannot be told to verify the certificate against the
 * original host name while connecting to an IP: its TOML has no TLS server
 * name option, and mysql2 derives the TLS server name from the connect host.
 * Connecting by name instead would reopen the DNS-rebinding window.
 */
export const VERIFY_FULL_UNSUPPORTED =
  'DB_SSLMODE=verify-full is not supported in this version: db-mcp connects to the IP address it checked ' +
  '(to prevent DNS rebinding), and the bundled DBHub cannot then verify the certificate against the host name. ' +
  'Use DB_SSLMODE=require (encrypted, certificate not verified).';

export const SUPPORTED_ENV_KEYS = [
  'DB_TYPE',
  'DB_HOST',
  'DB_PORT',
  'DB_NAME',
  'DB_USER',
  'DB_PASSWORD',
  'DB_SSLMODE',
  'DB_MCP_LOG_LEVEL',
  'DB_MCP_GRANT_CHECK',
] as const;

export const DEFAULTS = {
  type: 'mysql' as DbType,
  sslmode: 'require' as SslMode,
};

export class ConfigError extends Error {
  constructor(public readonly problems: string[]) {
    super(`Invalid db-mcp configuration:\n  - ${problems.join('\n  - ')}`);
    this.name = 'ConfigError';
  }
}

type Env = Record<string, string | undefined>;

function str(env: Env, key: string): string | undefined {
  const v = env[key];
  if (v === undefined) return undefined;
  const t = v.trim();
  return t === '' ? undefined : t;
}

/** Quote a user-supplied value for an error message, bounded and printable. */
function shownWith(secret: string | undefined, v: string): string {
  // A password pasted into the wrong field must not be echoed back.
  // Case-insensitive: some values are lower-cased before they are reported.
  const sv = secret?.toLowerCase();
  const lv = v.toLowerCase();
  if (sv && (lv.includes(sv) || sv.includes(lv))) return '(hidden: same as DB_PASSWORD)';
  const clean = v.replace(/[\u0000-\u001f\u007f]/g, '?');
  return JSON.stringify(clean.length > 80 ? `${clean.slice(0, 80)}...` : clean);
}

// RFC 1123 labels, plus `_` which some providers use in generated names.
const HOST_LABEL = '[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?';
const HOSTNAME_RE = new RegExp(`^${HOST_LABEL}(?:\\.${HOST_LABEL})*\\.?$`);
const CONTROL_RE = /[\u0000-\u001f\u007f]/;

/**
 * Syntax check of DB_HOST. Network-level checks (private / loopback /
 * metadata addresses, DNS) happen in host-guard.ts.
 */
export function hostSyntaxProblem(host: string, secret?: string): string | undefined {
  const shown = (v: string) => shownWith(secret, v);
  if (host.length > 253) return 'DB_HOST is too long (max 253 characters)';
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(host)) {
    return `DB_HOST must be a host name or IPv4 address, not a URL/DSN (got ${shown(host.replace(/\/\/[^@/]*@/, '//***@'))})`;
  }
  if (host.includes('@')) return 'DB_HOST must not contain "@" (put the user in DB_USER and the password in DB_PASSWORD)';
  if (isIP(host) === 6 || host.startsWith('[')) {
    return 'DB_HOST: IPv6 address literals are not supported; use a host name (it may resolve to IPv6)';
  }
  if (/:\d+$/.test(host)) return `DB_HOST must not include a port; set DB_PORT instead (got ${shown(host)})`;
  if (isIP(host) === 4) return undefined;
  if (!HOSTNAME_RE.test(host)) return `DB_HOST is not a valid host name (got ${shown(host)})`;
  return undefined;
}

/** Parse and validate config. Never includes the password in any message. */
export function loadConfig(env: Env = process.env): Config {
  const problems: string[] = [];
  const shown = (v: string) => shownWith(env.DB_PASSWORD, v);

  const typeRaw = (str(env, 'DB_TYPE') ?? DEFAULTS.type).toLowerCase();
  let type: DbType = DEFAULTS.type;
  if (typeRaw in DB_TYPES) {
    type = typeRaw as DbType;
    if (!DB_TYPES[type].supported) {
      problems.push(`DB_TYPE=${typeRaw} is not supported in this version of db-mcp (supported: ${supportedTypes().join(', ')})`);
    }
  } else {
    problems.push(`DB_TYPE must be one of ${supportedTypes().join(' | ')} (got ${shown(typeRaw)})`);
  }

  const host = str(env, 'DB_HOST');
  if (!host) {
    problems.push('DB_HOST is required (the public host name or IP address of your database)');
  } else {
    const p = hostSyntaxProblem(host, env.DB_PASSWORD);
    if (p) problems.push(p);
  }

  let port: number = DB_TYPES[type].defaultPort;
  const portRaw = str(env, 'DB_PORT');
  if (portRaw !== undefined) {
    const n = Number(portRaw);
    if (!/^\d+$/.test(portRaw) || !Number.isInteger(n) || n < 1 || n > 65535) {
      problems.push(`DB_PORT must be an integer between 1 and 65535 (got ${shown(portRaw)})`);
    } else {
      port = n;
    }
  }

  const database = str(env, 'DB_NAME');
  if (!database) problems.push('DB_NAME is required (the database / schema to query)');
  else if (CONTROL_RE.test(database)) problems.push('DB_NAME must not contain control characters');

  const user = str(env, 'DB_USER');
  if (!user) problems.push('DB_USER is required (use a read-only database account)');
  else if (CONTROL_RE.test(user)) problems.push('DB_USER must not contain control characters');

  // Do not trim the password: leading/trailing spaces may be significant.
  const password = env.DB_PASSWORD;
  if (password === undefined || password === '') {
    problems.push('DB_PASSWORD is required (the password of the read-only database account)');
  }

  const sslRaw = (str(env, 'DB_SSLMODE') ?? DEFAULTS.sslmode).toLowerCase();
  let sslmode: SslMode = DEFAULTS.sslmode;
  if ((SSL_MODES as readonly string[]).includes(sslRaw)) {
    sslmode = sslRaw as SslMode;
  } else if (sslRaw === 'verify-full') {
    problems.push(VERIFY_FULL_UNSUPPORTED);
  } else {
    problems.push(`DB_SSLMODE must be one of ${SSL_MODES.join(' | ')} (got ${shown(sslRaw)})`);
  }

  const grantRaw = (str(env, 'DB_MCP_GRANT_CHECK') ?? DEFAULT_GRANT_CHECK).toLowerCase();
  let grantCheck: GrantCheckMode = DEFAULT_GRANT_CHECK;
  if ((GRANT_CHECK_MODES as readonly string[]).includes(grantRaw)) grantCheck = grantRaw as GrantCheckMode;
  else problems.push(`DB_MCP_GRANT_CHECK must be one of ${GRANT_CHECK_MODES.join(' | ')} (got ${shown(grantRaw)})`);

  if (problems.length) throw new ConfigError(problems);

  return { type, host: host!, port, database: database!, user: user!, password: password!, sslmode, grantCheck };
}

export function supportedTypes(): string[] {
  return Object.entries(DB_TYPES)
    .filter(([, v]) => v.supported)
    .map(([k]) => k);
}

/** A redacted view of the config that is safe to log (no user, database or password). */
export function describeConfig(c: Config): string {
  return `type=${c.type} host=${c.host} port=${c.port} sslmode=${c.sslmode}`;
}
