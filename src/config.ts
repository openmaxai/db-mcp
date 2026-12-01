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

import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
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

/**
 * `verify-full` (default): TLS, certificate chain verified against Node's
 * bundled CA store (plus DB_SSL_CA), and the certificate must match DB_HOST.
 * `disable`: plaintext. There is no "encrypted but unverified" mode: the
 * owner requires certificate verification (see REQUIRE_UNSUPPORTED).
 */
export const SSL_MODES = ['verify-full', 'disable'] as const;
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
 * hard boundary, so the account is reported once on stderr. `refuse` (DBHub
 * is not started; degraded mode serves the reason as CONFIG_ERROR) is the
 * opt-in for strict deployments.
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
  /**
   * Extra trusted CA certificates from DB_SSL_CA (normalised PEM blocks),
   * added to Node's bundled CA store. Undefined when DB_SSL_CA is not set.
   */
  sslCa?: string[];
  grantCheck: GrantCheckMode;
}

/**
 * DB_SSLMODE=require meant "encrypted, certificate not verified": an active
 * attacker on the path could read the password and the results. The owner
 * requires the certificate to be verified, so it is a configuration error
 * rather than a silent upgrade, and nothing replaces it.
 */
export const REQUIRE_UNSUPPORTED =
  'DB_SSLMODE=require (encrypted, certificate not verified) is not supported: db-mcp always verifies the server certificate. ' +
  'Use DB_SSLMODE=verify-full (the default; set DB_SSL_CA to your provider\'s CA certificate if it is not a public CA, ' +
  'e.g. AWS RDS or Alibaba Cloud RDS), or DB_SSLMODE=disable for a server without TLS.';
/**
 * mysql2 sends no TLS server name for an IP address, and Node then checks the
 * certificate against "localhost", so a certificate can never be verified
 * for an IP-address DB_HOST (on either connection, see tls.ts).
 */
export const VERIFY_NEEDS_HOST_NAME =
  'DB_HOST must be a host name when DB_SSLMODE=verify-full (the default): the certificate is verified against the name, ' +
  'and the bundled MySQL driver can not verify a certificate for an IP address. Use the host name your provider gives you ' +
  '(the one in the server certificate).';

export const SUPPORTED_ENV_KEYS = [
  'DB_TYPE',
  'DB_HOST',
  'DB_PORT',
  'DB_NAME',
  'DB_USER',
  'DB_PASSWORD',
  'DB_SSLMODE',
  'DB_SSL_CA',
  'DB_MCP_LOG_LEVEL',
  'DB_MCP_GRANT_CHECK',
] as const;

export const DEFAULTS = {
  type: 'mysql' as DbType,
  sslmode: 'verify-full' as SslMode,
};

export class ConfigError extends Error {
  /**
   * The same problems without the "(got ...)" echoes of environment values,
   * for text that reaches the agent / model (degraded mode). A value pasted
   * into the wrong variable may contain the password in a form the echo
   * masking does not recognise; stderr keeps the (masked) echo.
   */
  public readonly agentProblems: string[];

  constructor(
    public readonly problems: string[],
    agentProblems?: string[],
  ) {
    super(`Invalid db-mcp configuration:\n  - ${problems.join('\n  - ')}`);
    this.name = 'ConfigError';
    this.agentProblems = agentProblems ?? problems;
  }

  /** Like message, built from agentProblems (no echoed values). */
  get agentMessage(): string {
    return `Invalid db-mcp configuration:\n  - ${this.agentProblems.join('\n  - ')}`;
  }
}

/** A problem with an optional echo of the offending value (stderr only). */
export interface Issue {
  /** Agent-safe text: no environment value in it. */
  text: string;
  /** The value, already masked / bounded by shownWith(), appended as "(got ...)" on stderr only. */
  got?: string;
}

function withGot(i: Issue): string {
  return i.got === undefined ? i.text : `${i.text} (got ${i.got})`;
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
  const i = hostSyntaxIssue(host, secret);
  return i && withGot(i);
}

/**
 * hostSyntaxProblem as an Issue. A URL / DSN or anything with "@" is never
 * echoed, not even masked: its user-info part may hold the password in any
 * form (with "/" or "@" in it, percent-encoded, ...).
 */
export function hostSyntaxIssue(host: string, secret?: string): Issue | undefined {
  const shown = (v: string) => shownWith(secret, v);
  if (host.length > 253) return { text: 'DB_HOST is too long (max 253 characters)' };
  const scheme = /^([a-z][a-z0-9+.-]*):\/\//i.exec(host);
  if (scheme || host.includes('://')) {
    return {
      text: 'DB_HOST must be a host name or IPv4 address, not a URL/DSN (put the user in DB_USER and the password in DB_PASSWORD)',
      got: `a ${scheme ? `${scheme[1].toLowerCase()}://` : '"://"'} URL, not shown because it may contain the password`,
    };
  }
  if (host.includes('@')) return { text: 'DB_HOST must not contain "@" (put the user in DB_USER and the password in DB_PASSWORD)' };
  if (isIP(host) === 6 || host.startsWith('[')) {
    return { text: 'DB_HOST: IPv6 address literals are not supported; use a host name (it may resolve to IPv6)' };
  }
  if (/:\d+$/.test(host)) return { text: 'DB_HOST must not include a port; set DB_PORT instead', got: shown(host) };
  if (isIP(host) === 4) return undefined;
  if (!HOSTNAME_RE.test(host)) return { text: 'DB_HOST is not a valid host name', got: shown(host) };
  return undefined;
}

const PEM_CERT_RE = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g;
/** Upper bound for DB_SSL_CA (inline or file); CA bundles are a few hundred KiB at most. */
const MAX_CA_BYTES = 1024 * 1024;

/**
 * Parse DB_SSL_CA: PEM text with one or more certificates, or the path of a
 * PEM file. Connection forms sometimes turn the newlines of a pasted PEM
 * into spaces or into a literal `\n`; the base64 body is therefore
 * re-wrapped, and every certificate must parse. Returns the normalised PEM
 * blocks, or a problem description.
 */
export function parseCaBundle(raw: string): { certs: string[] } | { problem: string } {
  let text = raw;
  if (!raw.includes('-----BEGIN')) {
    try {
      const buf = readFileSync(raw);
      if (buf.length > MAX_CA_BYTES) return { problem: 'DB_SSL_CA: the file is larger than 1 MiB' };
      text = buf.toString('utf8');
    } catch (err) {
      const code = (err as { code?: string }).code ?? 'ERROR';
      return { problem: `DB_SSL_CA must be PEM text or the path of a readable PEM file (could not read the file: ${code})` };
    }
  } else if (raw.length > MAX_CA_BYTES) {
    return { problem: 'DB_SSL_CA is larger than 1 MiB' };
  }
  const certs: string[] = [];
  for (const m of text.matchAll(PEM_CERT_RE)) {
    const body = m[1].replace(/\\n|\\r/g, '').replace(/\s+/g, '');
    const pem = `-----BEGIN CERTIFICATE-----\n${body.replace(/(.{64})/g, '$1\n').replace(/\n$/, '')}\n-----END CERTIFICATE-----\n`;
    try {
      new X509Certificate(pem);
    } catch {
      return { problem: `DB_SSL_CA: certificate ${certs.length + 1} is not a valid PEM certificate` };
    }
    certs.push(pem);
  }
  if (!certs.length) return { problem: 'DB_SSL_CA contains no PEM certificate (-----BEGIN CERTIFICATE----- ... -----END CERTIFICATE-----)' };
  return { certs };
}

/** Parse and validate config. Never includes the password in any message. */
export function loadConfig(env: Env = process.env): Config {
  const problems: string[] = [];
  const agentProblems: string[] = [];
  const shown = (v: string) => shownWith(env.DB_PASSWORD, v);
  /** Record a problem: with the masked echo for stderr, without it for the agent. */
  const add = (text: string, value?: string) => {
    const i: Issue = value === undefined ? { text } : { text, got: shown(value) };
    problems.push(withGot(i));
    agentProblems.push(i.text);
  };

  const typeRaw = (str(env, 'DB_TYPE') ?? DEFAULTS.type).toLowerCase();
  let type: DbType = DEFAULTS.type;
  if (typeRaw in DB_TYPES) {
    type = typeRaw as DbType;
    if (!DB_TYPES[type].supported) {
      add(`DB_TYPE=${typeRaw} is not supported in this version of db-mcp (supported: ${supportedTypes().join(', ')})`);
    }
  } else {
    add(`DB_TYPE must be one of ${supportedTypes().join(' | ')}`, typeRaw);
  }

  const host = str(env, 'DB_HOST');
  if (!host) {
    add('DB_HOST is required (the public host name or IP address of your database)');
  } else {
    const i = hostSyntaxIssue(host, env.DB_PASSWORD);
    if (i) {
      problems.push(withGot(i));
      agentProblems.push(i.text);
    }
  }

  let port: number = DB_TYPES[type].defaultPort;
  const portRaw = str(env, 'DB_PORT');
  if (portRaw !== undefined) {
    const n = Number(portRaw);
    if (!/^\d+$/.test(portRaw) || !Number.isInteger(n) || n < 1 || n > 65535) {
      add('DB_PORT must be an integer between 1 and 65535', portRaw);
    } else {
      port = n;
    }
  }

  const database = str(env, 'DB_NAME');
  if (!database) add('DB_NAME is required (the database / schema to query)');
  else if (CONTROL_RE.test(database)) add('DB_NAME must not contain control characters');

  const user = str(env, 'DB_USER');
  if (!user) add('DB_USER is required (use a read-only database account)');
  else if (CONTROL_RE.test(user)) add('DB_USER must not contain control characters');

  // Do not trim the password: leading/trailing spaces may be significant.
  const password = env.DB_PASSWORD;
  if (password === undefined || password === '') {
    add('DB_PASSWORD is required (the password of the read-only database account)');
  }

  const sslRaw = (str(env, 'DB_SSLMODE') ?? DEFAULTS.sslmode).toLowerCase();
  let sslmode: SslMode = DEFAULTS.sslmode;
  if ((SSL_MODES as readonly string[]).includes(sslRaw)) {
    sslmode = sslRaw as SslMode;
  } else if (sslRaw === 'require') {
    add(REQUIRE_UNSUPPORTED);
  } else {
    add(`DB_SSLMODE must be one of ${SSL_MODES.join(' | ')}`, sslRaw);
  }

  if (sslmode === 'verify-full' && host && isIP(host.replace(/\.$/, ''))) add(VERIFY_NEEDS_HOST_NAME);

  let sslCa: string[] | undefined;
  const caRaw = str(env, 'DB_SSL_CA');
  if (caRaw !== undefined) {
    if (sslmode === 'disable') {
      add('DB_SSL_CA is set but DB_SSLMODE=disable: remove DB_SSL_CA, or use DB_SSLMODE=verify-full');
    } else {
      const r = parseCaBundle(caRaw);
      if ('problem' in r) add(r.problem);
      else sslCa = r.certs;
    }
  }

  const grantRaw = (str(env, 'DB_MCP_GRANT_CHECK') ?? DEFAULT_GRANT_CHECK).toLowerCase();
  let grantCheck: GrantCheckMode = DEFAULT_GRANT_CHECK;
  if ((GRANT_CHECK_MODES as readonly string[]).includes(grantRaw)) grantCheck = grantRaw as GrantCheckMode;
  else add(`DB_MCP_GRANT_CHECK must be one of ${GRANT_CHECK_MODES.join(' | ')}`, grantRaw);

  if (problems.length) throw new ConfigError(problems, agentProblems);

  return { type, host: host!, port, database: database!, user: user!, password: password!, sslmode, ...(sslCa ? { sslCa } : {}), grantCheck };
}

export function supportedTypes(): string[] {
  return Object.entries(DB_TYPES)
    .filter(([, v]) => v.supported)
    .map(([k]) => k);
}

/** A redacted view of the config that is safe to log (no user, database or password). */
export function describeConfig(c: Config): string {
  const ca = c.sslCa ? ` ssl_ca=custom(${c.sslCa.length})` : '';
  return `type=${c.type} host=${c.host} port=${c.port} sslmode=${c.sslmode}${ca}`;
}
