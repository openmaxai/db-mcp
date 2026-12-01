/**
 * Builds the DBHub TOML configuration. The guardrails below are hard-coded:
 * nothing in the environment can change them.
 *
 * DBHub interpolates `${VAR}` in every TOML string value from its own
 * environment, in a single pass (an interpolated value is never re-scanned).
 * So free-text values (user, database, password) are NOT written into the file
 * at all: the file references `${DB_USER}`, `${DB_NAME}` and `${DB_PASSWORD}`
 * and the launcher passes those three variables to the DBHub process. This
 * keeps credentials and customer identifiers off disk and makes a literal
 * `${...}` inside a user name or password harmless. Values that are written
 * literally (type, host, the source id derived from it, sslmode) are validated first and still go through
 * tomlString().
 */

import { isIP } from 'node:net';
import type { Config } from './config.js';
import { tlsHost } from './tls.js';

/**
 * The DBHub source id. DBHub shows it in error messages ("... cannot execute
 * in readonly mode for source '<id>'", connection errors), so it names the
 * database host rather than a meaningless "default". With a single source it
 * is not part of any tool name (DBHub 2.1.0 only suffixes tool names when
 * there are several sources).
 *
 * DBHub accepts any non-empty string as an id; DB_HOST is already validated
 * (host name or IPv4 address, config.ts), and anything outside
 * [A-Za-z0-9._-] is replaced anyway, so the id never contains `${`, quotes or
 * control characters. Falls back to "database".
 */
export function sourceId(host: string): string {
  const id = tlsHost(host).replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 253);
  return id || 'database';
}

/**
 * mysql2 `timezone` for DBHub's pool. mysql2 converts zone-less DATETIME and
 * DATE values into JavaScript Dates using this zone, and DBHub prints Dates
 * as UTC ISO strings. With mysql2's default ("local") a DATETIME 21:23 read
 * on a machine at +08:00 came back as 13:23Z, and a DATE as the previous
 * day. "Z" keeps the stored wall-clock digits (21:23:00.000Z); the Z is
 * cosmetic. TIMESTAMP values arrive already converted to the session
 * time_zone (the server default; db-mcp does not set it), so they show the
 * digits a MySQL client with the server's default time_zone shows.
 */
export const MYSQL_TIMEZONE = 'Z';

/**
 * DBHub's source `description`, which DBHub puts in front of both tool
 * descriptions (single source). It tells the model what the trailing Z of
 * DATETIME / DATE values means: with MYSQL_TIMEZONE they carry the stored
 * digits, and a model that took the Z for UTC and converted it to the
 * user's zone would bring back the shift MYSQL_TIMEZONE removed (QA #6).
 * Fixed text (no `${`, which DBHub would interpolate).
 */
export const SOURCE_DESCRIPTION =
  'DATETIME and DATE values are returned with the digits stored in the database and a trailing "Z" that is only formatting: ' +
  'they have no time zone, so do not convert them to another time zone. TIMESTAMP values are in the server\'s default session time zone.';

export const GUARDRAILS = Object.freeze({
  /** execute_sql only runs statements DBHub classifies as read-only, inside a read-only transaction. */
  readonly: true,
  /** Rows returned per SELECT; DBHub flags `truncated` when more exist. */
  maxRows: 500,
  /** Seconds; server-side max_execution_time plus a client-side cancel. */
  queryTimeoutSeconds: 30,
  /** Seconds to establish a connection. */
  connectionTimeoutSeconds: 15,
  /** Small pool: never more than this many sessions on the customer database. */
  poolMaxConnections: 2,
  /** Connect on first tool call, so connection errors come back as tool errors. */
  lazy: true,
  /** The only tools exposed. */
  tools: ['execute_sql', 'search_objects'] as const,
});

/** Environment variables the generated TOML references (resolved by DBHub). */
export const INTERPOLATED_ENV = {
  user: 'DB_USER',
  database: 'DB_NAME',
  password: 'DB_PASSWORD',
} as const;

/**
 * Encode a value as a TOML basic string ("..."), escaping backslash, double
 * quote and all control characters. Safe for any input string.
 */
export function tomlString(value: string): string {
  let out = '"';
  for (const ch of value) {
    const c = ch.codePointAt(0)!;
    if (ch === '"') out += '\\"';
    else if (ch === '\\') out += '\\\\';
    else if (ch === '\n') out += '\\n';
    else if (ch === '\r') out += '\\r';
    else if (ch === '\t') out += '\\t';
    else if (ch === '\b') out += '\\b';
    else if (ch === '\f') out += '\\f';
    else if (c < 0x20 || c === 0x7f) out += `\\u${c.toString(16).padStart(4, '0').toUpperCase()}`;
    else out += ch;
  }
  return `${out}"`;
}

function envRef(name: string): string {
  return tomlString(`\${${name}}`);
}

export interface TomlOptions {
  /** Written into the header comment only. */
  version?: string;
}

/**
 * The `host` value for DBHub. DBHub 2.1.0 builds `mysql://user:pass@HOST:port/db`
 * from the TOML fields without adding brackets, and its URL parser takes
 * `[addr]` as an IPv6 literal (handing mysql2 the bare address). So an IPv6
 * address must be written in brackets; anything else is written as is.
 */
export function dbhubHost(host: string): string {
  return isIP(host) === 6 ? `[${host}]` : host;
}

export function buildToml(cfg: Config, opts: TomlOptions = {}): string {
  const g = GUARDRAILS;
  // The host NAME, not the pinned address: mysql2 verifies the certificate
  // against it (sslmode verify-full). The DBHub process can only resolve it
  // to the pinned address (dns-pin.ts, preloaded by the launcher).
  const host = dbhubHost(tlsHost(cfg.host));
  const id = sourceId(cfg.host);
  const lines = [
    `# Generated by @openmaxai/db-mcp${opts.version ? ` ${opts.version}` : ''}. Regenerated on every start; do not edit.`,
    '# Guardrails are fixed by db-mcp and cannot be changed through the environment.',
    '# Credentials are not stored here: DBHub reads them from its environment.',
    '',
    '[[sources]]',
    `id = ${tomlString(id)}`,
    `description = ${tomlString(SOURCE_DESCRIPTION)}`,
    `type = ${tomlString(cfg.type)}`,
    `host = ${tomlString(host)}`,
    `port = ${cfg.port}`,
    `database = ${envRef(INTERPOLATED_ENV.database)}`,
    `user = ${envRef(INTERPOLATED_ENV.user)}`,
    `password = ${envRef(INTERPOLATED_ENV.password)}`,
    `sslmode = ${tomlString(cfg.sslmode)}`,
    `timezone = ${tomlString(MYSQL_TIMEZONE)}`,
    `connection_timeout = ${g.connectionTimeoutSeconds}`,
    `query_timeout = ${g.queryTimeoutSeconds}`,
    `pool_max_connections = ${g.poolMaxConnections}`,
    `lazy = ${g.lazy}`,
    '',
    '[[tools]]',
    `name = ${tomlString('execute_sql')}`,
    `source = ${tomlString(id)}`,
    `readonly = ${g.readonly}`,
    `max_rows = ${g.maxRows}`,
    '',
    '[[tools]]',
    `name = ${tomlString('search_objects')}`,
    `source = ${tomlString(id)}`,
    '',
  ];
  return lines.join('\n');
}
