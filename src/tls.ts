/**
 * TLS settings shared by the startup privilege check (grants.ts) and DBHub.
 *
 * db-mcp connects to the IP address it checked (DNS-rebinding protection),
 * but the certificate is verified against the host name the user gave:
 *
 * - DBHub is given the host NAME with `sslmode = "verify-full"` (mysql2
 *   `rejectUnauthorized` + `verifyIdentity`, TLS server name = the name). Its
 *   process can only resolve that name to the checked address: the launcher
 *   preloads dns-pin.ts, which answers every lookup of the name with the
 *   pinned address and refuses every other name.
 * - The check connection uses mysql2 directly: `host` is the name (TLS server
 *   name and identity check) and `stream` opens the TCP connection to the
 *   pinned address.
 *
 * Trusted CAs, on both sides: Node's bundled CA store plus DB_SSL_CA. Without
 * DB_SSL_CA, a NODE_EXTRA_CA_CERTS from the agent's environment is honoured on
 * both sides; with DB_SSL_CA it is replaced by DB_SSL_CA on both sides.
 */

import { rootCertificates } from 'node:tls';
import type { Config } from './config.js';

/** The name the server certificate must match: DB_HOST without a trailing dot. */
export function tlsHost(host: string): string {
  return host.replace(/\.$/, '');
}

export interface MysqlSslOptions {
  rejectUnauthorized: true;
  verifyIdentity: true;
  /** Undefined: Node's default store (bundled CAs plus NODE_EXTRA_CA_CERTS). */
  ca?: string[];
}

/** mysql2 `ssl` options for the check connection: the same verification DBHub does for verify-full. */
export function mysqlSslOptions(cfg: Config): MysqlSslOptions | undefined {
  if (cfg.sslmode === 'disable') return undefined;
  return {
    rejectUnauthorized: true,
    verifyIdentity: true,
    ...(cfg.sslCa ? { ca: [...rootCertificates, ...cfg.sslCa] } : {}),
  };
}
