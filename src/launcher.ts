/**
 * Writes the DBHub config into a private temp dir and runs DBHub over stdio.
 */

import { spawn, type ChildProcess } from 'node:child_process';
import { chmodSync, existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { isIP } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import type { Config } from './config.js';
import { createLineRedactor } from './redact.js';
import { tlsHost } from './tls.js';
import { INTERPOLATED_ENV, buildToml, type TomlOptions } from './toml.js';

export const CONFIG_FILE = 'dbhub.toml';
export const CA_FILE = 'ca.pem';

/**
 * The DNS pin preloaded into DBHub: dist/dns-pin.js next to this file. The
 * .ts fallback only applies when the unit tests run this module from src/
 * (Node strips the types); the package always ships the .js.
 */
export const DNS_PIN_PRELOAD = (() => {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const js = path.join(here, 'dns-pin.js');
  return existsSync(js) ? js : path.join(here, 'dns-pin.ts');
})();

export interface PreparedConfig {
  dir: string;
  file: string;
  /** DB_HOST (without a trailing dot) and the checked address it is pinned to in DBHub. */
  pin: { host: string; address: string };
  /** DB_SSL_CA written as a PEM file for DBHub's NODE_EXTRA_CA_CERTS; undefined without DB_SSL_CA. */
  caFile?: string;
  cleanup: () => void;
}

export interface WriteOptions extends TomlOptions {
  /**
   * The checked address DB_HOST is pinned to (main() always sets it). May be
   * omitted only when DB_HOST is itself an IP address.
   */
  connectHost?: string;
}

/**
 * Create a private (0700) temp dir holding dbhub.toml (0600), and DB_SSL_CA as
 * ca.pem (0600) if set. The directory is also DBHub's working directory, so
 * DBHub never picks up a `.env` file from the agent's working directory.
 */
export function writeConfig(cfg: Config, opts: WriteOptions = {}, baseDir: string = os.tmpdir()): PreparedConfig {
  const host = tlsHost(cfg.host);
  const address = opts.connectHost ?? (isIP(host) ? host : undefined);
  if (!address || !isIP(address)) throw new Error('writeConfig: the checked address for DB_HOST is required');
  const dir = mkdtempSync(path.join(baseDir, 'db-mcp-'));
  let removed = false;
  const cleanup = () => {
    if (removed) return;
    removed = true;
    try {
      rmSync(dir, { recursive: true, force: true });
    } catch {
      // best effort
    }
  };
  try {
    chmodSync(dir, 0o700);
    const file = path.join(dir, CONFIG_FILE);
    writeFileSync(file, buildToml(cfg, opts), { mode: 0o600, flag: 'wx' });
    chmodSync(file, 0o600);
    let caFile: string | undefined;
    if (cfg.sslCa) {
      caFile = path.join(dir, CA_FILE);
      writeFileSync(caFile, cfg.sslCa.join(''), { mode: 0o600, flag: 'wx' });
      chmodSync(caFile, 0o600);
    }
    return { dir, file, pin: { host, address }, ...(caFile ? { caFile } : {}), cleanup };
  } catch (err) {
    cleanup();
    throw err;
  }
}

/** Absolute path of the pinned DBHub entry script (its package.json `bin`). */
export function resolveDbhub(): { bin: string; version: string } {
  const require = createRequire(import.meta.url);
  const pkgPath = require.resolve('@bytebase/dbhub/package.json');
  const pkg = require(pkgPath) as { version: string; bin: string | Record<string, string> };
  const rel = typeof pkg.bin === 'string' ? pkg.bin : pkg.bin.dbhub;
  return { bin: path.join(path.dirname(pkgPath), rel), version: pkg.version };
}

/**
 * Variables passed through from our environment to DBHub. Everything else is
 * dropped: DBHub also reads DSN, DB_*, TRANSPORT, PORT, DBHUB_*, READONLY,
 * MAX_ROWS, SSH_* ... from its environment, and none of that may override the
 * generated config. Platform secrets in the agent's environment are not
 * handed to DBHub either.
 */
export const PASSTHROUGH_ENV = [
  'PATH',
  'HOME',
  'USERPROFILE',
  'SYSTEMROOT',
  'SystemRoot',
  'WINDIR',
  'TMPDIR',
  'TEMP',
  'TMP',
  'LANG',
  'LC_ALL',
  'TZ',
  'NODE_EXTRA_CA_CERTS',
  'SSL_CERT_FILE',
  'SSL_CERT_DIR',
] as const;

/** Variables db-mcp sets only for the DBHub child (read by dns-pin.ts). */
export const CHILD_ONLY_ENV = ['DBMCP_PIN_HOST', 'DBMCP_PIN_ADDRESS'] as const;

export function childEnv(
  cfg: Config,
  parent: Record<string, string | undefined> = process.env,
  prepared?: Pick<PreparedConfig, 'pin' | 'caFile'>,
): Record<string, string> {
  const env: Record<string, string> = {};
  for (const k of PASSTHROUGH_ENV) {
    const v = parent[k];
    if (v !== undefined) env[k] = v;
  }
  env[INTERPOLATED_ENV.user] = cfg.user;
  env[INTERPOLATED_ENV.database] = cfg.database;
  env[INTERPOLATED_ENV.password] = cfg.password;
  if (prepared) {
    // Read (and removed from the environment) by dns-pin.ts before DBHub loads.
    env.DBMCP_PIN_HOST = prepared.pin.host;
    env.DBMCP_PIN_ADDRESS = prepared.pin.address;
    // DB_SSL_CA replaces the agent's NODE_EXTRA_CA_CERTS, as for the check connection (tls.ts).
    if (prepared.caFile) env.NODE_EXTRA_CA_CERTS = prepared.caFile;
  }
  return env;
}

export interface LaunchOptions {
  /** Where DBHub's (redacted) stderr goes. */
  stderr?: (s: string) => void;
  parentEnv?: Record<string, string | undefined>;
}

export function launchDbhub(cfg: Config, prepared: PreparedConfig, opts: LaunchOptions = {}): ChildProcess {
  const { bin } = resolveDbhub();
  const child = spawn(process.execPath, ['--import', pathToFileURL(DNS_PIN_PRELOAD).href, bin, '--transport', 'stdio', '--config', prepared.file], {
    cwd: prepared.dir,
    env: childEnv(cfg, opts.parentEnv, prepared),
    // stdin/stdout are piped through the JSON-RPC proxy (proxy.ts) by main().
    stdio: ['pipe', 'pipe', 'pipe'],
    windowsHide: true,
  });
  const write = opts.stderr ?? ((s: string) => process.stderr.write(s));
  const red = createLineRedactor(write);
  child.stderr!.setEncoding('utf8');
  child.stderr!.on('data', (c: string) => red.push(c));
  child.stderr!.on('end', () => red.flush());
  return child;
}
