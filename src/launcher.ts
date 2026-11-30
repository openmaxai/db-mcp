/**
 * Writes the DBHub config into a private temp dir and runs DBHub over stdio.
 */

import { spawn, type ChildProcess } from 'node:child_process';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import type { Config } from './config.js';
import { createLineRedactor } from './redact.js';
import { INTERPOLATED_ENV, buildToml, type TomlOptions } from './toml.js';

export const CONFIG_FILE = 'dbhub.toml';

export interface PreparedConfig {
  dir: string;
  file: string;
  cleanup: () => void;
}

/**
 * Create a private (0700) temp dir holding dbhub.toml (0600). The directory is
 * also DBHub's working directory, so DBHub never picks up a `.env` file from
 * the agent's working directory.
 */
export function writeConfig(cfg: Config, opts: TomlOptions = {}, baseDir: string = os.tmpdir()): PreparedConfig {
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
    return { dir, file, cleanup };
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

export function childEnv(cfg: Config, parent: Record<string, string | undefined> = process.env): Record<string, string> {
  const env: Record<string, string> = {};
  for (const k of PASSTHROUGH_ENV) {
    const v = parent[k];
    if (v !== undefined) env[k] = v;
  }
  env[INTERPOLATED_ENV.user] = cfg.user;
  env[INTERPOLATED_ENV.database] = cfg.database;
  env[INTERPOLATED_ENV.password] = cfg.password;
  return env;
}

export interface LaunchOptions {
  /** stdin/stdout of DBHub. 'inherit' (default) for the real server; tests use 'pipe'. */
  stdio?: 'inherit' | 'pipe';
  /** Where DBHub's (redacted) stderr goes. */
  stderr?: (s: string) => void;
  parentEnv?: Record<string, string | undefined>;
}

export function launchDbhub(cfg: Config, prepared: PreparedConfig, opts: LaunchOptions = {}): ChildProcess {
  const { bin } = resolveDbhub();
  const io = opts.stdio ?? 'inherit';
  const child = spawn(process.execPath, [bin, '--transport', 'stdio', '--config', prepared.file], {
    cwd: prepared.dir,
    env: childEnv(cfg, opts.parentEnv),
    stdio: [io, io, 'pipe'],
    windowsHide: true,
  });
  const write = opts.stderr ?? ((s: string) => process.stderr.write(s));
  const red = createLineRedactor(write);
  child.stderr!.setEncoding('utf8');
  child.stderr!.on('data', (c: string) => red.push(c));
  child.stderr!.on('end', () => red.flush());
  return child;
}
