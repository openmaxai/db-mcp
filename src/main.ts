import { isIP } from 'node:net';
import type { Readable, Writable } from 'node:stream';
import { ConfigError, describeConfig, loadConfig } from './config.js';
import { configErrorMessage, serveConfigError, type Problem } from './degraded.js';
import { checkGrants, type FetchGrants } from './grants.js';
import { HostRejectedError, checkHost, pinnableAddress, systemLookup, type LookupFn } from './host-guard.js';
import { launchDbhub, resolveDbhub, writeConfig } from './launcher.js';
import { log } from './logger.js';
import { startProxy } from './proxy.js';
import { tlsHost } from './tls.js';
import { registerSecret } from './redact.js';
import { GUARDRAILS } from './toml.js';
import { VERSION } from './version.js';

export interface MainOptions {
  env?: Record<string, string | undefined>;
  lookup?: LookupFn;
  /**
   * Skip the public-address check (the address is still resolved once and
   * pinned). ONLY for the integration tests, which run MySQL on localhost;
   * the bin never sets it and no env var can.
   */
  allowPrivateHosts?: boolean;
  /** Replaces the SHOW GRANTS round trip. ONLY for unit tests; the bin never sets it. */
  fetchGrants?: FetchGrants;
  /** MCP client streams for degraded mode (default process.stdin / process.stdout). For unit tests. */
  stdin?: Readable;
  stdout?: Writable;
}

/** Exit code after degraded mode ends (the client closed stdin): the configuration was not usable. */
export const CONFIG_ERROR_EXIT = 2;

/**
 * Degraded mode (degraded.ts): the startup problem has been logged; serve it
 * to the MCP client as a CONFIG_ERROR tool error until the client closes
 * stdin. No database connection is made and DBHub is not started.
 */
async function degraded(problem: Problem, opts: MainOptions): Promise<number> {
  log.warn('degraded mode: db-mcp lists its tools but answers every call with CONFIG_ERROR; no database connection is made');
  await serveConfigError({
    input: opts.stdin ?? process.stdin,
    output: opts.stdout ?? process.stdout,
    message: configErrorMessage(problem),
    log,
  });
  return CONFIG_ERROR_EXIT;
}

/**
 * The IP address db-mcp and DBHub connect to. DB_HOST is resolved exactly
 * once, here. The check connection dials this address directly; DBHub gets
 * the name (to verify the certificate against it) but its process can only
 * resolve the name to this address (dns-pin.ts), so a DNS answer that
 * changes after the check (DNS rebinding) has no effect.
 */
export async function resolveConnectHost(host: string, opts: Pick<MainOptions, 'lookup' | 'allowPrivateHosts'> = {}): Promise<string> {
  if (!opts.allowPrivateHosts) return (await checkHost(host, opts.lookup)).pinned;
  const bare = host.replace(/\.$/, '');
  if (isIP(bare)) return bare;
  let pinned: string | undefined;
  try {
    pinned = pinnableAddress((await (opts.lookup ?? systemLookup)(bare)).map((a) => a.address));
  } catch (err) {
    throw new HostRejectedError(`DB_HOST=${bare} could not be resolved (${(err as { code?: string }).code ?? 'ERROR'}).`);
  }
  if (!pinned) throw new HostRejectedError(`DB_HOST=${bare} did not resolve to a usable IP address.`);
  return pinned;
}

const SIGNALS = ['SIGINT', 'SIGTERM', 'SIGHUP'] as const;
const SIGNAL_EXIT: Record<string, number> = { SIGINT: 130, SIGTERM: 143, SIGHUP: 129 };

/**
 * Run db-mcp until DBHub exits. Resolves to the process exit code. On a
 * configuration, host or (under refuse) privilege-check error it serves
 * degraded mode instead and resolves to CONFIG_ERROR_EXIT once the client
 * closes stdin.
 */
export async function main(opts: MainOptions = {}): Promise<number> {
  const env = opts.env ?? process.env;
  registerSecret(env.DB_PASSWORD);

  let cfg;
  try {
    cfg = loadConfig(env);
  } catch (err) {
    if (err instanceof ConfigError) {
      log.error(err.message);
      // agentMessage: the problems without echoed environment values.
      return degraded({ summary: err.agentMessage }, opts);
    }
    throw err;
  }

  let connectHost: string;
  try {
    connectHost = await resolveConnectHost(cfg.host, opts);
  } catch (err) {
    if (err instanceof HostRejectedError) {
      log.error(err.message);
      // db-mcp's own text: the validated DB_HOST, resolved addresses and a DNS error code.
      return degraded({ summary: err.message }, opts);
    }
    throw err;
  }

  if (cfg.sslmode === 'disable') {
    log.warn('DB_SSLMODE=disable: the password and query results are sent over the network unencrypted');
  } else {
    const cas = cfg.sslCa ? `Node's bundled CAs plus DB_SSL_CA (${cfg.sslCa.length} certificate(s))` : "Node's default CAs";
    log.info(`DB_SSLMODE=verify-full: the server certificate must chain to ${cas} and match ${tlsHost(cfg.host)}`);
  }

  // The account's privileges are the hard write boundary: check them before
  // DBHub starts (default warn logs once; under the opt-in
  // DB_MCP_GRANT_CHECK=refuse DBHub is not started and the refusal is served
  // in degraded mode, see grants.ts).
  const grants = await checkGrants(cfg, connectHost, log, opts.fetchGrants);
  if (!grants.start) return degraded(grants.refusal ?? { summary: 'The privilege check refused the database account.' }, opts);

  const dbhub = resolveDbhub();
  const prepared = writeConfig(cfg, { connectHost, version: VERSION });
  process.on('exit', prepared.cleanup);

  log.info(
    `db-mcp ${VERSION} starting DBHub ${dbhub.version} (${describeConfig(cfg)}${connectHost !== cfg.host ? ` -> ${connectHost}` : ''}; ` +
      `readonly=${GUARDRAILS.readonly} max_rows=${GUARDRAILS.maxRows} query_timeout=${GUARDRAILS.queryTimeoutSeconds}s ` +
      `connection_timeout=${GUARDRAILS.connectionTimeoutSeconds}s pool=${GUARDRAILS.poolMaxConnections} grant_check=${cfg.grantCheck})`,
  );

  const child = launchDbhub(cfg, prepared);
  startProxy({
    clientIn: process.stdin,
    clientOut: process.stdout,
    serverIn: child.stdin!,
    serverOut: child.stdout!,
    log,
  });

  return await new Promise<number>((resolve) => {
    let killTimer: NodeJS.Timeout | undefined;
    const handlers = new Map<string, () => void>();
    for (const sig of SIGNALS) {
      const h = () => {
        if (child.exitCode === null && child.signalCode === null) child.kill(sig);
        killTimer ??= setTimeout(() => child.kill('SIGKILL'), 5000);
        killTimer.unref();
      };
      handlers.set(sig, h);
      process.on(sig, h);
    }
    const finish = (code: number) => {
      if (killTimer) clearTimeout(killTimer);
      for (const [sig, h] of handlers) process.off(sig, h);
      prepared.cleanup();
      resolve(code);
    };
    child.on('error', (err) => {
      log.error(`could not start DBHub: ${err.message}`);
      finish(1);
    });
    // 'close' (not 'exit'): DBHub's stdout has been fully relayed by then.
    child.on('close', (code, signal) => {
      if (signal) finish(SIGNAL_EXIT[signal] ?? 1);
      else finish(code ?? 1);
    });
  });
}
