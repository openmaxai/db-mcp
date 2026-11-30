import { ConfigError, describeConfig, loadConfig } from './config.js';
import { HostRejectedError, checkHost, type LookupFn } from './host-guard.js';
import { launchDbhub, resolveDbhub, writeConfig } from './launcher.js';
import { log } from './logger.js';
import { registerSecret } from './redact.js';
import { GUARDRAILS } from './toml.js';
import { VERSION } from './version.js';

export interface MainOptions {
  env?: Record<string, string | undefined>;
  lookup?: LookupFn;
  /**
   * Skip the public-address check. ONLY for the integration tests, which run
   * MySQL on localhost; the bin never sets it and no env var can.
   */
  allowPrivateHosts?: boolean;
}

const SIGNALS = ['SIGINT', 'SIGTERM', 'SIGHUP'] as const;
const SIGNAL_EXIT: Record<string, number> = { SIGINT: 130, SIGTERM: 143, SIGHUP: 129 };

/** Run db-mcp until DBHub exits. Resolves to the process exit code. */
export async function main(opts: MainOptions = {}): Promise<number> {
  const env = opts.env ?? process.env;
  registerSecret(env.DB_PASSWORD);

  let cfg;
  try {
    cfg = loadConfig(env);
  } catch (err) {
    if (err instanceof ConfigError) {
      log.error(err.message);
      return 2;
    }
    throw err;
  }

  let connectHost: string | undefined;
  if (!opts.allowPrivateHosts) {
    try {
      const res = await checkHost(cfg.host, opts.lookup);
      // Connect to the address we checked (no second DNS lookup by DBHub, so
      // no DNS-rebinding window), except for verify-full, which needs the
      // host name for certificate verification.
      if (cfg.sslmode !== 'verify-full' && res.pinnedIPv4 && res.pinnedIPv4 !== cfg.host) {
        connectHost = res.pinnedIPv4;
      }
    } catch (err) {
      if (err instanceof HostRejectedError) {
        log.error(err.message);
        return 2;
      }
      throw err;
    }
  }

  if (cfg.sslmode === 'disable') {
    log.warn('DB_SSLMODE=disable: the password and query results are sent over the network unencrypted');
  } else if (cfg.sslmode === 'require') {
    log.info('DB_SSLMODE=require: traffic is encrypted but the server certificate is not verified (use verify-full to verify it)');
  }

  const dbhub = resolveDbhub();
  const prepared = writeConfig(cfg, { connectHost, version: VERSION });
  process.on('exit', prepared.cleanup);

  log.info(
    `db-mcp ${VERSION} starting DBHub ${dbhub.version} (${describeConfig(cfg)}${connectHost ? ` -> ${connectHost}` : ''}; ` +
      `readonly=${GUARDRAILS.readonly} max_rows=${GUARDRAILS.maxRows} query_timeout=${GUARDRAILS.queryTimeoutSeconds}s ` +
      `connection_timeout=${GUARDRAILS.connectionTimeoutSeconds}s pool=${GUARDRAILS.poolMaxConnections})`,
  );

  const child = launchDbhub(cfg, prepared);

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
    child.on('exit', (code, signal) => {
      if (signal) finish(SIGNAL_EXIT[signal] ?? 1);
      else finish(code ?? 1);
    });
  });
}
