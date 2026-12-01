/**
 * Startup privilege check (plan Q4).
 *
 * The account's privileges are the only hard write boundary: DBHub's lexical
 * classifier and its read-only transaction are defence in depth, and a single
 * tokenizer mismatch lets a batch COMMIT the read-only transaction and switch
 * the session back to READ WRITE (R2-P1). So before DBHub starts, db-mcp
 * connects once with the same address, TLS mode and credentials, runs
 * `SHOW GRANTS` (no FOR clause), reads `@@global.mandatory_roles` and accepts
 * only read privileges.
 *
 * Plain `SHOW GRANTS` rather than `SHOW GRANTS FOR CURRENT_USER()`: for the
 * current session it also lists what the account holds without its own grant
 * rows, which the FOR form leaves out. On MariaDB 10.11+ that is the
 * privileges granted `TO PUBLIC` (always in effect, no SET ROLE needed); on
 * MySQL 8 it is the server's mandatory roles, as a `GRANT role TO user` line.
 *
 * The parser is deliberately conservative: anything it does not fully
 * understand (unknown statement shapes) or cannot bound (role grants and
 * server-wide mandatory roles, whose privileges the session can switch on with
 * `SET ROLE` whatever SHOW GRANTS lists for the current session) makes the
 * result "unverifiable", which is treated like a write-capable account.
 */

import net from 'node:net';
import type { Config, GrantCheckMode } from './config.js';
import { mysqlSslOptions, tlsHost } from './tls.js';
import { GUARDRAILS } from './toml.js';

/** The only privileges a read-only account may hold, at any scope. */
export const READ_ONLY_PRIVILEGES: ReadonlySet<string> = new Set(['SELECT', 'SHOW VIEW', 'USAGE', 'SHOW DATABASES']);

export interface GrantAnalysis {
  status: 'read-only' | 'write-capable' | 'unverifiable';
  /** Privileges outside READ_ONLY_PRIVILEGES, as `PRIV ON scope` (deduplicated, in order). */
  offending: string[];
  /** Why the privileges could not be fully verified (never contains password hashes). */
  unverifiable: string[];
}

type Token =
  | { kind: 'word'; v: string }
  | { kind: 'ident'; v: string }
  | { kind: 'str'; v: string }
  | { kind: 'punct'; v: string };

/** Tokenize one SHOW GRANTS line. Returns null for an unterminated quote. */
export function tokenizeGrant(line: string): Token[] | null {
  const out: Token[] = [];
  let i = 0;
  while (i < line.length) {
    const c = line[i];
    if (/\s/.test(c)) {
      i++;
    } else if (/[A-Za-z0-9_$]/.test(c)) {
      let j = i;
      while (j < line.length && /[A-Za-z0-9_$]/.test(line[j])) j++;
      out.push({ kind: 'word', v: line.slice(i, j) });
      i = j;
    } else if (c === '`') {
      let v = '';
      let j = i + 1;
      for (;;) {
        if (j >= line.length) return null;
        if (line[j] === '`') {
          if (line[j + 1] === '`') {
            v += '`';
            j += 2;
            continue;
          }
          break;
        }
        v += line[j++];
      }
      out.push({ kind: 'ident', v });
      i = j + 1;
    } else if (c === "'" || c === '"') {
      let v = '';
      let j = i + 1;
      for (;;) {
        if (j >= line.length) return null;
        if (line[j] === '\\' && j + 1 < line.length) {
          v += line[j + 1];
          j += 2;
          continue;
        }
        if (line[j] === c) {
          if (line[j + 1] === c) {
            v += c;
            j += 2;
            continue;
          }
          break;
        }
        v += line[j++];
      }
      out.push({ kind: 'str', v });
      i = j + 1;
    } else {
      // Any other character is its own token. Only `(`, `)` and `,` are
      // accepted in the privilege list; elsewhere (scope, grantee, MariaDB
      // IDENTIFIED BY / REQUIRE / WITH ... clauses) they do not matter.
      out.push({ kind: 'punct', v: c });
      i++;
    }
  }
  return out;
}

const isWord = (t: Token | undefined, w: string) => t?.kind === 'word' && t.v.toUpperCase() === w;

function renderScope(tokens: Token[]): string {
  let s = '';
  for (const t of tokens) {
    if (t.kind === 'ident') s += `\`${t.v.replace(/`/g, '``')}\``;
    else if (t.kind === 'str') s += `'${t.v.replace(/'/g, "''")}'`;
    else if (t.kind === 'word') s += `${t.v.toUpperCase()} `;
    else s += t.v;
  }
  return s.trim();
}

type LineResult =
  | { kind: 'grant'; privileges: string[]; scope: string; grantOption: boolean; toPublic: boolean }
  | { kind: 'role'; roles: string }
  | { kind: 'revoke' }
  | { kind: 'unparseable'; reason: string };

/** Parse one line of SHOW GRANTS output. */
export function parseGrantLine(line: string): LineResult {
  const t = tokenizeGrant(line.trim().replace(/;$/, ''));
  if (!t || !t.length) return { kind: 'unparseable', reason: 'unexpected characters' };
  const first = t[0].kind === 'word' ? t[0].v.toUpperCase() : '';
  // Partial revokes (MySQL 8 partial_revokes=ON) only take privileges away;
  // the GRANT lines they restrict are still checked on their own.
  if (first === 'REVOKE') return { kind: 'revoke' };
  // MariaDB: SET DEFAULT ROLE `r` FOR `u`@`h`
  if (first === 'SET' && isWord(t[1], 'DEFAULT') && isWord(t[2], 'ROLE')) return { kind: 'role', roles: renderScope(t.slice(3)) };
  if (first !== 'GRANT') return { kind: 'unparseable', reason: `statement starts with ${first || 'a non-keyword'}` };

  const toIdx = t.findIndex((x, k) => k > 0 && isWord(x, 'TO'));
  if (toIdx === -1 || toIdx === t.length - 1) return { kind: 'unparseable', reason: 'no grantee' };
  const onIdx = t.findIndex((x, k) => k > 0 && k < toIdx && isWord(x, 'ON'));
  // `GRANT role1, role2 TO user`: the session can activate these with SET ROLE.
  if (onIdx === -1) return { kind: 'role', roles: renderScope(t.slice(1, toIdx)) };

  const privileges: string[] = [];
  let words: string[] = [];
  let i = 1;
  while (i < onIdx) {
    const x = t[i];
    if (x.kind === 'word') {
      words.push(x.v.toUpperCase());
      i++;
    } else if (x.kind === 'punct' && x.v === '(') {
      // Column list: `SELECT (`a`, `b`)`.
      if (!words.length) return { kind: 'unparseable', reason: 'column list without privilege' };
      let j = i + 1;
      while (j < onIdx && !(t[j].kind === 'punct' && t[j].v === ')')) {
        if (!(t[j].kind === 'ident' || t[j].kind === 'word' || (t[j].kind === 'punct' && t[j].v === ','))) {
          return { kind: 'unparseable', reason: 'unexpected column list' };
        }
        j++;
      }
      if (j >= onIdx) return { kind: 'unparseable', reason: 'unterminated column list' };
      i = j + 1;
      if (!(i === onIdx || (t[i].kind === 'punct' && t[i].v === ','))) return { kind: 'unparseable', reason: 'unexpected token after column list' };
    } else if (x.kind === 'punct' && x.v === ',') {
      if (!words.length) return { kind: 'unparseable', reason: 'empty privilege' };
      privileges.push(words.join(' '));
      words = [];
      i++;
    } else {
      // A quoted name before ON is not a privilege.
      return { kind: 'unparseable', reason: 'unexpected token in privilege list' };
    }
  }
  if (words.length) privileges.push(words.join(' '));
  else return { kind: 'unparseable', reason: 'empty privilege' };
  if (onIdx + 1 >= toIdx) return { kind: 'unparseable', reason: 'no privilege level' };

  const tail = t.slice(toIdx + 1);
  let grantOption = false;
  for (let k = 0; k + 2 < tail.length; k++) {
    if (isWord(tail[k], 'WITH') && isWord(tail[k + 1], 'GRANT') && isWord(tail[k + 2], 'OPTION')) grantOption = true;
  }
  // MariaDB 10.11+: `GRANT ... TO PUBLIC` applies to every account.
  const toPublic = isWord(tail[0], 'PUBLIC');
  return { kind: 'grant', privileges, scope: renderScope(t.slice(onIdx + 1, toIdx)), grantOption, toPublic };
}

/**
 * Classify the full SHOW GRANTS output. `mandatoryRoles` is the server's
 * `@@global.mandatory_roles` (null or empty: none).
 */
export function analyzeGrants(lines: string[], mandatoryRoles: string | null = null): GrantAnalysis {
  const offending: string[] = [];
  const unverifiable: string[] = [];
  const add = (list: string[], s: string) => {
    if (!list.includes(s)) list.push(s);
  };
  let grants = 0;
  lines.forEach((line, n) => {
    const r = parseGrantLine(line);
    if (r.kind === 'grant') {
      grants++;
      const to = r.toPublic ? ' (granted to PUBLIC)' : '';
      for (const p of r.privileges) if (!READ_ONLY_PRIVILEGES.has(p)) add(offending, `${p} ON ${r.scope}${to}`);
      if (r.grantOption) add(offending, `GRANT OPTION ON ${r.scope}${to}`);
    } else if (r.kind === 'role') {
      add(unverifiable, `role grant (${r.roles}): the session can activate the role's privileges with SET ROLE, so SHOW GRANTS does not bound them`);
    } else if (r.kind === 'unparseable') {
      add(unverifiable, `SHOW GRANTS line ${n + 1} could not be parsed (${r.reason})`);
    }
  });
  const mandatory = mandatoryRoles?.trim();
  if (mandatory) {
    // Granted to every account. Plain SHOW GRANTS lists them as a role line
    // too (SHOW GRANTS FOR CURRENT_USER() does not); the variable is read as
    // well so that the check does not depend on that one output detail. With
    // activate_all_roles_on_login=OFF their privileges are not expanded in
    // SHOW GRANTS, yet SET ROLE ALL turns them on.
    add(unverifiable, `the server sets mandatory_roles (${mandatory}): every account holds these roles and can activate their privileges with SET ROLE`);
  }
  if (!grants && !unverifiable.length) unverifiable.push('SHOW GRANTS returned no GRANT lines');
  const status = offending.length ? 'write-capable' : unverifiable.length ? 'unverifiable' : 'read-only';
  return { status, offending, unverifiable };
}

export interface GrantInfo {
  /** SHOW GRANTS (current session, no FOR clause), one line per row. */
  grants: string[];
  /** `@@global.mandatory_roles`; null if the server has no such variable (MariaDB, MySQL before 8.0). */
  mandatoryRoles: string | null;
}

export type FetchGrants = (cfg: Config, connectHost: string) => Promise<GrantInfo>;

/** MySQL error 1193: the server does not know the system variable. */
const ER_UNKNOWN_SYSTEM_VARIABLE = 1193;

/**
 * Connect once, the way DBHub will (TCP to the pinned address, the
 * certificate verified against DB_HOST with the same CAs, as DBHub 2.1.0's
 * `mysqlSslOptions('verify-full')` does, see tls.ts; same connect timeout),
 * and read SHOW GRANTS and `@@global.mandatory_roles`.
 *
 * Servers without mandatory roles (MariaDB, MySQL 5.7) answer the variable
 * with "unknown system variable"; that one error means "no mandatory roles"
 * and is not treated as a failed check. Any other error fails the check.
 */
export const fetchGrants: FetchGrants = async (cfg, connectHost) => {
  const { default: mysql } = await import('mysql2/promise');
  const conn = await mysql.createConnection({
    // The name, for the TLS server name and the certificate identity check ...
    host: tlsHost(cfg.host),
    port: cfg.port,
    // ... while the TCP connection goes to the address that was checked.
    stream: () => net.connect({ host: connectHost, port: cfg.port }),
    user: cfg.user,
    password: cfg.password,
    database: cfg.database,
    ssl: mysqlSslOptions(cfg),
    connectTimeout: GUARDRAILS.connectionTimeoutSeconds * 1000,
    multipleStatements: false,
  });
  try {
    const timeout = GUARDRAILS.connectionTimeoutSeconds * 1000;
    const [rows] = await conn.query({ sql: 'SHOW GRANTS', rowsAsArray: true, timeout });
    const grants = (rows as unknown[][]).map((r) => String(r[0]));
    let mandatoryRoles: string | null;
    try {
      const [mr] = await conn.query({ sql: 'SELECT @@global.mandatory_roles', rowsAsArray: true, timeout });
      const v = (mr as unknown[][])[0]?.[0];
      mandatoryRoles = v == null ? null : String(v);
    } catch (err) {
      if ((err as { errno?: number }).errno !== ER_UNKNOWN_SYSTEM_VARIABLE) throw err;
      mandatoryRoles = null;
    }
    return { grants, mandatoryRoles };
  } finally {
    conn.destroy();
  }
};

export interface GrantCheckLog {
  info: (m: string) => void;
  warn: (m: string) => void;
  error: (m: string) => void;
}

const FIX_HINT =
  'Connect with an account that has only SELECT and SHOW VIEW on the database (README: "Create a read-only account")';

/**
 * A refusal as shown to the agent (degraded mode). `summary` is written by
 * db-mcp only; `serverText` is what the database server (or anything on the
 * network before TLS is verified) and the driver said: error messages,
 * privilege scopes, role names. It is untrusted and must be quoted, bounded
 * and kept out of anything the client may treat as instructions.
 */
export interface Refusal {
  summary: string;
  serverText: string;
}

export interface GrantCheckOutcome {
  /** True if DBHub may start. */
  start: boolean;
  /** Under refuse, why the check refused; undefined when start is true. The full text went to stderr. */
  refusal?: Refusal;
}

/** An error code that is safe to show as db-mcp text (driver / Node codes such as ER_ACCESS_DENIED_ERROR, ECONNREFUSED). */
const SAFE_CODE = /^[A-Z][A-Z0-9_]{0,63}$/;

const REFUSE_FETCH_SUMMARY =
  'DB_MCP_GRANT_CHECK=refuse: db-mcp could not check the database account\'s privileges, so it does not start the database tools. ' +
  'Connecting to the database or reading its grants failed (for example a wrong user name or password, a server certificate that does not verify ' +
  'against DB_HOST, or a server that is not reachable from this machine). Check the connection settings and that the server is reachable.';

const REFUSE_GRANTS_SUMMARY =
  'DB_MCP_GRANT_CHECK=refuse: the database account has privileges beyond read-only (SELECT, SHOW VIEW, SHOW DATABASES, USAGE), ' +
  'or its privileges could not be fully verified (role grants, server-wide mandatory_roles, unrecognised SHOW GRANTS output), ' +
  'so db-mcp does not start the database tools. Connect with an account that has only SELECT and SHOW VIEW on the database ' +
  '(README: "Create a read-only account"), granted directly rather than through a role.';

/**
 * Run the check and log the outcome. Returns true if db-mcp may start.
 * Never logs the password (main() registers it with the redactor as well).
 */
export async function runGrantCheck(
  cfg: Config,
  connectHost: string,
  log: GrantCheckLog,
  fetch: FetchGrants = fetchGrants,
): Promise<boolean> {
  return (await checkGrants(cfg, connectHost, log, fetch)).start;
}

/** runGrantCheck, also returning the refusal reason (main() serves it in degraded mode). */
export async function checkGrants(
  cfg: Config,
  connectHost: string,
  log: GrantCheckLog,
  fetch: FetchGrants = fetchGrants,
): Promise<GrantCheckOutcome> {
  const refuse = cfg.grantCheck === 'refuse';
  const outcome = refuse
    ? 'db-mcp refuses to start the database tools (DB_MCP_GRANT_CHECK=refuse).'
    : 'Starting anyway because DB_MCP_GRANT_CHECK=warn (the default): db-mcp still only runs read-only SQL, but without a read-only account ' +
      'only DBHub\'s classifier, its read-only transaction and db-mcp\'s comment ban stand between the agent and a write; they are best effort, not a guarantee.';
  const report = (m: string) => (refuse ? log.error(m) : log.warn(m));

  let info: GrantInfo;
  try {
    info = await fetch(cfg, connectHost);
  } catch (err) {
    const e = err as { code?: string; message?: string };
    const why = [e.code, e.message].filter(Boolean).join(': ') || String(err);
    const m = `Could not check the database account's privileges (${why}). ${outcome}`;
    report(m);
    if (!refuse) return { start: true };
    const code = e.code && SAFE_CODE.test(e.code) ? ` (error code ${e.code})` : '';
    return { start: false, refusal: { summary: `${REFUSE_FETCH_SUMMARY}${code}`, serverText: why } };
  }

  const a = analyzeGrants(info.grants, info.mandatoryRoles);
  if (a.status === 'read-only') {
    log.info('privilege check passed: the account holds only read privileges (SELECT, SHOW VIEW, SHOW DATABASES, USAGE)');
    return { start: true };
  }
  const parts: string[] = [];
  if (a.offending.length) parts.push(`The database account has privileges beyond read-only: ${a.offending.join(', ')}.`);
  if (a.unverifiable.length) parts.push(`The account's privileges could not be fully verified: ${a.unverifiable.join('; ')}.`);
  const m = `${parts.join(' ')} ${outcome} ${FIX_HINT}${refuse ? ', or set DB_MCP_GRANT_CHECK=warn to start anyway' : ', or set DB_MCP_GRANT_CHECK=refuse to refuse such accounts'}.`;
  report(m);
  return refuse ? { start: false, refusal: { summary: REFUSE_GRANTS_SUMMARY, serverText: parts.join(' ') } } : { start: true };
}
