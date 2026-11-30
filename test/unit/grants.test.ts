import { readFileSync } from 'node:fs';
import net from 'node:net';
import { rootCertificates } from 'node:tls';
import { describe, expect, it, vi } from 'vitest';
import { loadConfig } from '../../src/config.js';
import { READ_ONLY_PRIVILEGES, analyzeGrants, fetchGrants, parseGrantLine, runGrantCheck } from '../../src/grants.js';

// fetchGrants imports mysql2/promise lazily; the fake connection answers by SQL text.
const fakeConn = vi.hoisted(() => ({ answers: new Map<string, unknown[][] | Error>(), destroyed: 0, config: undefined as unknown }));
vi.mock('mysql2/promise', () => ({
  default: {
    createConnection: async (config: unknown) => {
      fakeConn.config = config;
      return {
        query: async (q: { sql: string }) => {
          const a = fakeConn.answers.get(q.sql);
          if (a === undefined) throw new Error(`unexpected query ${q.sql}`);
          if (a instanceof Error) throw a;
          return [a, []];
        },
        destroy: () => {
          fakeConn.destroyed++;
        },
      };
    },
  },
}));

/** Real SHOW GRANTS output from MySQL 5.7 / 8.0 / 8.4 and MariaDB. */
const MYSQL8_ROOT = [
  'GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, RELOAD, SHUTDOWN, PROCESS, FILE, REFERENCES, INDEX, ALTER, SHOW DATABASES, SUPER, CREATE TEMPORARY TABLES, LOCK TABLES, EXECUTE, REPLICATION SLAVE, REPLICATION CLIENT, CREATE VIEW, SHOW VIEW, CREATE ROUTINE, ALTER ROUTINE, CREATE USER, EVENT, TRIGGER, CREATE TABLESPACE, CREATE ROLE, DROP ROLE ON *.* TO `root`@`%` WITH GRANT OPTION',
  'GRANT ALLOW_NONEXISTENT_DEFINER,APPLICATION_PASSWORD_ADMIN,AUDIT_ABORT_EXEMPT,AUDIT_ADMIN,AUTHENTICATION_POLICY_ADMIN,BACKUP_ADMIN,BINLOG_ADMIN,BINLOG_ENCRYPTION_ADMIN,CLONE_ADMIN,CONNECTION_ADMIN,ENCRYPTION_KEY_ADMIN,FIREWALL_EXEMPT,FLUSH_OPTIMIZER_COSTS,FLUSH_STATUS,FLUSH_TABLES,FLUSH_USER_RESOURCES,GROUP_REPLICATION_ADMIN,GROUP_REPLICATION_STREAM,INNODB_REDO_LOG_ARCHIVE,INNODB_REDO_LOG_ENABLE,PASSWORDLESS_USER_ADMIN,PERSIST_RO_VARIABLES_ADMIN,REPLICATION_APPLIER,REPLICATION_SLAVE_ADMIN,RESOURCE_GROUP_ADMIN,RESOURCE_GROUP_USER,ROLE_ADMIN,SENSITIVE_VARIABLES_OBSERVER,SERVICE_CONNECTION_ADMIN,SESSION_VARIABLES_ADMIN,SET_ANY_DEFINER,SHOW_ROUTINE,SYSTEM_USER,SYSTEM_VARIABLES_ADMIN,TABLE_ENCRYPTION_ADMIN,TELEMETRY_LOG_ADMIN,TRANSACTION_GTID_TAG,XA_RECOVER_ADMIN ON *.* TO `root`@`%` WITH GRANT OPTION',
  'GRANT PROXY ON ``@`` TO `root`@`%` WITH GRANT OPTION',
];

describe('analyzeGrants: read-only accounts', () => {
  it.each<[string, string[]]>([
    ['README account (MySQL 8.4)', ['GRANT USAGE ON *.* TO `ai_readonly`@`%`', 'GRANT SELECT, SHOW VIEW ON `shop`.* TO `ai_readonly`@`%`']],
    ['MySQL 5.7 quoting', ["GRANT USAGE ON *.* TO 'ro'@'%'", "GRANT SELECT, SHOW VIEW ON `shop`.* TO 'ro'@'%'"]],
    ['views only', ['GRANT USAGE ON *.* TO `ai_readonly`@`%`', 'GRANT SELECT, SHOW VIEW ON `shop`.`orders_for_ai` TO `ai_readonly`@`%`']],
    ['column-level SELECT', ['GRANT USAGE ON *.* TO `u`@`%`', 'GRANT SELECT (`id`, `name`) ON `shop`.`items` TO `u`@`%`']],
    ['global SELECT and SHOW DATABASES', ['GRANT SELECT, SHOW DATABASES ON *.* TO `u`@`10.0.0.%`']],
    ['escaped wildcard and odd names', ['GRANT USAGE ON *.* TO `u`@`%`', 'GRANT SELECT ON `shop\\_db`.* TO `u`@`%`', 'GRANT SELECT ON `we``ird to`.`on` TO `u`@`%`']],
    ['MariaDB password hash, REQUIRE SSL, resource limits', [
      "GRANT USAGE ON *.* TO `ro`@`%` IDENTIFIED BY PASSWORD '*6BB4837EB74329105EE4568DDA7DC67ED2CA2AD9' REQUIRE SSL WITH MAX_USER_CONNECTIONS 5",
      'GRANT SELECT, SHOW VIEW ON `shop`.* TO `ro`@`%`',
    ]],
    ['MariaDB ed25519 auth', ["GRANT USAGE ON *.* TO `ro`@`%` IDENTIFIED VIA ed25519 USING 'ZIgUREUg5PVgQ6LskhXmO+eZLS0nC8be6HPjYWR4YJY'", 'GRANT SELECT ON `shop`.* TO `ro`@`%`']],
    ['partial revoke (only removes privileges)', ['GRANT SELECT ON *.* TO `u`@`%`', 'REVOKE SELECT ON `mysql`.* FROM `u`@`%`']],
    ['lower case, trailing semicolon', ['grant select, show view on `shop`.* to `u`@`%`;']],
    // MariaDB 11.4 plain SHOW GRANTS: read-only privileges granted to PUBLIC.
    ['MariaDB SELECT granted TO PUBLIC', [
      "GRANT USAGE ON *.* TO `ro`@`%` IDENTIFIED BY PASSWORD '*9F75CEF7FD0C75DC40611DD8F86B6FFF569BF56D'",
      'GRANT SELECT ON `shop`.* TO `ro`@`%`',
      'GRANT SELECT ON *.* TO PUBLIC',
    ]],
  ])('%s', (_name, lines) => {
    expect(analyzeGrants(lines)).toEqual({ status: 'read-only', offending: [], unverifiable: [] });
  });
});

describe('analyzeGrants: write-capable accounts', () => {
  it.each<[string, string[], string[]]>([
    ['ALL PRIVILEGES on the schema (integration RW account)', ['GRANT USAGE ON *.* TO `dbmcp_rw`@`%`', 'GRANT ALL PRIVILEGES ON `dbmcp_it`.* TO `dbmcp_rw`@`%`'], ['ALL PRIVILEGES ON `dbmcp_it`.*']],
    ['ALL without PRIVILEGES', ["GRANT ALL ON `shop`.* TO 'u'@'%'"], ['ALL ON `shop`.*']],
    ['INSERT next to SELECT', ['GRANT SELECT, INSERT ON `shop`.* TO `u`@`%`'], ['INSERT ON `shop`.*']],
    ['column-level UPDATE', ['GRANT SELECT (`id`), UPDATE (`qty`) ON `shop`.`items` TO `u`@`%`'], ['UPDATE ON `shop`.`items`']],
    ['table DELETE', ['GRANT SELECT, DELETE ON `shop`.`items` TO `u`@`%`'], ['DELETE ON `shop`.`items`']],
    ['global DDL', ['GRANT CREATE, DROP, ALTER, INDEX ON *.* TO `u`@`%`'], ['CREATE ON *.*', 'DROP ON *.*', 'ALTER ON *.*', 'INDEX ON *.*']],
    ['temporary tables and locks', ['GRANT SELECT, CREATE TEMPORARY TABLES, LOCK TABLES ON `shop`.* TO `u`@`%`'], ['CREATE TEMPORARY TABLES ON `shop`.*', 'LOCK TABLES ON `shop`.*']],
    ['routines', ['GRANT EXECUTE, ALTER ROUTINE ON PROCEDURE `shop`.`p` TO `u`@`%`', 'GRANT EXECUTE ON FUNCTION `shop`.`f` TO `u`@`%`'], ['EXECUTE ON PROCEDURE `shop`.`p`', 'ALTER ROUTINE ON PROCEDURE `shop`.`p`', 'EXECUTE ON FUNCTION `shop`.`f`']],
    ['CREATE ROUTINE, EVENT, TRIGGER', ['GRANT SELECT, CREATE ROUTINE, EVENT, TRIGGER ON `shop`.* TO `u`@`%`'], ['CREATE ROUTINE ON `shop`.*', 'EVENT ON `shop`.*', 'TRIGGER ON `shop`.*']],
    ['FILE, PROCESS, SUPER, RELOAD, SHUTDOWN', ['GRANT FILE, PROCESS, SUPER, RELOAD, SHUTDOWN ON *.* TO `u`@`%`'], ['FILE ON *.*', 'PROCESS ON *.*', 'SUPER ON *.*', 'RELOAD ON *.*', 'SHUTDOWN ON *.*']],
    ['replication', ['GRANT REPLICATION SLAVE, REPLICATION CLIENT ON *.* TO `repl`@`%`'], ['REPLICATION SLAVE ON *.*', 'REPLICATION CLIENT ON *.*']],
    ['dynamic privilege only', ['GRANT USAGE ON *.* TO `u`@`%`', 'GRANT SYSTEM_VARIABLES_ADMIN ON *.* TO `u`@`%`'], ['SYSTEM_VARIABLES_ADMIN ON *.*']],
    ['USAGE WITH GRANT OPTION', ['GRANT USAGE ON *.* TO `u`@`%` WITH GRANT OPTION', 'GRANT SELECT ON `shop`.* TO `u`@`%` WITH GRANT OPTION'], ['GRANT OPTION ON *.*', 'GRANT OPTION ON `shop`.*']],
    ['MariaDB DELETE HISTORY', ['GRANT SELECT, DELETE HISTORY ON `shop`.* TO `u`@`%`'], ['DELETE HISTORY ON `shop`.*']],
    ['REFERENCES and CREATE VIEW', ['GRANT SELECT, REFERENCES, CREATE VIEW ON `shop`.* TO `u`@`%`'], ['REFERENCES ON `shop`.*', 'CREATE VIEW ON `shop`.*']],
    ['partial revoke does not hide the grant', ['GRANT SELECT, INSERT ON *.* TO `u`@`%`', 'REVOKE INSERT ON `mysql`.* FROM `u`@`%`'], ['INSERT ON *.*']],
    // MariaDB 10.11+: privileges granted TO PUBLIC apply to every account, without SET ROLE.
    // Exact plain SHOW GRANTS output of a SELECT-only account on MariaDB 11.4 after
    // `GRANT INSERT, DELETE ON poc.* TO PUBLIC` (SHOW GRANTS FOR CURRENT_USER() omits the last line).
    ['MariaDB write privileges granted TO PUBLIC', [
      "GRANT USAGE ON *.* TO `g_pub`@`%` IDENTIFIED BY PASSWORD '*9F75CEF7FD0C75DC40611DD8F86B6FFF569BF56D'",
      'GRANT SELECT ON `poc`.* TO `g_pub`@`%`',
      'GRANT INSERT, DELETE ON `poc`.* TO PUBLIC',
    ], ['INSERT ON `poc`.* (granted to PUBLIC)', 'DELETE ON `poc`.* (granted to PUBLIC)']],
    ['MariaDB column-level UPDATE granted TO PUBLIC', ['GRANT SELECT ON `poc`.* TO `u`@`%`', 'GRANT UPDATE (`id`) ON `poc`.`t` TO PUBLIC'], ['UPDATE ON `poc`.`t` (granted to PUBLIC)']],
    ['a user named PUBLIC is an ordinary grantee', ['GRANT SELECT, INSERT ON `shop`.* TO `PUBLIC`@`%`'], ['INSERT ON `shop`.*']],
  ])('%s', (_name, lines, offending) => {
    const a = analyzeGrants(lines);
    expect(a.status).toBe('write-capable');
    expect(a.offending).toEqual(offending);
  });

  it('MySQL 8 root: every static and dynamic privilege, PROXY and GRANT OPTION', () => {
    const a = analyzeGrants(MYSQL8_ROOT);
    expect(a.status).toBe('write-capable');
    expect(a.offending).toContain('INSERT ON *.*');
    expect(a.offending).toContain('DROP ROLE ON *.*');
    expect(a.offending).toContain('XA_RECOVER_ADMIN ON *.*');
    expect(a.offending).toContain('PROXY ON ``@``');
    expect(a.offending).toContain('GRANT OPTION ON *.*');
    // Allowed privileges are never listed.
    for (const p of READ_ONLY_PRIVILEGES) expect(a.offending.some((o) => o.startsWith(`${p} ON`))).toBe(false);
  });

  it('a write privilege wins over roles or unparseable lines (status write-capable, both reported)', () => {
    const a = analyzeGrants(['GRANT INSERT ON `shop`.* TO `u`@`%`', 'GRANT `r`@`%` TO `u`@`%`']);
    expect(a.status).toBe('write-capable');
    expect(a.unverifiable).toHaveLength(1);
  });
});

describe('analyzeGrants: not verifiable', () => {
  it.each<[string, string[], RegExp]>([
    ['role grant (MySQL 8)', ['GRANT USAGE ON *.* TO `u`@`%`', 'GRANT `dbmcp_reader`@`%` TO `u`@`%`'], /role grant \(`dbmcp_reader`@`%`\)/],
    ['several roles WITH ADMIN OPTION', ['GRANT USAGE ON *.* TO `u`@`%`', 'GRANT `r1`@`%`,`r2`@`%` TO `u`@`%` WITH ADMIN OPTION'], /role grant/],
    ['AWS RDS-style role next to read grants', ['GRANT SELECT ON `shop`.* TO `admin`@`%`', 'GRANT `rds_superuser_role`@`%` TO `admin`@`%`'], /rds_superuser_role/],
    ['MariaDB role', ['GRANT `reader` TO `u`@`%`', 'GRANT USAGE ON *.* TO `u`@`%`', 'SET DEFAULT ROLE `reader` FOR `u`@`%`'], /role grant/],
    ['empty output', [], /no GRANT lines/],
    ['unknown statement', ['ALTER USER `u`@`%`'], /line 1 could not be parsed \(statement starts with ALTER\)/],
    ['unterminated quote', ['GRANT SELECT ON `shop.* TO `u`@`%'], /line 1 could not be parsed/],
    ['no grantee', ['GRANT SELECT ON `shop`.*'], /no grantee/],
    ['no privilege', ['GRANT ON `shop`.* TO `u`@`%`'], /empty privilege/],
    ['no privilege level', ['GRANT SELECT ON TO `u`@`%`'], /no privilege level/],
    ['quoted name in privilege list', ["GRANT SELECT, 'x' ON `shop`.* TO `u`@`%`"], /unexpected token in privilege list/],
    ['odd punctuation in privilege list', ['GRANT SELECT; INSERT ON `shop`.* TO `u`@`%`'], /unexpected token/],
    ['unterminated column list', ['GRANT SELECT (`a` ON `shop`.`t` TO `u`@`%`'], /column list/],
  ])('%s', (_name, lines, reason) => {
    const a = analyzeGrants(lines);
    expect(a.status).toBe('unverifiable');
    expect(a.offending).toEqual([]);
    expect(a.unverifiable.join('\n')).toMatch(reason);
  });

  it('never repeats a MariaDB password hash in its reasons', () => {
    const a = analyzeGrants(["GRANT USAGE ON *.* TO `u`@`%` IDENTIFIED BY PASSWORD '*6BB4837EB743' ~ odd", 'GRANT `r` TO `u`@`%`']);
    expect(a.unverifiable.join(' ')).not.toContain('6BB4837EB743');
  });
});

describe('analyzeGrants: mandatory roles', () => {
  const RO = ['GRANT USAGE ON *.* TO `u`@`%`', 'GRANT SELECT ON `shop`.* TO `u`@`%`'];

  it('read-only grants with mandatory_roles set are not verifiable (SET ROLE ALL activates them)', () => {
    // MySQL 8.4, activate_all_roles_on_login=OFF: SHOW GRANTS FOR CURRENT_USER() lists neither the
    // role nor its INSERT. The variable alone is enough to refuse.
    const a = analyzeGrants(RO, '`r_w`@`%`');
    expect(a.status).toBe('unverifiable');
    expect(a.offending).toEqual([]);
    expect(a.unverifiable).toEqual([expect.stringMatching(/mandatory_roles \(`r_w`@`%`\).*SET ROLE/)]);
  });

  it.each<[string, string | null]>([
    ['empty (MySQL default)', ''],
    ['whitespace only', '  '],
    ['variable unknown (MariaDB, MySQL 5.7)', null],
  ])('no mandatory roles: %s', (_name, value) => {
    expect(analyzeGrants(RO, value).status).toBe('read-only');
  });

  it('MySQL 8.4 plain SHOW GRANTS lists the mandatory role as a role line; both reasons are reported', () => {
    // Exact plain SHOW GRANTS output with mandatory_roles='r_w', activate_all_roles_on_login=OFF.
    const a = analyzeGrants(['GRANT USAGE ON *.* TO `g_ro`@`%`', 'GRANT SELECT, SHOW VIEW ON `poc`.* TO `g_ro`@`%`', 'GRANT `r_w`@`%` TO `g_ro`@`%`'], 'r_w');
    expect(a.status).toBe('unverifiable');
    expect(a.unverifiable).toEqual([expect.stringMatching(/^role grant \(`r_w`@`%`\)/), expect.stringMatching(/mandatory_roles \(r_w\)/)]);
    // Without the variable (e.g. a proxy answering it with 1193) the role line still refuses.
    expect(analyzeGrants(['GRANT SELECT ON `poc`.* TO `g_ro`@`%`', 'GRANT `r_w`@`%` TO `g_ro`@`%`'], null).status).toBe('unverifiable');
  });

  it('a write privilege still wins; the mandatory roles are reported too', () => {
    const a = analyzeGrants(['GRANT SELECT, INSERT ON `shop`.* TO `u`@`%`'], 'r_w');
    expect(a.status).toBe('write-capable');
    expect(a.unverifiable).toHaveLength(1);
  });
});

describe('parseGrantLine', () => {
  it('splits privileges, scope and GRANT OPTION', () => {
    expect(parseGrantLine('GRANT SELECT (`a`, `b`), SHOW VIEW ON `shop`.`v` TO `u`@`%` WITH GRANT OPTION')).toEqual({
      kind: 'grant',
      privileges: ['SELECT', 'SHOW VIEW'],
      scope: '`shop`.`v`',
      grantOption: true,
      toPublic: false,
    });
  });

  it('recognises the unquoted PUBLIC grantee (MariaDB 10.11+) only', () => {
    expect(parseGrantLine('GRANT INSERT, DELETE ON `poc`.* TO PUBLIC')).toEqual({ kind: 'grant', privileges: ['INSERT', 'DELETE'], scope: '`poc`.*', grantOption: false, toPublic: true });
    expect(parseGrantLine("GRANT INSERT ON `poc`.* TO 'PUBLIC'@'%'")).toEqual(expect.objectContaining({ toPublic: false }));
  });
});

describe('runGrantCheck', () => {
  const PASSWORD = 'pw-Secret-9';
  const env = { DB_HOST: 'db.example.com', DB_NAME: 'shop', DB_USER: 'u', DB_PASSWORD: PASSWORD };
  const RW = ['GRANT USAGE ON *.* TO `u`@`%`', 'GRANT SELECT, INSERT, DELETE ON `shop`.* TO `u`@`%`'];
  const RO = ['GRANT USAGE ON *.* TO `u`@`%`', 'GRANT SELECT, SHOW VIEW ON `shop`.* TO `u`@`%`'];
  const mkLog = () => ({ info: vi.fn(), warn: vi.fn(), error: vi.fn() });
  const all = (l: ReturnType<typeof mkLog>) => [...l.info.mock.calls, ...l.warn.mock.calls, ...l.error.mock.calls].flat().join('\n');

  it('read-only account: starts, logs one info line', async () => {
    const log = mkLog();
    expect(await runGrantCheck(loadConfig(env), '1.1.1.1', log, async () => ({ grants: RO, mandatoryRoles: '' }))).toBe(true);
    expect(log.info).toHaveBeenCalledTimes(1);
    expect(log.warn).not.toHaveBeenCalled();
    expect(log.error).not.toHaveBeenCalled();
  });

  const refuse = { ...env, DB_MCP_GRANT_CHECK: 'refuse' };

  it('default (warn): a write-capable account starts with one warning that names the risk and the refuse opt-in', async () => {
    const log = mkLog();
    expect(await runGrantCheck(loadConfig(env), '1.1.1.1', log, async () => ({ grants: RW, mandatoryRoles: '' }))).toBe(true);
    expect(log.warn).toHaveBeenCalledTimes(1);
    expect(log.error).not.toHaveBeenCalled();
    const msg = log.warn.mock.calls[0][0] as string;
    expect(msg).toContain('INSERT ON `shop`.*, DELETE ON `shop`.*');
    expect(msg).toContain('DB_MCP_GRANT_CHECK=warn (the default)');
    expect(msg).toContain('best effort, not a guarantee');
    expect(msg).toContain('set DB_MCP_GRANT_CHECK=refuse');
    expect(all(log)).not.toContain(PASSWORD);
  });

  it('refuse (opt-in): write-capable account is refused, offending privileges listed', async () => {
    const log = mkLog();
    expect(await runGrantCheck(loadConfig(refuse), '1.1.1.1', log, async () => ({ grants: RW, mandatoryRoles: '' }))).toBe(false);
    expect(log.error).toHaveBeenCalledTimes(1);
    expect(log.warn).not.toHaveBeenCalled();
    const msg = log.error.mock.calls[0][0] as string;
    expect(msg).toContain('INSERT ON `shop`.*, DELETE ON `shop`.*');
    expect(msg).toContain('DB_MCP_GRANT_CHECK=refuse');
    expect(msg).toContain('DB_MCP_GRANT_CHECK=warn');
    expect(all(log)).not.toContain(PASSWORD);
  });

  it('explicit warn: write-capable account starts, one warning', async () => {
    const log = mkLog();
    expect(await runGrantCheck(loadConfig({ ...env, DB_MCP_GRANT_CHECK: 'warn' }), '1.1.1.1', log, async () => ({ grants: RW, mandatoryRoles: '' }))).toBe(true);
    expect(log.warn).toHaveBeenCalledTimes(1);
    expect(log.error).not.toHaveBeenCalled();
    expect(log.warn.mock.calls[0][0]).toContain('INSERT ON `shop`.*');
  });

  it('unverifiable (role grant): refused under refuse, warning under the default', async () => {
    const lines = ['GRANT USAGE ON *.* TO `u`@`%`', 'GRANT `r`@`%` TO `u`@`%`'];
    const l1 = mkLog();
    expect(await runGrantCheck(loadConfig(refuse), '1.1.1.1', l1, async () => ({ grants: lines, mandatoryRoles: '' }))).toBe(false);
    expect(l1.error.mock.calls[0][0]).toMatch(/could not be fully verified: role grant/);
    const l2 = mkLog();
    expect(await runGrantCheck(loadConfig(env), '1.1.1.1', l2, async () => ({ grants: lines, mandatoryRoles: '' }))).toBe(true);
    expect(l2.warn).toHaveBeenCalledTimes(1);
    expect(l2.warn.mock.calls[0][0]).toMatch(/could not be fully verified: role grant/);
  });

  it('mandatory roles: refused under refuse, one warning under the default', async () => {
    const info = { grants: RO, mandatoryRoles: '`r_w`@`%`' };
    const l1 = mkLog();
    expect(await runGrantCheck(loadConfig(refuse), '1.1.1.1', l1, async () => info)).toBe(false);
    expect(l1.error).toHaveBeenCalledTimes(1);
    expect(l1.error.mock.calls[0][0]).toMatch(/could not be fully verified: the server sets mandatory_roles \(`r_w`@`%`\)/);
    const l2 = mkLog();
    expect(await runGrantCheck(loadConfig(env), '1.1.1.1', l2, async () => info)).toBe(true);
    expect(l2.warn).toHaveBeenCalledTimes(1);
    expect(l2.error).not.toHaveBeenCalled();
  });

  it('connection failure: refused under refuse (fail closed), warning under the default', async () => {
    const fail = async () => {
      throw Object.assign(new Error("Access denied for user 'u'@'1.2.3.4' (using password: YES)"), { code: 'ER_ACCESS_DENIED_ERROR' });
    };
    const l1 = mkLog();
    expect(await runGrantCheck(loadConfig(refuse), '1.1.1.1', l1, fail)).toBe(false);
    expect(l1.error.mock.calls[0][0]).toMatch(/Could not check .*ER_ACCESS_DENIED_ERROR: Access denied/);
    const l2 = mkLog();
    expect(await runGrantCheck(loadConfig(env), '1.1.1.1', l2, fail)).toBe(true);
    expect(l2.warn).toHaveBeenCalledTimes(1);
    expect(l2.warn.mock.calls[0][0]).toMatch(/Could not check .*ER_ACCESS_DENIED_ERROR: Access denied/);
  });

  it('passes the pinned address to the fetcher, not the host name', async () => {
    const fetch = vi.fn(async () => ({ grants: RO, mandatoryRoles: '' }));
    await runGrantCheck(loadConfig(env), '2606:4700:4700::1111', mkLog(), fetch);
    expect(fetch).toHaveBeenCalledWith(expect.objectContaining({ host: 'db.example.com', password: PASSWORD }), '2606:4700:4700::1111');
  });
});

describe('fetchGrants', () => {
  const env = { DB_HOST: 'db.example.com', DB_NAME: 'shop', DB_USER: 'u', DB_PASSWORD: 'pw' };
  // Plain SHOW GRANTS: the FOR CURRENT_USER() form omits MariaDB PUBLIC grants and MySQL mandatory roles.
  const SHOW = 'SHOW GRANTS';
  const MANDATORY = 'SELECT @@global.mandatory_roles';
  const sqlError = (errno: number, code: string) => Object.assign(new Error(code), { errno, code });
  const reset = (mandatory: unknown[][] | Error) => {
    fakeConn.answers = new Map<string, unknown[][] | Error>([[SHOW, [['GRANT SELECT ON `shop`.* TO `u`@`%`']]], [MANDATORY, mandatory]]);
    fakeConn.destroyed = 0;
  };

  it('returns the SHOW GRANTS lines and mandatory_roles, and closes the connection', async () => {
    reset([['`r_w`@`%`']]);
    expect(await fetchGrants(loadConfig(env), '1.1.1.1')).toEqual({ grants: ['GRANT SELECT ON `shop`.* TO `u`@`%`'], mandatoryRoles: '`r_w`@`%`' });
    expect(fakeConn.config).toEqual(expect.objectContaining({ multipleStatements: false }));
    expect(fakeConn.destroyed).toBe(1);
  });

  it('verify-full (default): the certificate is verified against DB_HOST, the TCP connection goes to the pinned address', async () => {
    reset([['']]);
    const dial = vi.spyOn(net, 'connect').mockImplementation((() => ({ fake: 'socket' })) as never);
    try {
      await fetchGrants(loadConfig({ ...env, DB_HOST: 'db.example.com.' }), '1.1.1.1');
      const config = fakeConn.config as { host: string; port: number; ssl: unknown; stream: () => unknown };
      // Same options as DBHub's mysqlSslOptions('verify-full'), Node's default CA store.
      expect(config.ssl).toEqual({ rejectUnauthorized: true, verifyIdentity: true });
      // mysql2 takes the TLS server name and the identity check from `host`: the name, without the trailing dot.
      expect(config.host).toBe('db.example.com');
      expect(config.stream()).toEqual({ fake: 'socket' });
      expect(dial).toHaveBeenCalledWith({ host: '1.1.1.1', port: 3306 });
    } finally {
      dial.mockRestore();
    }
  });

  it('DB_SSL_CA: trusted CAs are Node\'s bundled ones plus DB_SSL_CA', async () => {
    reset([['']]);
    const pem = readFileSync(new URL('../fixtures/test-ca-bundle.pem', import.meta.url), 'utf8');
    const cfg = loadConfig({ ...env, DB_SSL_CA: pem });
    await fetchGrants(cfg, '1.1.1.1');
    const ssl = (fakeConn.config as { ssl: { ca: string[] } }).ssl;
    expect(ssl).toEqual({ rejectUnauthorized: true, verifyIdentity: true, ca: [...rootCertificates, ...cfg.sslCa!] });
    expect(ssl.ca).toHaveLength(rootCertificates.length + 2);
  });

  it('DB_SSLMODE=disable: no TLS on the check connection either', async () => {
    reset([['']]);
    await fetchGrants(loadConfig({ ...env, DB_SSLMODE: 'disable' }), '1.1.1.1');
    expect(fakeConn.config).toEqual(expect.objectContaining({ ssl: undefined }));
  });

  it('unknown system variable (MariaDB, MySQL 5.7): no mandatory roles, the check is not failed', async () => {
    reset(sqlError(1193, 'ER_UNKNOWN_SYSTEM_VARIABLE'));
    expect(await fetchGrants(loadConfig(env), '1.1.1.1')).toEqual({ grants: ['GRANT SELECT ON `shop`.* TO `u`@`%`'], mandatoryRoles: null });
  });

  it('any other error reading mandatory_roles fails the check (fail closed)', async () => {
    reset(sqlError(1227, 'ER_SPECIFIC_ACCESS_DENIED_ERROR'));
    await expect(fetchGrants(loadConfig(env), '1.1.1.1')).rejects.toThrow('ER_SPECIFIC_ACCESS_DENIED_ERROR');
    expect(fakeConn.destroyed).toBe(1);
  });
});
