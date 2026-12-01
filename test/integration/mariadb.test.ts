/**
 * Startup privilege check against a real MariaDB 10.11+ (R4-P3-1): privileges
 * granted `TO PUBLIC` apply to every account without SET ROLE, and only plain
 * `SHOW GRANTS` lists them. Run with:
 *   DB_MCP_IT=1 npm run test:integration
 */
import mysql from 'mysql2/promise';
import { afterEach, beforeAll, describe, expect, inject, it } from 'vitest';
import { degradedError, startupExit } from './helpers.js';

const info = inject('mariadb');
const enabled = process.env.DB_MCP_IT === '1' && info !== null;

/**
 * Nothing to revoke: ER_NONEXISTING_GRANT, or ER_INVALID_ROLE ("Invalid role
 * specification `PUBLIC`") on a server where nothing was ever granted to PUBLIC.
 */
const NOTHING_TO_REVOKE = new Set([1141, 1959]);

describe.skipIf(!enabled)('db-mcp against MariaDB', () => {
  const env = () => ({
    DB_TYPE: 'mysql',
    DB_HOST: info!.host,
    DB_PORT: String(info!.port),
    DB_NAME: info!.database,
    DB_USER: info!.ro.user,
    DB_PASSWORD: info!.ro.password,
    // These tests are about the privilege check; TLS verification is covered against MySQL.
    DB_SSLMODE: 'disable',
  });
  const rootConn = () => mysql.createConnection({ host: info!.host, port: info!.port, user: info!.root.user, password: info!.root.password });
  const revokePublic = async () => {
    const root = await rootConn();
    try {
      await root.query(`REVOKE INSERT, DELETE ON \`${info!.database}\`.* FROM PUBLIC`);
    } catch (err) {
      if (!NOTHING_TO_REVOKE.has((err as { errno?: number }).errno ?? 0)) throw err;
    } finally {
      await root.end();
    }
  };
  // PUBLIC grants are server-wide: remove them whatever the test outcome, and
  // before the first test in case an earlier run was killed.
  beforeAll(revokePublic);
  afterEach(revokePublic);

  it('the read-only account passes the check and starts', async () => {
    const r = await startupExit(env());
    expect(r.started).toBe(true);
    expect(r.stderr).toContain('privilege check passed');
  });

  it('refuse (opt-in): write privileges granted TO PUBLIC are seen, so the SELECT-only account is refused', async () => {
    const db = info!.database;
    const root = await rootConn();
    try {
      await root.query(`GRANT INSERT, DELETE ON \`${db}\`.* TO PUBLIC`);
    } finally {
      await root.end();
    }

    // The gap: SHOW GRANTS FOR CURRENT_USER() lists only the account's own rows,
    // yet INSERT works directly, without SET ROLE. Plain SHOW GRANTS lists the PUBLIC row.
    const ro = await mysql.createConnection({ host: info!.host, port: info!.port, user: info!.ro.user, password: info!.ro.password });
    try {
      const [own] = await ro.query({ sql: 'SHOW GRANTS FOR CURRENT_USER()', rowsAsArray: true });
      expect((own as string[][]).flat().join('\n')).not.toMatch(/INSERT|PUBLIC/);
      const [plain] = await ro.query({ sql: 'SHOW GRANTS', rowsAsArray: true });
      expect((plain as string[][]).flat()).toContain(`GRANT INSERT, DELETE ON \`${db}\`.* TO PUBLIC`);
      await ro.query('START TRANSACTION');
      await ro.query(`INSERT INTO \`${db}\`.items (id, name) VALUES (1, 'public')`);
      await ro.query('ROLLBACK');
    } finally {
      await ro.end();
    }

    const r = await startupExit({ ...env(), DB_MCP_GRANT_CHECK: 'refuse' });
    expect(r.started).toBe(false);
    expect(degradedError(r)).toContain('(granted to PUBLIC)');
    expect(r.stderr).toContain(`privileges beyond read-only: INSERT ON \`${db}\`.* (granted to PUBLIC), DELETE ON \`${db}\`.* (granted to PUBLIC)`);
    expect(r.stderr).not.toContain('starting DBHub');
    expect(r.stderr).not.toContain(info!.ro.password);
  });
});
