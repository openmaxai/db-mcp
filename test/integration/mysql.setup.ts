/**
 * MySQL 8 (and MariaDB) for the integration tests. Runs only with DB_MCP_IT=1.
 *
 * - DB_MCP_IT_HOST set: use that server (DB_MCP_IT_PORT, default 3306;
 *   DB_MCP_IT_ROOT_USER / DB_MCP_IT_ROOT_PASSWORD, default root / root).
 * - otherwise: start a throwaway container (DB_MCP_IT_IMAGE, default mysql:8.4;
 *   wait up to DB_MCP_IT_WAIT_MS, default 300000, for it to accept connections).
 *
 * Creates database `dbmcp_it` with a 1000-row table and these accounts:
 * a read-only one, a read-write one (started under the default
 * DB_MCP_GRANT_CHECK=warn to show that the tool still only reads; exits 2
 * under the opt-in refuse), a read-only one whose password contains @:/#'" and ${...}, one
 * with a column-level UPDATE and one whose SELECT comes from a role.
 *
 * MariaDB (for `GRANT ... TO PUBLIC`, MariaDB 10.11+):
 * - DB_MCP_IT_MARIADB_HOST set: use that server (DB_MCP_IT_MARIADB_PORT,
 *   default 3306; DB_MCP_IT_MARIADB_ROOT_USER / _ROOT_PASSWORD, default
 *   root / root).
 * - otherwise, if DB_MCP_IT_HOST is not set either: start a throwaway
 *   container (DB_MCP_IT_MARIADB_IMAGE, default mariadb:11.4).
 * - otherwise (existing MySQL server, no MariaDB given): the MariaDB tests
 *   are skipped.
 * Creates database `dbmcp_it` and a read-only account `dbmcp_ro` there.
 */
import { execFileSync } from 'node:child_process';
import mysql from 'mysql2/promise';
import type { TestProject } from 'vitest/node';

export interface MySqlInfo {
  host: string;
  port: number;
  database: string;
  ro: { user: string; password: string };
  rw: { user: string; password: string };
  special: { user: string; password: string };
  colUpdate: { user: string; password: string };
  roleOnly: { user: string; password: string };
  root: { user: string; password: string };
}

export interface MariaDbInfo {
  host: string;
  port: number;
  database: string;
  ro: { user: string; password: string };
  root: { user: string; password: string };
}

declare module 'vitest' {
  export interface ProvidedContext {
    mysql: MySqlInfo | null;
    mariadb: MariaDbInfo | null;
  }
}

const IMAGE = process.env.DB_MCP_IT_IMAGE ?? 'mysql:8.4';
const MARIADB_IMAGE = process.env.DB_MCP_IT_MARIADB_IMAGE ?? 'mariadb:11.4';
const containers: string[] = [];

function docker(args: string[]): string {
  return execFileSync('docker', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

function removeContainers(): void {
  for (const name of containers.splice(0)) {
    try {
      docker(['rm', '-f', name]);
    } catch {
      // already gone
    }
  }
}

/** Start a throwaway container publishing 3306 on a random loopback port; returns that port. */
function startContainer(name: string, image: string, env: string[]): number {
  containers.push(name);
  const out = docker(['run', '-d', '--rm', '--name', name, ...env.flatMap((e) => ['-e', e]), '-p', '127.0.0.1::3306', image]);
  if (!out) throw new Error('docker run returned no container id');
  const mapped = docker(['port', name, '3306/tcp']).split('\n')[0];
  return Number(mapped.slice(mapped.lastIndexOf(':') + 1));
}

async function waitForMySql(info: { host: string; port: number; root: { user: string; password: string } }, deadline: number): Promise<void> {
  for (;;) {
    try {
      const c = await mysql.createConnection({ host: info.host, port: info.port, user: info.root.user, password: info.root.password,
      // Test-only admin login to a local throwaway server: MySQL 8.4's default caching_sha2_password
      // needs the server key over a non-TLS socket. Never used for the accounts under test.
      allowPublicKeyRetrieval: true });
      await c.end();
      return;
    } catch (err) {
      // Only "not up yet" errors are worth retrying; anything else (auth, config) fails fast.
      const code = (err as { code?: string }).code ?? '';
      const starting = ['ECONNREFUSED', 'ECONNRESET', 'PROTOCOL_CONNECTION_LOST', 'ETIMEDOUT'].includes(code);
      if (!starting || Date.now() > deadline) throw err;
      await new Promise((r) => setTimeout(r, 1000));
    }
  }
}

export default async function setup(project: TestProject) {
  if (process.env.DB_MCP_IT !== '1') {
    project.provide('mysql', null);
    project.provide('mariadb', null);
    return;
  }
  const info: MySqlInfo = {
    host: process.env.DB_MCP_IT_HOST ?? '127.0.0.1',
    port: Number(process.env.DB_MCP_IT_PORT ?? 3306),
    database: 'dbmcp_it',
    ro: { user: 'dbmcp_ro', password: 'ro-Pass-1' },
    rw: { user: 'dbmcp_rw', password: 'rw-Pass-1' },
    special: { user: 'dbmcp_special', password: `p@ss:/#'"w0rd\${HOME}%41` },
    colUpdate: { user: 'dbmcp_colupd', password: 'colupd-Pass-1' },
    roleOnly: { user: 'dbmcp_role', password: 'role-Pass-1' },
    root: { user: process.env.DB_MCP_IT_ROOT_USER ?? 'root', password: process.env.DB_MCP_IT_ROOT_PASSWORD ?? 'root' },
  };

  const mariadb: MariaDbInfo | null =
    process.env.DB_MCP_IT_MARIADB_HOST || !process.env.DB_MCP_IT_HOST
      ? {
          host: process.env.DB_MCP_IT_MARIADB_HOST ?? '127.0.0.1',
          port: Number(process.env.DB_MCP_IT_MARIADB_PORT ?? 3306),
          database: 'dbmcp_it',
          ro: { user: 'dbmcp_ro', password: 'ro-Pass-1' },
          root: { user: process.env.DB_MCP_IT_MARIADB_ROOT_USER ?? 'root', password: process.env.DB_MCP_IT_MARIADB_ROOT_PASSWORD ?? 'root' },
        }
      : null;

  // Teardown only runs after a successful setup: do not leave containers behind on failure.
  try {
    if (!process.env.DB_MCP_IT_HOST) {
      info.port = startContainer(`db-mcp-it-${process.pid}`, IMAGE, [`MYSQL_ROOT_PASSWORD=${info.root.password}`]);
    }
    if (mariadb && !process.env.DB_MCP_IT_MARIADB_HOST) {
      mariadb.port = startContainer(`db-mcp-it-mariadb-${process.pid}`, MARIADB_IMAGE, [`MARIADB_ROOT_PASSWORD=${mariadb.root.password}`]);
    }
    // First start initialises the data dir and restarts mysqld once; slow disks need longer.
    const deadline = Date.now() + Number(process.env.DB_MCP_IT_WAIT_MS ?? 300_000);
    await waitForMySql(info, deadline);
    if (mariadb) await waitForMySql(mariadb, deadline);
  } catch (err) {
    removeContainers();
    throw err;
  }

  const c = await mysql.createConnection({
    host: info.host, port: info.port, user: info.root.user, password: info.root.password,
      // Test-only admin login to a local throwaway server: MySQL 8.4's default caching_sha2_password
      // needs the server key over a non-TLS socket. Never used for the accounts under test.
      allowPublicKeyRetrieval: true, multipleStatements: true,
  });
  const db = info.database;
  await c.query(`DROP DATABASE IF EXISTS \`${db}\`; CREATE DATABASE \`${db}\``);
  await c.query(`CREATE TABLE \`${db}\`.items (id INT PRIMARY KEY, name VARCHAR(50) NOT NULL, qty INT NOT NULL)`);
  const rows = Array.from({ length: 1000 }, (_, i) => [i + 1, `item-${i + 1}`, i % 17]);
  await c.query(`INSERT INTO \`${db}\`.items (id, name, qty) VALUES ?`, [rows]);
  for (const a of [info.ro, info.rw, info.special, info.colUpdate, info.roleOnly]) {
    await c.query('DROP USER IF EXISTS ?@?', [a.user, '%']);
    await c.query('CREATE USER ?@? IDENTIFIED BY ?', [a.user, '%', a.password]);
  }
  // The read-only account exactly as the README tells customers to create it.
  await c.query(`GRANT SELECT, SHOW VIEW ON \`${db}\`.* TO ?@?`, [info.ro.user, '%']);
  await c.query(`GRANT SELECT, SHOW VIEW ON \`${db}\`.* TO ?@?`, [info.special.user, '%']);
  await c.query(`GRANT ALL PRIVILEGES ON \`${db}\`.* TO ?@?`, [info.rw.user, '%']);
  await c.query(`GRANT SELECT ON \`${db}\`.* TO ?@?`, [info.colUpdate.user, '%']);
  await c.query(`GRANT UPDATE (qty) ON \`${db}\`.items TO ?@?`, [info.colUpdate.user, '%']);
  await c.query("DROP ROLE IF EXISTS 'dbmcp_reader'");
  await c.query("CREATE ROLE 'dbmcp_reader'");
  await c.query(`GRANT SELECT ON \`${db}\`.* TO 'dbmcp_reader'`);
  await c.query("GRANT 'dbmcp_reader' TO ?@?", [info.roleOnly.user, '%']);
  await c.query("SET DEFAULT ROLE 'dbmcp_reader' TO ?@?", [info.roleOnly.user, '%']);
  await c.end();

  if (mariadb) {
    const m = await mysql.createConnection({ host: mariadb.host, port: mariadb.port, user: mariadb.root.user, password: mariadb.root.password, multipleStatements: true });
    await m.query(`DROP DATABASE IF EXISTS \`${mariadb.database}\`; CREATE DATABASE \`${mariadb.database}\``);
    await m.query(`CREATE TABLE \`${mariadb.database}\`.items (id INT PRIMARY KEY, name VARCHAR(50) NOT NULL)`);
    await m.query('DROP USER IF EXISTS ?@?', [mariadb.ro.user, '%']);
    await m.query('CREATE USER ?@? IDENTIFIED BY ?', [mariadb.ro.user, '%', mariadb.ro.password]);
    await m.query(`GRANT SELECT, SHOW VIEW ON \`${mariadb.database}\`.* TO ?@?`, [mariadb.ro.user, '%']);
    await m.end();
  }

  project.provide('mysql', info);
  project.provide('mariadb', mariadb);

  return async () => {
    removeContainers();
  };
}
