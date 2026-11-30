/**
 * MySQL 8 for the integration tests. Runs only with DB_MCP_IT=1.
 *
 * - DB_MCP_IT_HOST set: use that server (DB_MCP_IT_PORT, default 3306;
 *   DB_MCP_IT_ROOT_USER / DB_MCP_IT_ROOT_PASSWORD, default root / root).
 * - otherwise: start a throwaway container (DB_MCP_IT_IMAGE, default mysql:8.4;
 *   wait up to DB_MCP_IT_WAIT_MS, default 300000, for it to accept connections).
 *
 * Creates database `dbmcp_it` with a 1000-row table and these accounts:
 * a read-only one, a read-write one (refused by the startup privilege check;
 * started with DB_MCP_GRANT_CHECK=warn to exercise DBHub's own read-only
 * layers), a read-only one whose password contains @:/#'" and ${...}, one
 * with a column-level UPDATE and one whose SELECT comes from a role.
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

declare module 'vitest' {
  export interface ProvidedContext {
    mysql: MySqlInfo | null;
  }
}

const IMAGE = process.env.DB_MCP_IT_IMAGE ?? 'mysql:8.4';
let containerName: string | undefined;

function docker(args: string[]): string {
  return execFileSync('docker', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

async function waitForMySql(info: MySqlInfo, deadline: number): Promise<void> {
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

  if (!process.env.DB_MCP_IT_HOST) {
    containerName = `db-mcp-it-${process.pid}`;
    const out = docker([
      'run', '-d', '--rm', '--name', containerName,
      '-e', `MYSQL_ROOT_PASSWORD=${info.root.password}`,
      '-p', '127.0.0.1::3306',
      IMAGE,
    ]);
    if (!out) throw new Error('docker run returned no container id');
    const mapped = docker(['port', containerName, '3306/tcp']).split('\n')[0];
    info.port = Number(mapped.slice(mapped.lastIndexOf(':') + 1));
  }
  // First start initialises the data dir and restarts mysqld once; slow disks need longer.
  try {
    await waitForMySql(info, Date.now() + Number(process.env.DB_MCP_IT_WAIT_MS ?? 300_000));
  } catch (err) {
    // Teardown only runs after a successful setup: do not leave the container behind.
    if (containerName) {
      try { docker(['rm', '-f', containerName]); } catch { /* already gone */ }
    }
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

  project.provide('mysql', info);

  return async () => {
    if (containerName) {
      try {
        docker(['rm', '-f', containerName]);
      } catch {
        // already gone
      }
    }
  };
}
