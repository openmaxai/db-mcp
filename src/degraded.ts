/**
 * Degraded mode: what db-mcp serves when it can not start DBHub because the
 * configuration is unusable (invalid environment, a refused or unresolvable
 * DB_HOST, or a failed privilege check under DB_MCP_GRANT_CHECK=refuse).
 *
 * Exiting at startup leaves the agent with nothing but "no such tool": the
 * MCP client never gets a tools/list. Instead db-mcp answers the MCP
 * handshake itself, lists the same two tools with the same input schemas as
 * DBHub, and answers every tools/call with a tool error (code CONFIG_ERROR)
 * that says what is wrong and how to fix it.
 *
 * Security: this server never opens a database connection, never starts
 * DBHub and never reads tool arguments beyond the tool name. The message is
 * built from db-mcp's own validation errors (which never contain the
 * password) and passed through the stderr redactor once more before it is
 * sent.
 *
 * Framing is the MCP stdio transport (newline-delimited JSON-RPC 2.0), as in
 * proxy.ts.
 */

import type { Readable, Writable } from 'node:stream';
import { LineSplitter } from './proxy.js';
import { redact } from './redact.js';
import { VERSION } from './version.js';

export const CONFIG_ERROR_CODE = 'CONFIG_ERROR';

/** What the agent is told to do after any configuration error. */
export const RESTART_HINT =
  'db-mcp has not connected to the database and will not until the configuration is fixed. ' +
  'Fix the settings of this database connection (the environment of the db-mcp MCP server; in OpenMax: edit or recreate the connection), then restart the agent session.';

/** Protocol versions the MCP SDK in DBHub 2.1.0 accepts (newest first). */
export const SUPPORTED_PROTOCOL_VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05', '2024-10-07'] as const;

/**
 * The tool definitions DBHub 2.1.0 lists for db-mcp's generated config
 * (single MySQL source, execute_sql read-only with max_rows 500), verbatim,
 * so the agent sees the same tools whether or not the configuration is
 * valid. scripts/smoke-packed.mjs and the MySQL integration test compare
 * them with DBHub's live tools/list.
 */
export const TOOLS = [
  {
    name: 'execute_sql',
    description: 'Execute SQL queries on the mysql database [READ-ONLY MODE] (limited to 500 rows; capped results carry "truncated": true)',
    inputSchema: {
      type: 'object',
      $schema: 'https://json-schema.org/draft/2020-12/schema',
      properties: { sql: { type: 'string', description: 'SQL to execute (multiple statements separated by ;)' } },
      required: ['sql'],
    },
    annotations: { title: 'Execute SQL (mysql)', readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  {
    name: 'search_objects',
    description: 'Search and list database objects on the mysql database',
    inputSchema: {
      type: 'object',
      $schema: 'https://json-schema.org/draft/2020-12/schema',
      properties: {
        object_type: { type: 'string', enum: ['schema', 'table', 'view', 'column', 'procedure', 'function', 'index'], description: 'Object type to search' },
        pattern: { default: '%', description: 'LIKE pattern (% = any chars, _ = one char)', type: 'string' },
        schema: { description: 'Filter to schema', type: 'string' },
        table: { description: 'Filter to table (requires schema; column/index only)', type: 'string' },
        detail_level: { default: 'names', description: 'Detail: names (minimal), summary (metadata), full (all)', type: 'string', enum: ['names', 'summary', 'full'] },
        limit: { default: 100, description: 'Max results', type: 'integer', exclusiveMinimum: 0, maximum: 1000 },
      },
      required: ['object_type'],
    },
    annotations: { title: 'Search Database Objects (mysql)', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
] as const;

const TOOL_NAMES: ReadonlySet<string> = new Set(TOOLS.map((t) => t.name));

/** The text the agent receives: the problem, then how to fix it. Redacted. */
export function configErrorMessage(problem: string): string {
  return redact(`${problem.trim()}\n\n${RESTART_HINT}`);
}

type Id = string | number;
type Reply = { jsonrpc: '2.0'; id: Id | null } & ({ result: unknown } | { error: { code: number; message: string } });

/** The tools/call result for a known tool: an MCP tool error shaped like DBHub's (and the proxy's) errors. */
export function configErrorResult(message: string): object {
  return {
    content: [
      {
        type: 'text',
        text: JSON.stringify({ success: false, error: message, code: CONFIG_ERROR_CODE }, null, 2),
        mimeType: 'application/json',
      },
    ],
    isError: true,
  };
}

function validId(id: unknown): id is Id {
  return typeof id === 'string' || (typeof id === 'number' && Number.isInteger(id));
}

/**
 * Answer one parsed JSON-RPC message. Returns the reply, or undefined for
 * notifications, responses and anything without a usable id (as the MCP SDK
 * does).
 */
export function handleMessage(msg: unknown, message: string): Reply | undefined {
  if (msg === null || typeof msg !== 'object' || Array.isArray(msg)) return undefined;
  const m = msg as { id?: unknown; method?: unknown; params?: unknown };
  if (typeof m.method !== 'string' || !validId(m.id)) return undefined;
  const id = m.id;
  const params = (m.params !== null && typeof m.params === 'object' ? m.params : {}) as Record<string, unknown>;
  switch (m.method) {
    case 'initialize': {
      const asked = params.protocolVersion;
      const protocolVersion =
        typeof asked === 'string' && (SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(asked) ? asked : SUPPORTED_PROTOCOL_VERSIONS[0];
      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion,
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: 'db-mcp', version: VERSION },
          instructions: `db-mcp is not configured correctly; every tool call returns ${CONFIG_ERROR_CODE}.\n${message}`,
        },
      };
    }
    case 'ping':
      return { jsonrpc: '2.0', id, result: {} };
    case 'tools/list':
      return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
    case 'tools/call': {
      const name = params.name;
      if (typeof name === 'string' && TOOL_NAMES.has(name)) return { jsonrpc: '2.0', id, result: configErrorResult(message) };
      return { jsonrpc: '2.0', id, error: { code: -32602, message: `Tool ${String(name)} not found` } };
    }
    default:
      return { jsonrpc: '2.0', id, error: { code: -32601, message: 'Method not found' } };
  }
}

export interface DegradedOptions {
  input: Readable;
  output: Writable;
  /** The redacted text from configErrorMessage(). */
  message: string;
  log: { warn: (m: string) => void };
}

/**
 * Serve the configuration error until the client closes stdin. Resolves when
 * the input ends; the caller exits with code 2.
 */
export function serveConfigError(o: DegradedOptions): Promise<void> {
  return new Promise((resolve) => {
    let calls = 0;
    const splitter = new LineSplitter(
      (line) => {
        let msg: unknown;
        try {
          msg = JSON.parse(line.toString('utf8').replace(/\r?\n$/, ''));
        } catch {
          return;
        }
        const reply = handleMessage(msg, o.message);
        if (!reply) return;
        if ('result' in reply && (msg as { method?: string }).method === 'tools/call' && ++calls === 1) {
          o.log.warn(`answering tool calls with ${CONFIG_ERROR_CODE} (configuration error; no database connection is made)`);
        }
        if (o.output.writable) o.output.write(`${JSON.stringify(reply)}\n`);
      },
      () => {},
    );
    o.input.on('data', (c: Buffer | string) => splitter.push(typeof c === 'string' ? Buffer.from(c, 'utf8') : c));
    o.input.once('end', () => resolve());
    o.input.once('error', () => resolve());
    o.output.on('error', () => resolve());
  });
}
