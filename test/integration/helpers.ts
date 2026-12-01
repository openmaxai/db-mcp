import { spawn, type ChildProcess } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { INSTRUCTIONS } from '../../src/degraded.js';

const here = path.dirname(fileURLToPath(import.meta.url));
export const runner = path.join(here, 'runner.mjs');
export const bin = path.resolve(here, '../../dist/index.js');

export interface Server {
  child: ChildProcess;
  stderr: () => string;
  callTool: (name: string, args: Record<string, unknown>) => Promise<ToolResult>;
  listTools: () => Promise<{ name: string; description: string }[]>;
  close: () => Promise<void>;
}

export interface ToolResult {
  isError: boolean;
  body: any;
}

/** Spawn a server and complete the MCP handshake (newline-delimited JSON-RPC, no SDK). */
export async function startServer(env: Record<string, string>, entry = runner): Promise<Server> {
  const child = spawn(process.execPath, [entry], {
    env: { PATH: process.env.PATH ?? '', ...env },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  let err = '';
  child.stderr!.setEncoding('utf8');
  child.stderr!.on('data', (d: string) => (err += d));
  let buf = '';
  let nextId = 0;
  const waiters = new Map<number, (m: any) => void>();
  child.stdout!.setEncoding('utf8');
  child.stdout!.on('data', (d: string) => {
    buf += d;
    let nl;
    while ((nl = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      if (msg.id !== undefined) waiters.get(msg.id)?.(msg);
    }
  });
  const exited = new Promise<void>((r) => child.once('exit', () => r()));
  const request = (method: string, params: unknown = {}) =>
    new Promise<any>((resolve, reject) => {
      const id = ++nextId;
      waiters.set(id, (m) => (m.error ? reject(new Error(JSON.stringify(m.error))) : resolve(m.result)));
      exited.then(() => reject(new Error(`server exited:\n${err}`)));
      child.stdin!.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    });

  await request('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'it', version: '0' } });
  child.stdin!.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);

  return {
    child,
    stderr: () => err,
    async listTools() {
      return (await request('tools/list')).tools;
    },
    async callTool(name, args) {
      const r = await request('tools/call', { name, arguments: args });
      const text = r.content?.[0]?.text ?? '';
      let body: any = text;
      try {
        body = JSON.parse(text);
      } catch {
        // plain text
      }
      return { isError: r.isError === true, body };
    },
    async close() {
      child.kill('SIGTERM');
      await exited;
    },
  };
}

export interface StartupResult {
  /** Exit code; null if the server started (or hung) and was killed. */
  code: number | null;
  stderr: string;
  /** db-mcp got past the privilege check and logged `starting DBHub`. */
  started: boolean;
  /** Degraded mode: the tool names tools/list returned (undefined if there was no answer). */
  tools?: string[];
  /** Degraded mode: the `error` of the CONFIG_ERROR tool result for execute_sql (undefined if none). */
  configError?: string;
  /** The `instructions` of the initialize result, if any. */
  instructions?: string;
  /** Everything the server wrote to stdout. */
  stdout: string;
}

/**
 * Start the test runner as an MCP client would (initialize, tools/list, one
 * execute_sql call), close stdin, and wait for it to exit on its own: a
 * startup refusal serves degraded mode (CONFIG_ERROR) and exits 2 once stdin
 * is closed. If it starts DBHub instead (a regression in a refusal test) or
 * is still running after `timeoutMs`, it is killed and the result returned,
 * so the test fails on its assertions, quickly, and its cleanup hooks still
 * run.
 */
export function startupExit(env: Record<string, string>, timeoutMs = 30_000, entry = runner): Promise<StartupResult> {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [entry], { env: { PATH: process.env.PATH ?? '', ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
    let err = '';
    let out = '';
    let started = false;
    const timer = setTimeout(() => child.kill('SIGKILL'), timeoutMs);
    child.stderr!.setEncoding('utf8');
    child.stderr!.on('data', (d: string) => {
      err += d;
      if (!started && err.includes('starting DBHub')) {
        started = true;
        child.kill('SIGTERM');
      }
    });
    child.stdout!.setEncoding('utf8');
    child.stdout!.on('data', (d: string) => (out += d));
    child.stdin!.on('error', () => {});
    child.stdin!.end(
      [
        { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'it', version: '0' } } },
        { jsonrpc: '2.0', method: 'notifications/initialized' },
        { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
        { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'execute_sql', arguments: { sql: 'SELECT 1' } } },
      ]
        .map((m) => `${JSON.stringify(m)}\n`)
        .join(''),
    );
    child.on('close', (code) => {
      clearTimeout(timer);
      let tools: string[] | undefined;
      let configError: string | undefined;
      let instructions: string | undefined;
      for (const line of out.split('\n').filter((l) => l.trim())) {
        let m: any;
        try {
          m = JSON.parse(line);
        } catch {
          continue;
        }
        if (m.id === 1) instructions = m.result?.instructions;
        if (m.id === 2) tools = m.result?.tools?.map((t: { name: string }) => t.name);
        if (m.id === 3 && m.result?.isError) {
          try {
            const body = JSON.parse(m.result.content[0].text);
            if (body.code === 'CONFIG_ERROR') configError = body.error;
          } catch {
            // not a CONFIG_ERROR result
          }
        }
      }
      resolve({ code: started ? null : code, stderr: err, started, tools, configError, instructions, stdout: out });
    });
  });
}

/** Assert a degraded-mode startup: exit 2 after stdin closed, both tools listed, CONFIG_ERROR on the call. Returns the error text. */
export function degradedError(r: StartupResult): string {
  if (r.started) throw new Error(`expected degraded mode, but DBHub started:\n${r.stderr}`);
  if (r.code !== 2) throw new Error(`expected exit 2 after degraded mode, got ${r.code}:\n${r.stderr}`);
  if (JSON.stringify(r.tools) !== JSON.stringify(['execute_sql', 'search_objects'])) throw new Error(`degraded tools/list returned ${JSON.stringify(r.tools)}`);
  if (r.instructions !== INSTRUCTIONS) throw new Error(`degraded initialize instructions are not the fixed sentence: ${JSON.stringify(r.instructions)}`);
  if (r.configError === undefined) throw new Error(`no CONFIG_ERROR tool result on stdout:\n${r.stdout}`);
  return r.configError;
}

/** The statements array of a successful execute_sql result. */
export function statements(r: ToolResult): { rows: any[]; count: number; truncated?: boolean }[] {
  if (r.isError) throw new Error(`tool error: ${JSON.stringify(r.body)}`);
  return r.body?.data?.statements ?? r.body?.statements;
}

export function errorText(r: ToolResult): string {
  return typeof r.body === 'string' ? r.body : JSON.stringify(r.body);
}
