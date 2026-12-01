import { PassThrough } from 'node:stream';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  CONFIG_ERROR_CODE,
  RESTART_HINT,
  SUPPORTED_PROTOCOL_VERSIONS,
  TOOLS,
  configErrorMessage,
  handleMessage,
  serveConfigError,
} from '../../src/degraded.js';
import { clearSecrets, registerSecret } from '../../src/redact.js';
import { VERSION } from '../../src/version.js';

afterEach(() => clearSecrets());

const MSG = configErrorMessage('DB_HOST=10.0.0.1 is a private network (RFC 1918) address.');

describe('configErrorMessage', () => {
  it('is the problem followed by the fix', () => {
    expect(MSG).toBe(`DB_HOST=10.0.0.1 is a private network (RFC 1918) address.\n\n${RESTART_HINT}`);
    expect(RESTART_HINT).toMatch(/has not connected to the database/);
  });

  it('redacts a registered password in every encoding, and DSN credentials', () => {
    const pw = `s3cr"et/@x`;
    registerSecret(pw);
    const m = configErrorMessage(`boom ${pw} ${encodeURIComponent(pw)} ${JSON.stringify(pw)} mysql://u:${pw}@h/db`);
    expect(m).not.toContain(pw);
    expect(m).not.toContain(encodeURIComponent(pw));
    expect(m).not.toContain('s3cr');
    expect(m).toContain('mysql://***@h/db');
  });
});

describe('handleMessage', () => {
  const req = (method: string, params?: unknown, id: unknown = 1) => ({ jsonrpc: '2.0', id, method, ...(params === undefined ? {} : { params }) });

  it('initialize: echoes a supported protocol version, offers tools, carries the error in instructions', () => {
    const r = handleMessage(req('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'c', version: '1' } }), MSG) as any;
    expect(r).toMatchObject({ jsonrpc: '2.0', id: 1 });
    expect(r.result.protocolVersion).toBe('2024-11-05');
    expect(r.result.capabilities).toEqual({ tools: { listChanged: false } });
    expect(r.result.serverInfo).toEqual({ name: 'db-mcp', version: VERSION });
    expect(r.result.instructions).toContain(CONFIG_ERROR_CODE);
    expect(r.result.instructions).toContain('private network');
  });

  it('initialize: an unknown protocol version gets the newest supported one', () => {
    const r = handleMessage(req('initialize', { protocolVersion: '1999-01-01' }), MSG) as any;
    expect(r.result.protocolVersion).toBe(SUPPORTED_PROTOCOL_VERSIONS[0]);
  });

  it('tools/list: the same two tools DBHub lists', () => {
    const r = handleMessage(req('tools/list', {}), MSG) as any;
    expect(r.result.tools.map((t: { name: string }) => t.name)).toEqual(['execute_sql', 'search_objects']);
    expect(r.result.tools).toBe(TOOLS);
    expect(TOOLS[0].inputSchema.required).toEqual(['sql']);
    expect(TOOLS[1].inputSchema.required).toEqual(['object_type']);
  });

  it('tools/call on either tool: an MCP tool error with code CONFIG_ERROR and the message; arguments are ignored', () => {
    for (const name of ['execute_sql', 'search_objects']) {
      const r = handleMessage(req('tools/call', { name, arguments: { sql: 'DELETE FROM t # x' } }, 'a'), MSG) as any;
      expect(r.id).toBe('a');
      expect(r.result.isError).toBe(true);
      expect(r.result.content).toHaveLength(1);
      expect(r.result.content[0]).toMatchObject({ type: 'text', mimeType: 'application/json' });
      expect(JSON.parse(r.result.content[0].text)).toEqual({ success: false, error: MSG, code: CONFIG_ERROR_CODE });
    }
  });

  it('tools/call on an unknown tool: JSON-RPC invalid params, as DBHub', () => {
    expect(handleMessage(req('tools/call', { name: 'drop_db' }), MSG)).toEqual({ jsonrpc: '2.0', id: 1, error: { code: -32602, message: 'Tool drop_db not found' } });
  });

  it('ping answers; other methods are "Method not found"', () => {
    expect(handleMessage(req('ping'), MSG)).toEqual({ jsonrpc: '2.0', id: 1, result: {} });
    expect(handleMessage(req('resources/list'), MSG)).toEqual({ jsonrpc: '2.0', id: 1, error: { code: -32601, message: 'Method not found' } });
  });

  it('notifications, responses, batches and malformed messages get no reply', () => {
    expect(handleMessage({ jsonrpc: '2.0', method: 'notifications/initialized' }, MSG)).toBeUndefined();
    expect(handleMessage({ jsonrpc: '2.0', id: 1, result: {} }, MSG)).toBeUndefined();
    expect(handleMessage([req('tools/list')], MSG)).toBeUndefined();
    expect(handleMessage(req('tools/list', {}, 1.5), MSG)).toBeUndefined();
    expect(handleMessage(req('tools/list', {}, null), MSG)).toBeUndefined();
    expect(handleMessage('x', MSG)).toBeUndefined();
    expect(handleMessage(null, MSG)).toBeUndefined();
  });
});

describe('serveConfigError', () => {
  it('answers newline-delimited requests (CRLF too), skips non-JSON lines, resolves when stdin ends', async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    let out = '';
    output.setEncoding('utf8');
    output.on('data', (d: string) => (out += d));
    const log = { warn: vi.fn() };
    const done = serveConfigError({ input, output, message: MSG, log });
    input.write('not json\n');
    input.write(`${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' })}\r\n`);
    // A request split across two chunks.
    const call = JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'execute_sql', arguments: { sql: 'SELECT 1' } } });
    input.write(call.slice(0, 10));
    input.write(`${call.slice(10)}\n`);
    input.write(`${JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'execute_sql', arguments: { sql: 'SELECT 2' } } })}\n`);
    input.end();
    await done;
    const lines = out.split('\n').filter(Boolean).map((l) => JSON.parse(l));
    expect(lines.map((l) => l.id)).toEqual([1, 2, 3]);
    expect(lines[1].result.isError).toBe(true);
    // Logged once, not per call; never the SQL.
    expect(log.warn).toHaveBeenCalledTimes(1);
    expect(log.warn.mock.calls[0][0]).not.toContain('SELECT');
  });
});
