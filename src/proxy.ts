/**
 * A small stdio JSON-RPC proxy between the MCP client and DBHub.
 *
 * Everything is passed through byte-for-byte, except `tools/call` requests
 * whose arguments contain a MySQL executable comment (`/*!...*\/`, also the
 * MariaDB `/*M!...*\/` form) or an optimizer hint (`/*+...*\/`). DBHub treats
 * those as comments when it applies the row cap, but MySQL executes them, so
 * `SELECT ... LIMIT 0 /*!, 200000 *\/` would return 200,000 rows and a hint
 * such as `/*+ MAX_EXECUTION_TIME(...) *\/` could lift the query timeout. Such
 * a request is answered with a normal MCP tool error and never reaches DBHub.
 *
 * Framing follows the MCP SDK's stdio transport (ReadBuffer in
 * @modelcontextprotocol/core): messages are separated by "\n" (0x0A), a
 * trailing "\r" is ignored, each line is decoded as UTF-8 and parsed with
 * JSON.parse. The proxy parses each line the same way, so it sees exactly the
 * message DBHub would see. Lines that are not JSON, and an unterminated last
 * line, are passed on / dropped exactly as the SDK would treat them.
 *
 * The check is a plain substring test on every string (keys and values) in
 * the request's params, after JSON decoding, so `/*!` escapes do not
 * hide it. DBHub's statement splitter only cuts the SQL into trimmed
 * substrings and re-joins them with "; ", so a sequence absent from the
 * whole text cannot appear in any statement. A `/*!` inside a quoted string
 * literal is rejected too (false positive, accepted for this version).
 */

import type { Readable, Writable } from 'node:stream';

/** `/*!`, `/*M!` (MariaDB) and `/*+`, any case. */
export const EXECUTABLE_COMMENT_RE = /\/\*(?:!|\+|m!)/i;

export const REJECT_CODE = 'EXECUTABLE_COMMENT_NOT_ALLOWED';
export const REJECT_MESSAGE =
  'MySQL executable comments (/*! ... */) and optimizer hints (/*+ ... */) are not allowed. ' +
  'Remove them (a plain /* comment */ is fine) and run the query again.';

/** Same limit as the MCP SDK's stdio ReadBuffer: DBHub would refuse anything larger anyway. */
export const MAX_LINE_BYTES = 10 * 1024 * 1024;

/** True if any string in `value` (object keys included) contains an executable comment. */
export function containsExecutableComment(value: unknown, depth = 0): boolean {
  if (typeof value === 'string') return EXECUTABLE_COMMENT_RE.test(value);
  // JSON.parse output is a tree; the depth bound only guards the stack.
  if (depth > 200) return true;
  if (Array.isArray(value)) return value.some((v) => containsExecutableComment(v, depth + 1));
  if (value !== null && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      if (EXECUTABLE_COMMENT_RE.test(k) || containsExecutableComment(v, depth + 1)) return true;
    }
  }
  return false;
}

function isBlockedCall(msg: unknown): msg is { id?: unknown; params?: unknown } {
  if (msg === null || typeof msg !== 'object' || Array.isArray(msg)) return false;
  const m = msg as { method?: unknown; params?: unknown };
  return m.method === 'tools/call' && containsExecutableComment(m.params);
}

function rejection(id: string | number): object {
  return {
    jsonrpc: '2.0',
    id,
    result: {
      content: [
        {
          type: 'text',
          text: JSON.stringify({ success: false, error: REJECT_MESSAGE, code: REJECT_CODE }, null, 2),
          mimeType: 'application/json',
        },
      ],
      isError: true,
    },
  };
}

export type Verdict =
  | { forward: true }
  /** Do not forward; write `reply` (a serialized line, if any) to the client instead. */
  | { forward: false; reply?: string; blocked: number };

/**
 * Decide what to do with one line (without its "\n"). Only `tools/call`
 * requests (or notifications, or batch members) carrying an executable
 * comment are stopped; everything else, including unparseable lines, is
 * forwarded unchanged. A batch containing a blocked call is not forwarded at
 * all (DBHub's SDK does not accept batches anyway); its blocked requests get
 * an error result in a batch reply.
 */
export function inspectLine(line: Buffer): Verdict {
  // Cheap pre-filter on the raw bytes: a line that contains neither "tools"
  // nor a \u escape (which could spell it) can not be a tools/call request.
  if (line.indexOf('tools') === -1 && line.indexOf('\\u') === -1) return { forward: true };
  let msg: unknown;
  try {
    msg = JSON.parse(line.toString('utf8').replace(/\r$/, ''));
  } catch {
    return { forward: true };
  }
  const items = Array.isArray(msg) ? msg : [msg];
  const blocked = items.filter(isBlockedCall);
  if (!blocked.length) return { forward: true };
  const replies = blocked
    .filter((m) => typeof m.id === 'string' || (typeof m.id === 'number' && Number.isInteger(m.id)))
    .map((m) => rejection(m.id as string | number));
  let reply: string | undefined;
  if (Array.isArray(msg)) reply = replies.length ? `${JSON.stringify(replies)}\n` : undefined;
  else reply = replies.length ? `${JSON.stringify(replies[0])}\n` : undefined;
  return { forward: false, reply, blocked: blocked.length };
}

/**
 * Splits a byte stream into "\n"-terminated lines. Each emitted line keeps its
 * terminating "\n" so it can be forwarded byte-for-byte. Lines longer than
 * `maxLineBytes` are dropped (reported through `onOversize`).
 */
export class LineSplitter {
  private parts: Buffer[] = [];
  private size = 0;
  private dropping = false;

  constructor(
    private readonly onLine: (line: Buffer) => void,
    private readonly onOversize: (bytes: number) => void,
    private readonly maxLineBytes = MAX_LINE_BYTES,
  ) {}

  push(chunk: Buffer): void {
    let start = 0;
    while (start < chunk.length) {
      const nl = chunk.indexOf(0x0a, start);
      const end = nl === -1 ? chunk.length : nl + 1;
      const piece = chunk.subarray(start, end);
      if (!this.dropping) {
        this.parts.push(piece);
        this.size += piece.length;
      } else {
        this.size += piece.length;
      }
      if (!this.dropping && this.size > this.maxLineBytes + 1) {
        this.dropping = true;
        this.parts = [];
      }
      if (nl !== -1) {
        if (this.dropping) this.onOversize(this.size);
        else this.onLine(this.parts.length === 1 ? this.parts[0] : Buffer.concat(this.parts, this.size));
        this.parts = [];
        this.size = 0;
        this.dropping = false;
      }
      start = end;
    }
  }

  /** Bytes of an unterminated line still buffered (dropped at end of input, like the SDK). */
  get pending(): number {
    return this.size;
  }
}

export interface ProxyOptions {
  /** From the MCP client (process.stdin). */
  clientIn: Readable;
  /** To the MCP client (process.stdout). */
  clientOut: Writable;
  /** DBHub's stdin. */
  serverIn: Writable;
  /** DBHub's stdout. */
  serverOut: Readable;
  /** Never receives SQL text. */
  log: { warn: (m: string) => void };
  maxLineBytes?: number;
}

/**
 * Wire client <-> DBHub. Client input is inspected line by line; DBHub output
 * is copied unchanged. Replies generated by the proxy are only written at a
 * line boundary of DBHub's output, so they never split a DBHub message.
 * End of client input ends DBHub's stdin (DBHub then shuts down, as before).
 */
export function startProxy(o: ProxyOptions): void {
  // --- client -> DBHub ---
  let serverBlocked = false;
  const toServer = (buf: Buffer) => {
    if (!o.serverIn.writable) return;
    if (!o.serverIn.write(buf) && !serverBlocked) {
      serverBlocked = true;
      o.clientIn.pause();
      o.serverIn.once('drain', () => {
        serverBlocked = false;
        o.clientIn.resume();
      });
    }
  };
  const splitter = new LineSplitter(
    (line) => {
      const v = inspectLine(line.subarray(0, line.length - 1));
      if (v.forward) {
        toServer(line);
        return;
      }
      o.log.warn(`rejected ${v.blocked} tools/call request(s) containing a MySQL executable comment or optimizer hint (not forwarded to DBHub)`);
      if (v.reply) reply(v.reply);
    },
    (bytes) => o.log.warn(`dropped a client message of ${bytes} bytes (limit ${o.maxLineBytes ?? MAX_LINE_BYTES})`),
    o.maxLineBytes,
  );
  o.clientIn.on('data', (c: Buffer | string) => splitter.push(typeof c === 'string' ? Buffer.from(c, 'utf8') : c));
  o.clientIn.on('end', () => o.serverIn.end());
  o.clientIn.on('error', () => o.serverIn.end());
  // DBHub gone: nothing to do, main() handles its exit.
  o.serverIn.on('error', () => {});

  // --- DBHub -> client ---
  let midLine = false;
  const queued: string[] = [];
  let clientBlocked = false;
  const toClient = (buf: Buffer | string) => {
    if (!o.clientOut.write(buf) && !clientBlocked) {
      clientBlocked = true;
      o.serverOut.pause();
      o.clientOut.once('drain', () => {
        clientBlocked = false;
        o.serverOut.resume();
      });
    }
  };
  const reply = (line: string) => {
    if (midLine) queued.push(line);
    else toClient(line);
  };
  o.serverOut.on('data', (c: Buffer | string) => {
    const buf = typeof c === 'string' ? Buffer.from(c, 'utf8') : c;
    if (!buf.length) return;
    toClient(buf);
    midLine = buf[buf.length - 1] !== 0x0a;
    if (!midLine) while (queued.length) toClient(queued.shift()!);
  });
  o.serverOut.on('end', () => {
    if (queued.length) toClient(`${midLine ? '\n' : ''}${queued.splice(0).join('')}`);
    midLine = false;
  });
  // Client went away (EPIPE): stop DBHub the same way a closed stdin does.
  o.clientOut.on('error', () => o.serverIn.end());
}
