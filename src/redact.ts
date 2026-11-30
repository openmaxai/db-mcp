/**
 * Secret redaction for everything db-mcp (and the DBHub child process) writes
 * to stderr. stdout is the MCP channel and is never touched.
 */

const secrets = new Set<string>();

/** Register a value that must never appear in any error text or log line. */
export function registerSecret(value: string | undefined): void {
  if (!value) return;
  secrets.add(value);
  // DBHub builds a DSN with the password percent-encoded; redact that form too.
  // Other encodings it may show up in: percent-encoded (DBHub DSNs) and
  // JSON / JS string escaped (quoted values in error messages).
  for (const form of [encodeURIComponent(value), JSON.stringify(value).slice(1, -1)]) {
    if (form !== value) secrets.add(form);
  }
}

/** Only for tests. */
export function clearSecrets(): void {
  secrets.clear();
}

// scheme://userinfo@ -> scheme://***@ (any DSN / URL with credentials).
const DSN_USERINFO = /\b([a-z][a-z0-9+.-]*:\/\/)[^\s/@]+@/gi;

export function redact(text: string): string {
  let out = text;
  // Longest first, so a secret that contains another is fully removed.
  for (const s of [...secrets].sort((a, b) => b.length - a.length)) {
    out = out.split(s).join('***');
  }
  return out.replace(DSN_USERINFO, '$1***@');
}

/**
 * Line-buffered redacting pass-through, so a secret split across two chunks
 * is still caught. Call flush() when the source ends.
 */
export function createLineRedactor(write: (s: string) => void): { push: (chunk: string) => void; flush: () => void } {
  let buf = '';
  return {
    push(chunk: string) {
      buf += chunk;
      const nl = buf.lastIndexOf('\n');
      if (nl < 0) {
        // Bound memory for a child that never writes a newline.
        if (buf.length > 64 * 1024) {
          write(redact(buf));
          buf = '';
        }
        return;
      }
      write(redact(buf.slice(0, nl + 1)));
      buf = buf.slice(nl + 1);
    },
    flush() {
      if (buf) write(redact(buf));
      buf = '';
    },
  };
}
