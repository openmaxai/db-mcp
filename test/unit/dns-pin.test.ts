import { spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { describe, expect, it } from 'vitest';
import { DNS_PIN_PRELOAD } from '../../src/launcher.js';

/** Run `script` in a fresh Node with the DNS pin preloaded, as the launcher runs DBHub. */
function withPin(env: Record<string, string>, script: string) {
  const r = spawnSync(process.execPath, ['--import', pathToFileURL(DNS_PIN_PRELOAD).href, '--input-type=module', '-e', script], {
    env: { PATH: process.env.PATH ?? '', ...env },
    encoding: 'utf8',
    timeout: 20_000,
  });
  return { code: r.status, stdout: r.stdout, stderr: r.stderr };
}

const PROBE = `
import dns from 'node:dns';
import net from 'node:net';
const out = {};
const cb = (k) => new Promise((r) => dns.lookup(...k.args, (err, a, f) => r(err ? err.code : JSON.stringify([a, f]))));
out.single = await cb({ args: ['DB.Example.com.'] });
out.all = await cb({ args: ['db.example.com', { all: true }] });
out.v6only = await cb({ args: ['db.example.com', 6] });
out.other = await cb({ args: ['evil.example.com'] });
out.literal = await cb({ args: ['192.0.2.1'] });
out.promise = JSON.stringify(await dns.promises.lookup('db.example.com'));
out.promiseOther = await dns.promises.lookup('evil.example.com').then(() => 'resolved', (e) => e.code);
out.env = [process.env.DBMCP_PIN_HOST, process.env.DBMCP_PIN_ADDRESS].join(',');
// net.connect (as mysql2 uses it) dials the pinned address for the name.
const srv = net.createServer((s) => s.destroy());
await new Promise((r) => srv.listen(0, '127.0.0.1', r));
out.connect = await new Promise((r) => {
  const s = net.connect(srv.address().port, 'db.example.com');
  s.on('connect', () => { r(s.remoteAddress); s.destroy(); });
  s.on('error', (e) => r(e.code));
});
srv.close();
console.log(JSON.stringify(out));
`;

describe('dns-pin preload (DBHub process)', () => {
  it('answers only the pinned name, with only the pinned address, and net.connect dials it', () => {
    const r = withPin({ DBMCP_PIN_HOST: 'db.example.com', DBMCP_PIN_ADDRESS: '127.0.0.1' }, PROBE);
    expect(r.stderr).toBe('');
    expect(JSON.parse(r.stdout)).toEqual({
      single: '["127.0.0.1",4]',
      all: '[[{"address":"127.0.0.1","family":4}],null]',
      v6only: 'ENOTFOUND',
      other: 'ENOTFOUND',
      literal: '["192.0.2.1",4]',
      promise: '{"address":"127.0.0.1","family":4}',
      promiseOther: 'ENOTFOUND',
      // Removed from the environment before DBHub loads.
      env: ',',
      connect: '127.0.0.1',
    });
  });

  it('refuses to start without a valid pin (fail closed)', () => {
    const cases: Record<string, string>[] = [{}, { DBMCP_PIN_HOST: 'db.example.com' }, { DBMCP_PIN_HOST: 'db.example.com', DBMCP_PIN_ADDRESS: 'db.example.com' }];
    for (const env of cases) {
      const r = withPin(env, 'console.log("loaded")');
      expect(r.code).toBe(2);
      expect(r.stdout).toBe('');
      expect(r.stderr).toContain('refusing to start DBHub');
    }
  });
});
