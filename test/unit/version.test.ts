import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { MIN_NODE, VERSION, nodeVersionProblem } from '../../src/version.js';

const pkg = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8'));

describe('versions', () => {
  it('VERSION matches package.json', () => {
    expect(VERSION).toBe(pkg.version);
  });

  it('MIN_NODE matches package.json engines', () => {
    expect(pkg.engines.node).toBe(`>=${MIN_NODE}`);
  });
});

describe('nodeVersionProblem', () => {
  it('accepts 22.5.0 and newer', () => {
    for (const v of ['22.5.0', 'v22.5.0', '22.23.4', '23.0.0', '24.1.0', '30.0.0']) expect(nodeVersionProblem(v), v).toBeUndefined();
  });

  it('rejects older versions with a readable message', () => {
    for (const v of ['22.4.1', '20.19.0', '18.20.4', 'v16.0.0']) {
      const p = nodeVersionProblem(v);
      expect(p, v).toMatch(/^Node\.js 22\.5\.0 or newer is required \(found v\d/);
      expect(p).toContain('node:sqlite');
    }
  });
});
