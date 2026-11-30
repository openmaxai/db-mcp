/** Keep in sync with package.json (a unit test enforces it). */
export const VERSION = '0.1.0';

/** DBHub (Node's built-in node:sqlite) needs at least this Node.js version. */
export const MIN_NODE = '22.5.0';

/** Undefined if `nodeVersion` (e.g. process.versions.node) is new enough, else a readable error. */
export function nodeVersionProblem(nodeVersion: string, min: string = MIN_NODE): string | undefined {
  const parse = (v: string) => v.replace(/^v/, '').split('.').map((x) => parseInt(x, 10) || 0);
  const [a, b, c] = parse(nodeVersion);
  const [x, y, z] = parse(min);
  const ok = a !== x ? a > x : b !== y ? b > y : c >= z;
  if (ok) return undefined;
  return `Node.js ${min} or newer is required (found ${nodeVersion.replace(/^v?/, 'v')}). The bundled DBHub uses the built-in node:sqlite module. Upgrade Node.js on the machine that runs the agent.`;
}
