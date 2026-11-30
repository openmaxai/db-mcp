#!/usr/bin/env node
// Entry point. Only version.ts is imported statically so the Node.js version
// check runs (and prints a readable error) before anything that needs a
// newer runtime is loaded.
import { nodeVersionProblem } from './version.js';

const problem = nodeVersionProblem(process.versions.node);
if (problem) {
  process.stderr.write(`[db-mcp] ${problem}\n`);
  process.exit(2);
}

const { main } = await import('./main.js');
process.exit(await main());
