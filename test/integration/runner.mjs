// Test-only entry: the built server with the public-address check disabled,
// because the test MySQL runs on localhost. The published bin
// (dist/index.js) never does this, and no env var can.
//
// DB_MCP_IT_LOOKUP (test-only, read here, not by db-mcp): a JSON array of
// addresses to answer the startup DNS lookup with, to exercise pinning with
// names that do not resolve (e.g. `*.invalid`).
import { main } from '../../dist/main.js';

const answer = process.env.DB_MCP_IT_LOOKUP ? JSON.parse(process.env.DB_MCP_IT_LOOKUP) : undefined;
const lookup = answer
  ? async () => answer.map((address) => ({ address, family: address.includes(':') ? 6 : 4 }))
  : undefined;

process.exit(await main({ allowPrivateHosts: true, lookup }));
