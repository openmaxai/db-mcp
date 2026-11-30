// Test-only entry: the built server with the public-address check disabled,
// because the test MySQL runs on localhost. The published bin
// (dist/index.js) never does this, and no env var can.
import { main } from '../../dist/main.js';

process.exit(await main({ allowPrivateHosts: true }));
