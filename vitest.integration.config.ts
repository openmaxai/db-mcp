import { defineConfig } from 'vitest/config';

// Integration tests run only with DB_MCP_IT=1 (they need a MySQL 8 server
// and, for the MariaDB file, a MariaDB 10.11+ server; see
// test/integration/mysql.setup.ts). Without it every test is skipped.
export default defineConfig({
  test: {
    include: ['test/integration/**/*.test.ts'],
    environment: 'node',
    globalSetup: ['test/integration/mysql.setup.ts'],
    testTimeout: 90_000,
    hookTimeout: 180_000,
    // Servers shared by all files: run files sequentially.
    fileParallelism: false,
  },
});
