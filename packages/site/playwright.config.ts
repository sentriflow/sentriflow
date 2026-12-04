import { existsSync } from 'node:fs';
import { defineConfig, devices } from '@playwright/test';

const PORT = Number(process.env['PORT'] ?? 4321);
/** Serves the flag-on fixture build while dist/ has no framework pages (test/e2e/helpers.ts `frameworksBase`). */
const FRAMEWORKS_PORT = PORT + 1;
const DIST_HAS_FRAMEWORKS = existsSync(new URL('./dist/frameworks/index.html', import.meta.url));

export default defineConfig({
  testDir: 'test/e2e',
  testMatch: '**/*.pw.ts',
  timeout: 15_000,
  expect: { timeout: 5_000 },
  fullyParallel: true,
  forbidOnly: !!process.env['CI'],
  retries: 0,
  reporter: process.env['CI'] ? [['list'], ['github']] : 'list',
  use: { baseURL: `http://localhost:${PORT}` },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
  webServer: [
    {
      command: 'bun test/e2e/serve.ts',
      url: `http://localhost:${PORT}/play/`,
      env: { PORT: String(PORT) },
      reuseExistingServer: !process.env['CI'],
    },
    ...(DIST_HAS_FRAMEWORKS
      ? []
      : [
          {
            // Builds the site once more (about half a minute) before it serves.
            command: 'bun test/e2e/serve-frameworks.ts',
            url: `http://localhost:${FRAMEWORKS_PORT}/frameworks/`,
            env: { PORT: String(FRAMEWORKS_PORT) },
            reuseExistingServer: !process.env['CI'],
            timeout: 300_000,
          },
        ]),
  ],
});
