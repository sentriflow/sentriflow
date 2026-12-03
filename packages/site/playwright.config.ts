import { defineConfig, devices } from '@playwright/test';

const PORT = Number(process.env['PORT'] ?? 4321);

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
  webServer: {
    command: 'bun test/e2e/serve.ts',
    url: `http://localhost:${PORT}/play/`,
    env: { PORT: String(PORT) },
    reuseExistingServer: !process.env['CI'],
  },
});
