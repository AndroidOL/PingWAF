import { defineConfig } from '@playwright/test'

const baseURL = process.env.E2E_CONSOLE_BASE_URL ?? 'https://127.0.0.1:9080'
const executablePath = process.env.E2E_CHROMIUM_PATH ?? '/usr/bin/chromium'

export default defineConfig({
  testDir: './specs',
  testMatch: /console-auth-center.*\.spec\.ts/,
  outputDir: process.env.E2E_OUTPUT_DIR ?? './test-results-p2a-a5',
  timeout: 180_000,
  expect: { timeout: 25_000 },
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [
    ['list'],
    [
      'json',
      {
        outputFile:
          process.env.E2E_A5_JSON_REPORT ??
          './artifacts/p2a-a5-results.json',
      },
    ],
  ],
  use: {
    baseURL,
    ignoreHTTPSErrors: true,
    locale: 'en-US',
    timezoneId: 'UTC',
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    launchOptions: {
      executablePath,
      headless: true,
      args: ['--no-sandbox'],
    },
  },
  projects: [
    {
      name: 'chromium',
      use: { viewport: { width: 1280, height: 900 } },
    },
  ],
})
