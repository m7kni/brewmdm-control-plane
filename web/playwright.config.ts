import { defineConfig, devices } from '@playwright/test'
import {
  localOrigin,
  localPort,
  timeoutScale,
} from './e2e/fixtures/local-origin'
import { browserLaunchOptions } from './e2e/fixtures/browser-network-isolation'

declare const process: { env: Record<string, string | undefined> }

const proofFailure = process.env.BREWMDM_PLAYWRIGHT_PROOF_FAILURE === 'true'

const baseUse = {
  ...devices['Desktop Chrome'],
  baseURL: localOrigin,
}

export default defineConfig({
  testDir: './e2e',
  fullyParallel: true,
  workers: 2,
  forbidOnly: true,
  retries: 0,
  // Playwright's own defaults, times the host's scale (1 unless CI sets it).
  timeout: 30_000 * timeoutScale,
  expect: { timeout: 5_000 * timeoutScale },
  reporter: [
    ['list'],
    ['html', { outputFolder: 'playwright-report', open: 'never' }],
  ],
  outputDir: 'test-results',
  use: {
    trace: proofFailure ? 'on' : 'retain-on-failure',
    // Keeps host network changes (another run's containers starting and stopping) away from
    // the browser, which would fail unrelated tests with net::ERR_NETWORK_CHANGED.
    launchOptions: browserLaunchOptions(),
  },
  projects: [
    {
      name: 'light-wide',
      use: {
        ...baseUse,
        colorScheme: 'light',
        viewport: { width: 1440, height: 1000 },
      },
    },
  ],
  webServer: {
    // Only opt into the prebuilt bundle when it was built and checked for this checkout.
    command:
      process.env.BREWMDM_E2E_PREBUILT === '1'
        ? 'node e2e/fixtures/p1-wire-server.mjs'
        : 'pnpm run build && node e2e/fixtures/p1-wire-server.mjs',
    url: localOrigin,
    // Playwright's default wait for the server, times the host's scale: the build runs first.
    timeout: 60_000 * timeoutScale,
    env: { BREWMDM_E2E_PORT: String(localPort) },
    // A CI run never adopts a server it did not start: on a shared host network
    // (the own-hardware CI runner) that server could belong to another run.
    reuseExistingServer: process.env.CI === undefined,
  },
})
