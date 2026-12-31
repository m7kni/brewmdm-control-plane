import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import ownerFixture from '../../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }

const dashboardPath = '/api/v1/dashboard'
const responses = new Map([
  ['/api/v1/advisory/health', { items: [] }],
  [
    '/api/v1/maintenance/health',
    ownerFixture.ownerResponses.getMaintenanceHealth,
  ],
  [
    '/api/v1/mdm/credential-alarms',
    { asOf: '2026-01-01T00:00:00Z', alarms: [] },
  ],
  ['/api/v1/notifications/sinks', { items: [] }],
])

test(
  'the existing dashboard read supplies daily history and updates it on refresh',
  { timeout: 60_000 },
  async () => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0 },
    })
    let browser
    try {
      await server.listen()
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const page = await browser.newPage()
      await page.addInitScript(() => {
        document.cookie = '__Host-brewmdm-csrf=fixture-csrf; Path=/; Secure'
      })
      let count = 0
      let includeVulnerabilities = false
      await page.route('**/api/v1/**', (route) => {
        const path = new URL(route.request().url()).pathname
        return route.fulfill({
          json:
            path === dashboardPath
              ? {
                  ...ownerFixture.ownerResponses.getFleetDashboard,
                  dailyHistory: {
                    asOf: '2026-01-31',
                    items: [
                      {
                        day: '2026-01-30',
                        metric: 'liveness',
                        dimension: 'current',
                        count,
                        observedAt: '2026-01-30T12:00:00Z',
                      },
                      ...(includeVulnerabilities
                        ? [
                            {
                              day: '2026-01-30',
                              metric: 'vulnerabilities',
                              dimension: 'open',
                              count: 0,
                              observedAt: '2026-01-30T12:00:00Z',
                            },
                            {
                              day: '2026-01-29',
                              metric: 'vulnerabilities',
                              dimension: 'open',
                              count: 2,
                              observedAt: '2026-01-29T12:00:00Z',
                            },
                          ]
                        : []),
                    ],
                  },
                }
              : (responses.get(path) ?? {}),
        })
      })
      await page.clock.install({ time: new Date('2026-01-31T12:00:00Z') })
      const fixture = `http://127.0.0.1:${server.httpServer.address().port}/test/fixtures/console-poll.fixture.html`
      await page.goto(fixture)
      const history = page.getByRole('table', {
        name: 'Device liveness by UTC day',
      })
      await expect(history).toHaveCount(0)
      await expect(page.locator('.dashboard-trend svg')).toHaveCount(4)
      await expect(
        page.locator('.dashboard-trend').first().locator('rect'),
      ).toHaveCount(30)
      await page.getByText('Daily counts and source times (30 days)').click()
      const observed = history
        .getByRole('row')
        .filter({ hasText: '2026-01-30' })
      const missing = history.getByRole('row').filter({ hasText: '2026-01-31' })
      await expect(observed.getByRole('cell').nth(1)).toHaveText('0')
      await expect(missing.getByRole('cell').nth(1)).toHaveText('Not observed')
      await expect(history.getByRole('row')).toHaveCount(31)
      await page.getByLabel('Period').selectOption('90')
      await expect(history.getByRole('row')).toHaveCount(91)
      count = 7
      await page.evaluate(() =>
        document.dispatchEvent(new Event('visibilitychange')),
      )
      await expect(observed.getByRole('cell').nth(1)).toHaveText('7')
      await expect(
        page.getByRole('option', { name: 'Open vulnerabilities' }),
      ).toHaveCount(0)

      includeVulnerabilities = true
      await page.goto(`${fixture}?vulnerabilities`)
      await page.getByLabel('Measure').selectOption('vulnerabilities')
      await page.getByText('Daily counts and source times (30 days)').click()
      const vulnerabilities = page.getByRole('table', {
        name: 'Open vulnerabilities by UTC day',
      })
      const total = (day) =>
        vulnerabilities
          .getByRole('row')
          .filter({ hasText: day })
          .getByRole('cell')
          .nth(1)
      await expect(total('2026-01-29')).toHaveText('2')
      await expect(total('2026-01-30')).toHaveText('0')
      await expect(total('2026-01-31')).toHaveText('Not observed')
      await expect(
        page.getByRole('link', { name: 'See counts reported by each refresh' }),
      ).toHaveAttribute(
        'href',
        '/software/vulnerabilities#reported-findings-trend',
      )
    } finally {
      await browser?.close()
      await server.close()
    }
  },
)
