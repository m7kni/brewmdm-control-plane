import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import { ownerReadResponseFixtures } from '../../../e2e/fixtures/owner-device-fixture.ts'

const { listDevices, getDevice } = ownerReadResponseFixtures
const [device] = listDevices.items
const collectedAt = '2026-01-01T00:00:00Z'
const script = {
  deviceId: device.id,
  definitionId: 'cycles',
  valueType: 'integer',
  source: 'script',
  stale: true,
  value: 0,
  scriptRevision: 2,
  collectedAt,
  lastAttemptAt: '2026-01-02T00:00:00Z',
  lastError: 'timed-out',
}
const observations = {
  definitions: {
    revision: 2,
    issuedAt: collectedAt,
    definitions: [
      { definitionId: 'cycles', name: 'Cycle count', valueType: 'integer' },
    ],
  },
  values: [
    script,
    { ...script, definitionId: 'missing', value: null },
    {
      deviceId: device.id,
      definitionId: 'enabled',
      source: 'agent',
      valueType: 'boolean',
      value: false,
      stale: false,
      collectedAt,
    },
    {
      deviceId: device.id,
      definitionId: 'note',
      source: 'agent',
      valueType: 'string',
      value: '<b>Plain data</b>',
      stale: false,
      collectedAt,
    },
  ],
}

test(
  'Devices opens endpoint observations only for an unrestricted attribute reader',
  { timeout: 60000 },
  async (t) => {
    const server = await preview({
      preview: { host: '127.0.0.1', port: 0, strictPort: true },
    })
    t.after(() => server.close())
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    const browser = await chromium.launch({
      headless: true,
      ...browserLaunchOptions(),
    })
    t.after(() => browser.close())
    for (const access of ['reader', 'fleet only', 'group scoped']) {
      const page = await browser.newPage({
        serviceWorkers: 'block',
        viewport: { width: 1440, height: 900 },
      })
      page.setDefaultTimeout(10000)
      const reads = []
      const pending = Promise.withResolvers()
      await page.route('**/*', async (route) => {
        const request = route.request()
        const url = new URL(request.url())
        if (url.origin !== origin) return route.abort()
        if (!url.pathname.startsWith('/api/')) return route.continue()
        switch (url.pathname) {
          case '/api/v1/session':
            return route.fulfill({
              headers: {
                'Set-Cookie':
                  '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
              },
              json: {
                authenticated: true,
                userId: '55555555-5555-4555-8555-555555555555',
                displayName: 'Fixture reader',
                role: 'custom',
                ownerAuthority: false,
                scope: 'general',
                capabilities:
                  access === 'fleet only'
                    ? ['fleet.read']
                    : ['fleet.read', 'custom-attributes.read'],
                ...(access === 'group scoped'
                  ? { deviceGroupScoped: true }
                  : {}),
                idleExpiresAt: '2099-01-01T01:00:00Z',
                absoluteExpiresAt: '2099-01-01T02:00:00Z',
              },
            })
          case '/api/v1/devices':
            return route.fulfill({
              json: { ...listDevices, items: [device], nextCursor: null },
            })
          case `/api/v1/devices/${device.id}`:
            return route.fulfill({ json: getDevice })
          case '/api/v1/mdm/enrolments':
            return route.fulfill({ json: { enrolments: [], nextCursor: null } })
          case '/api/v1/custom-attributes': {
            reads.push([
              request.method(),
              url.search,
              request.headers()['x-csrf-token'],
            ])
            if (reads.length === 1) {
              await pending.promise
              return route.fulfill({ status: 503 })
            }
            if (reads.length === 2) return route.fulfill({ json: observations })
            if (reads.length === 3)
              return route.fulfill({
                json: {
                  ...observations,
                  values: [
                    { ...script, deviceId: device.ddmFacts.enrolmentId },
                  ],
                },
              })
            return route.fulfill({ json: { ...observations, values: [] } })
          }
          default:
            return route.fulfill({ status: 404 })
        }
      })
      await page.goto(`${origin}/devices`)
      await page
        .getByRole('table', { name: 'All devices' })
        .getByRole('link', { name: device.name, exact: true })
        .click()
      const tabs = page.getByRole('navigation', { name: 'Device record tabs' })
      const open = (name) =>
        tabs.getByRole('link', { name, exact: true }).click()
      await expect(
        page.getByRole('heading', { level: 1, name: device.name, exact: true }),
      ).toBeVisible()
      assert.deepEqual(reads, [])
      await open('Attributes')
      await expect(page).toHaveURL(
        `${origin}/devices/${device.id}?tab=attributes`,
      )
      const panel = page.getByRole('heading', {
        name: 'Custom attributes',
        exact: true,
      })
      const table = page.getByRole('table', {
        name: 'Device custom attribute observations',
      })
      if (access === 'reader') {
        await expect(panel).toBeVisible()
        await expect(
          page.getByRole('status', { name: 'Loading custom attributes' }),
        ).toBeAttached()
        pending.resolve()
        const retry = page.getByRole('button', {
          name: 'Retry custom attributes',
        })
        await retry.click()
        const cycles = table.getByRole('row').filter({ hasText: 'Cycle count' })
        await expect(cycles).toContainText('Last good: 0')
        await expect(cycles).toContainText('Revision 2')
        await expect(cycles).toContainText('timed out')
        await expect(cycles.locator('time')).toHaveCount(2)
        await expect(
          table.getByRole('row').filter({ hasText: 'Not set' }),
        ).toContainText('No observation')
        await expect(table.getByText('false', { exact: true })).toBeVisible()
        await expect(
          table.getByText('<b>Plain data</b>', { exact: true }),
        ).toBeVisible()
        await open('Overview')
        await open('Attributes')
        await expect(retry).toBeVisible()
        await expect(table).toHaveCount(0)
        await retry.click()
        await expect(
          page.getByText('No custom attribute values reported'),
        ).toBeVisible()
        assert.deepEqual(
          reads,
          Array(4).fill(['GET', `?deviceId=${device.id}`, 'fixture']),
        )
      } else {
        pending.resolve()
        await expect(panel).toHaveCount(0)
        await open('Overview')
        assert.deepEqual(reads, [])
      }
      await page.close()
    }
  },
)
