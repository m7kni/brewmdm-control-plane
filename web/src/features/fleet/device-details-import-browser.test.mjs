import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import { consoleAnswer } from '../../../test/fixtures/console-walk-api.mjs'

test(
  'search and page through an import without changing the file that applies',
  { timeout: 60000 },
  async (t) => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    t.after(() => server.close())
    await server.listen()
    const browser = await chromium.launch(browserLaunchOptions())
    t.after(() => browser.close())
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    const page = await browser.newPage({
      serviceWorkers: 'block',
      timezoneId: 'UTC',
    })

    const rows = Array.from({ length: 501 }, (_, index) => {
      const matched = index !== 500
      return {
        line: index + 2,
        serialNumber: `SERIAL${index + 1}`,
        deviceId: matched
          ? `11111111-1111-4111-8111-${String(index + 1).padStart(12, '0')}`
          : null,
        deviceName: matched ? `Fixture Mac ${index + 1}` : null,
        outcome: matched ? 'change' : 'unmatched',
        reason: matched ? null : 'unknown_serial',
        changes: matched
          ? [{ field: 'assetTag', from: null, to: `Tag-${index + 1}` }]
          : [],
      }
    })
    const csv = [
      'serialNumber,assetTag',
      ...rows.map((row, index) => `${row.serialNumber},Tag-${index + 1}`),
    ].join('\n')
    const counts = {
      changed: 500,
      unchanged: 0,
      unmatched: 1,
      conflict: 0,
      invalid: 0,
    }
    const planDigest = 'a'.repeat(64)
    const writes = []
    await page.route('**/*', (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin) return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      if (url.pathname === '/api/v1/session')
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId: '11111111-1111-4111-8111-111111111111',
            displayName: 'Fixture operator',
            role: 'owner',
            ownerAuthority: true,
            scope: 'general',
            capabilities: [
              'fleet.read',
              'fleet.metadata.read',
              'fleet.metadata.manage',
            ],
            idleExpiresAt: '2099-12-10T12:00:00Z',
            absoluteExpiresAt: '2099-12-10T12:00:00Z',
          },
        })

      if (url.pathname === '/api/v1/device-details/import/preview') {
        return route.fulfill({
          json: { problem: null, planDigest, counts, rows },
        })
      }
      if (url.pathname === '/api/v1/device-details/import') {
        writes.push(request.postDataJSON())
        return route.fulfill({
          json: {
            importId: '22222222-2222-4222-8222-222222222222',
            counts,
            appliedAt: '2026-11-03T00:00:00Z',
            replayed: false,
          },
        })
      }
      const json = consoleAnswer(url.pathname, url)
      return json === undefined
        ? route.fulfill({ status: 404, json: {} })
        : route.fulfill({ json })
    })
    await page.goto(origin + '/devices')
    await page
      .locator('summary')
      .filter({ hasText: /^More actions$/u })
      .click({ timeout: 10000 })
    await page
      .getByRole('link', {
        name: 'Import or export device metadata CSV',
        exact: true,
      })
      .click({ timeout: 10000 })
    await page.getByLabel('CSV file').setInputFiles({
      name: 'devices.csv',
      mimeType: 'text/csv',
      buffer: Buffer.from(csv),
    })
    const table = page.getByRole('table', { name: 'Import preview' })
    await expect(table.locator('tbody tr')).toHaveCount(25)
    const previous = page.getByRole('button', { name: 'Previous page' })
    const next = page.getByRole('button', { name: 'Next page' })
    await expect(previous).toBeDisabled()
    await next.click()
    await expect(table.getByText('SERIAL26', { exact: true })).toBeVisible()
    await previous.click()
    await expect(table.getByText('SERIAL1', { exact: true })).toBeVisible()
    await next.click()
    const search = page.getByRole('searchbox', { name: 'Search preview' })
    await search.fill('serial501')
    await expect(table.locator('tbody tr')).toHaveCount(1)
    await expect(
      table.getByText('No active device has this serial number.'),
    ).toBeVisible()
    await expect(next).toBeDisabled()
    await search.fill('absent')
    await expect(page.getByText('No rows match your search.')).toBeVisible()
    await search.clear()
    await expect(previous).toBeDisabled()
    await search.fill('fixture mac 500')
    await expect(
      table.getByRole('link', { name: 'Fixture Mac 500' }),
    ).toBeVisible()
    await expect(
      page.getByTestId('device-details-import-summary'),
    ).toContainText('500 to change')
    await expect(page.getByText(/applies to the whole file/i)).toBeVisible()
    assert.deepEqual(writes, [])
    await page.getByRole('button', { name: 'Apply to 500 devices' }).click()
    await expect(
      page.getByText('500 devices were changed.', { exact: false }),
    ).toBeVisible()
    assert.deepEqual(writes, [{ csv, planDigest }])
  },
)
