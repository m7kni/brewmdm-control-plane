import grants from '../../../e2e/fixtures/role-capabilities.json' with { type: 'json' }
import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import { consoleAnswer } from '../../../test/fixtures/console-walk-api.mjs'

test(
  'fleet readers can open self-service requests without a catalogue read',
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
    const page = await browser.newPage({ serviceWorkers: 'block' })

    const requests = '/api/v1/mdm/self-service/requests'
    const unexpected = []
    let canDecide = true
    let scoped = false
    const decisions = []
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
            role: canDecide ? 'operator' : 'custom',
            ownerAuthority: false,
            ...(scoped ? { deviceGroupScoped: true } : {}),
            scope: 'general',
            capabilities: canDecide ? grants.operator : ['fleet.read'],
            idleExpiresAt: '2099-12-10T12:00:00Z',
            absoluteExpiresAt: '2099-12-10T12:00:00Z',
          },
        })

      if (scoped && url.pathname.startsWith('/api/v1/mdm/self-service/'))
        unexpected.push(url.pathname)
      if (url.pathname === requests) {
        const { items } = consoleAnswer(url.pathname, url)
        return route.fulfill({
          json: {
            items: [
              {
                ...items[0],
                state: 'awaiting-approval',
                deliveryId: null,
                decidedByUserId: null,
              },
            ],
            nextCursor: null,
          },
        })
      }
      if (url.pathname.startsWith(requests + '/')) {
        decisions.push(url.pathname.split('/').at(-1))
        return route.fulfill({
          status: decisions.length === 1 ? 403 : 400,
          json: { error: 'invalid-request' },
        })
      }
      if (
        url.pathname === '/api/v1/catalogue/requests' ||
        url.pathname === '/api/v1/catalogue'
      )
        unexpected.push(url.pathname)
      const json = consoleAnswer(url.pathname, url)
      return json === undefined
        ? route.fulfill({ status: 404, json: {} })
        : route.fulfill({ json })
    })
    page.setDefaultTimeout(10000)
    await page.goto(origin + '/software')
    const nav = page.getByRole('navigation', { name: 'Software navigation' })
    await expect(nav).toBeVisible({ timeout: 10000 })
    const link = nav.getByRole('link', { name: 'Requests', exact: true })
    if (await link.isVisible()) await link.click()
    else {
      await nav.getByRole('button', { name: 'More' }).click()
      await page
        .getByRole('menuitem', { name: 'Requests', exact: true })
        .click()
    }
    const table = page.getByRole('table', { name: 'Managed app requests' })
    await expect(table).toContainText('Example Tool')
    await table.getByRole('button', { name: 'Approve' }).click()
    await expect(
      page.getByText(/permission to approve or reject/i),
    ).toBeVisible()
    await table.getByRole('button', { name: 'Reject' }).click()
    const dialog = page.getByRole('dialog')
    await dialog.locator('input').fill('Reason for rejection')
    await dialog.getByRole('button', { name: 'Reject request' }).click()
    await expect(dialog).toContainText('shorter reason')
    assert.deepEqual(decisions, ['approval', 'rejection'])
    canDecide = false
    await page.reload()
    await expect(table).toContainText('Example Tool')
    await expect(table.getByRole('button', { name: 'Approve' })).toHaveCount(0)
    await expect(table.getByRole('button', { name: 'Reject' })).toHaveCount(0)
    scoped = true
    await page.reload()
    await expect(page.getByText('Requests unavailable')).toBeVisible()
    await expect(table).toHaveCount(0)
    assert.deepEqual(unexpected, [])
  },
)
