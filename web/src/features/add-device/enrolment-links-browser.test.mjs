import limits from '../../../../internal/mdm/enrolmentlife/link-limits.v1.json' with { type: 'json' }
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import { consoleAnswer } from '../../../test/fixtures/console-walk-api.mjs'

test(
  'enrolment link refusals tell administrators how to recover from the fleet page',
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

    let refusal = 400
    let readStatus = 200
    const now = Date.now()
    const expiresAt = new Date(now + 3600000).toISOString()
    const link = {
      id: '22222222-2222-4222-8222-222222222222',
      platform: 'iOS',
      maxUses: null,
      requireSignIn: false,
      uses: 0,
      revokedAt: null,
      expiresAt,
    }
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
            capabilities: ['fleet.read', 'mdm.enrolment-links.manage'],
            idleExpiresAt: '2099-12-10T12:00:00Z',
            absoluteExpiresAt: '2099-12-10T12:00:00Z',
          },
        })

      if (url.pathname.startsWith('/api/v1/mdm/enrolment-links')) {
        if (request.method() === 'GET' && readStatus === 200)
          return route.fulfill({
            json: {
              items: [link],
              next: null,
              observedAt: new Date(now).toISOString(),
            },
          })
        return route.fulfill({
          status: request.method() === 'GET' ? readStatus : refusal,
          json: { error: 'invalid-request', cause: 'private response' },
        })
      }
      const json = consoleAnswer(url.pathname, url)
      return json === undefined
        ? route.fulfill({ status: 404, json: {} })
        : route.fulfill({ json })
    })
    await page.goto(origin + '/devices')
    await page
      .getByRole('link', { name: 'Enrolment links' })
      .click({ timeout: 10000 })
    await page.getByLabel('Expiry').fill(expiresAt.slice(0, 16))
    const create = page.getByRole('button', { name: 'Create enrolment link' })
    const alert = page.locator('#console-content [role=alert]')
    await create.click()
    await expect(alert).toContainText(String(limits.maximumUses))
    await expect(alert).toContainText(
      String(limits.maximumLifetimeSeconds / 86400) + ' days',
    )
    for (const [status, reason] of [
      [401, 'Sign in again'],
      [403, 'permission'],
      [409, 'different link'],
      [429, 'Wait'],
      [503, 'Creation was not confirmed'],
    ]) {
      refusal = status
      await create.click()
      await expect(alert).toContainText(reason)
      await expect(alert).not.toContainText('private response')
    }
    refusal = 404
    await page.getByRole('button', { name: 'Revoke' }).click()
    await expect(alert).toContainText('no longer available')
    readStatus = 403
    await page.getByRole('button', { name: 'Refresh links' }).click()
    await expect(page.getByText(/Showing the last result/)).toContainText(
      'permission',
    )
    await expect(page.getByRole('button', { name: 'Revoke' })).toBeDisabled()
  },
)
