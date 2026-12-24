import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import { consoleAnswer } from '../../../test/fixtures/console-walk-api.mjs'

test(
  'catalogue refusals name the next step and preserve the software request',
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

    let refusal = 403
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
              'catalogue.requests.read',
              'catalogue.requests.manage',
              'fleet.read',
            ],
            idleExpiresAt: '2099-12-10T12:00:00Z',
            absoluteExpiresAt: '2099-12-10T12:00:00Z',
          },
        })

      if (
        url.pathname === '/api/v1/catalogue/requests' &&
        request.method() === 'POST'
      )
        return route.fulfill({ status: refusal, json: { error: 'refused' } })
      const json = consoleAnswer(url.pathname, url)
      return json === undefined
        ? route.fulfill({ status: 404, json: {} })
        : route.fulfill({ json })
    })

    await page.goto(origin + '/software/requests')
    await page
      .getByRole('button', { name: 'New software request' })
      .click({ timeout: 15000 })
    const dialog = page.getByRole('dialog', { name: 'New software request' })
    const identity = dialog.getByLabel('Package identity')
    const reason = dialog.getByLabel('Reason')
    await identity.fill('homebrew/core/tree')
    await reason.fill('Inspect builds')
    const submit = dialog.getByRole('button', { name: 'Submit request' })
    await submit.click()
    await expect(dialog.getByRole('alert')).toContainText('Ask an Owner')
    refusal = 404
    await submit.click()
    await expect(dialog.getByRole('alert')).toContainText(
      'Check the package identity',
    )
    await expect(identity).toHaveValue('homebrew/core/tree')
    await expect(reason).toHaveValue('Inspect builds')
  },
)
