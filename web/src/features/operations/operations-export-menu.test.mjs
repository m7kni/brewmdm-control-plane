import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const userId = '11111111-1111-4111-8111-111111111111'

// Both exports sit behind one control, and each must still do its own job.
test(
  'the Operations Export menu runs both exports',
  { timeout: 120_000 },
  async () => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    let browser
    try {
      await server.listen()
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch(browserLaunchOptions())
      const page = await browser.newPage()
      const { consoleAnswer } = await server.ssrLoadModule(
        '/test/fixtures/console-walk-api.mjs',
      )
      await page.route('**/*', (route) => {
        const url = new URL(route.request().url())
        if (url.origin !== origin) return route.abort()
        if (!url.pathname.startsWith('/api/')) return route.continue()
        if (url.pathname === '/api/v1/session')
          return route.fulfill({
            headers: {
              'Set-Cookie':
                '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
            },
            json: {
              authenticated: true,
              userId,
              displayName: 'Fixture operator',
              role: 'owner',
              ownerAuthority: true,
              scope: 'general',
              capabilities: ['operations.read', 'fleet.read'],
              idleExpiresAt: '2099-01-01T01:00:00Z',
              absoluteExpiresAt: '2099-01-01T02:00:00Z',
            },
          })
        const json = consoleAnswer(url.pathname, url)
        return json === undefined
          ? route.fulfill({ status: 503 })
          : route.fulfill({ json })
      })
      await page.goto(`${origin}/activity`)
      await expect(page.getByText('openssl@3').first()).toBeVisible()
      const exportMenu = page.getByRole('button', {
        name: 'Export',
        exact: true,
      })
      await exportMenu.click()
      const download = page.waitForEvent('download')
      await page
        .getByRole('menuitem', { name: /^Download visible CSV/u })
        .click()
      assert.equal(
        (await download).suggestedFilename(),
        'operations-visible.csv',
      )

      await exportMenu.click()
      await page
        .getByRole('menuitem', { name: /^Export all matching rows/u })
        .click()
      await expect(page).toHaveURL(`${origin}/activity/exports`)
      await expect(
        page.getByRole('button', { name: 'Prepare matching CSV' }),
      ).toBeVisible()
    } finally {
      try {
        await browser?.close()
      } finally {
        await server.close()
      }
    }
  },
)
