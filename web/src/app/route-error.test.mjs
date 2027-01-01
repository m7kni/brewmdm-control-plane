import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'

const fixturePath = '/test/fixtures/device-configuration-route.fixture.html'

test(
  'a page that fails to load keeps the console shell and offers recovery',
  { timeout: 60_000 },
  async () => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    let browser
    try {
      await server.listen()
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch(browserLaunchOptions())
      const page = await browser.newPage({
        viewport: { width: 1280, height: 720 },
      })
      await page.route('**/*', (route) => {
        const url = new URL(route.request().url())
        return url.origin === origin &&
          !url.pathname.includes('/features/packages/PackagesPage')
          ? route.continue()
          : route.abort()
      })
      const open = () => page.goto(`${origin}${fixturePath}?entry=/software`)
      const retry = page.getByRole('button', { name: 'Try again' })

      await open()
      await expect(
        page.getByRole('link', { name: 'Skip to main content' }),
      ).toBeAttached()
      await expect(retry).toBeVisible()
      await page
        .getByRole('link', { name: /^Devices/ })
        .first()
        .click()
      await expect(retry).toHaveCount(0)
      assert.equal(new URL(page.url()).pathname, '/devices')

      await open()
      await Promise.all([page.waitForEvent('load'), retry.click()])
      assert.equal(new URL(page.url()).pathname, '/software')
    } finally {
      try {
        await browser?.close()
      } finally {
        await server.close()
      }
    }
  },
)
