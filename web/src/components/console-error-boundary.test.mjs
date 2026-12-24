import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'

test(
  'a render failure outside the router offers a console reload',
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
      const page = await browser.newPage()
      await page.route('**/*', (route) =>
        new URL(route.request().url()).origin === origin
          ? route.continue()
          : route.abort(),
      )
      await page.goto(
        `${origin}/test/fixtures/console-error-boundary.fixture.html`,
      )
      const reload = page.getByRole('button', { name: 'Reload console' })
      await expect(reload).toBeVisible()
      await Promise.all([page.waitForEvent('load'), reload.click()])
      await expect(reload).toBeVisible()
    } finally {
      try {
        await browser?.close()
      } finally {
        await server.close()
      }
    }
  },
)
