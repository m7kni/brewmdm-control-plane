import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const devicePath = '/devices/22222222-2222-4222-8222-222222222222'
const fixturePath = '/test/fixtures/device-configuration-route.fixture.html'

for (const section of ['effective-policy', 'effective-configuration']) {
  test(
    `the ${section} child path redirects to the Configuration tab`,
    { timeout: 60_000 },
    async (t) => {
      const server = await createServer({
        server: { host: '127.0.0.1', port: 0, ws: false },
      })
      t.after(() => server.close())
      await server.listen()
      const browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      t.after(() => browser.close())
      const page = await browser.newPage()
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      // Stub backend requests, not Vite's /@fs/ imports from the api directory.
      await page.route(`${origin}/api/**`, (route) =>
        route.fulfill({ status: 404 }),
      )
      const entry = encodeURIComponent(`${devicePath}/${section}`)
      await page.goto(`${origin}${fixturePath}?entry=${entry}`)
      await page.locator('#console-content').waitFor()
      await expect(page).toHaveURL(
        `${origin}${devicePath}?tab=configuration#${section}`,
      )
    },
  )
}
