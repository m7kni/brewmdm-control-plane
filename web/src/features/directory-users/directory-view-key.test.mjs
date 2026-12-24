import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

for (const [view, name] of [
  ['list', 'DirectoryUsersPage'],
  ['detail', 'DirectoryUserPage'],
]) {
  test(
    `${name} gives a new grant a fresh view on the same route`,
    { timeout: 60_000 },
    async () => {
      const server = await createServer({
        server: { host: '127.0.0.1', port: 0, ws: false },
      })
      let browser
      try {
        await server.listen()
        const origin = `http://127.0.0.1:${server.httpServer.address().port}`
        browser = await chromium.launch({
          headless: true,
          ...browserLaunchOptions(),
        })
        const page = await browser.newPage({ serviceWorkers: 'block' })
        // Only the local fixture document and its assets can load.
        await page.route('**/*', (route) => {
          const request = route.request()
          const url = new URL(request.url())
          if (
            url.origin === origin &&
            !/^\/api(?:\/|$)/u.test(url.pathname) &&
            request.method() === 'GET' &&
            ['document', 'script', 'stylesheet'].includes(
              request.resourceType(),
            )
          ) {
            return route.continue()
          }
          return route.abort()
        })
        await page.goto(
          `${origin}/test/fixtures/directory-view-key.fixture.html?view=${view}`,
        )
        const probe = page.locator('#view-key')
        const advance = page.getByRole('button', { name: 'Advance grant' })
        const keys = []
        for (let step = 0; step < 5; step++) {
          if (step > 0) await advance.click()
          await expect(probe).toHaveAttribute('data-step', String(step))
          keys.push(await probe.getAttribute('data-view-key'))
        }
        assert.equal(keys[0], keys[1], 'unchanged grant keeps the view')
        assert.notEqual(keys[1], keys[2], 'replacement session starts afresh')
        assert.notEqual(keys[2], keys[3], 'withdrawal retires the view')
        assert.notEqual(
          keys[2],
          keys[4],
          'restoring a grant does not reuse its old view',
        )
      } finally {
        try {
          await browser?.close()
        } finally {
          await server.close()
        }
      }
    },
  )
}
