import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const enrolmentId = (row) => `00000000-0000-4000-8000-00000000000${row}`

test(
  'a status page extends only the catalogue snapshot that requested it',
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
      const page = await browser.newPage()
      await page.route('**/*', (route) => {
        const url = new URL(route.request().url())
        return url.origin === origin && !url.pathname.startsWith('/api/')
          ? route.continue()
          : route.abort()
      })
      await page.goto(
        `${origin}/test/fixtures/catalogue-status-pagination.fixture.html`,
      )
      const section = page.getByRole('region', {
        name: 'Assignments of Fixture package',
      })
      const rows = section.getByRole('link')
      const refresh = section.getByRole('button', {
        name: 'Refresh assignments',
      })
      const more = section.getByRole('button', {
        name: 'Show more assigned Macs',
      })
      await expect(rows).toHaveText([enrolmentId(1)])
      await refresh.click()
      await more.click()
      await expect(refresh).toBeDisabled()
      await page
        .getByRole('button', { name: 'Release refreshed status' })
        .click()
      await expect(rows).toHaveText([enrolmentId(3)])
      await page.getByRole('button', { name: 'Release earlier page' }).click()
      // Pagination has settled when it releases the busy state.
      await expect(refresh).toBeEnabled()
      await expect(rows).toHaveText([enrolmentId(3)])
      await more.click()
      await expect(rows).toHaveText([enrolmentId(3), enrolmentId(4)])
      await expect(more).toHaveCount(0)
    } finally {
      try {
        await browser?.close()
      } finally {
        await server.close()
      }
    }
  },
)
