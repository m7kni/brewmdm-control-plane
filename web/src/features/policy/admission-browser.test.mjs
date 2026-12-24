import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import ownerFixture from '../../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }
import { sampleRevision } from './policy-fixtures.mjs'

test(
  'the Admission tab opens on revision rows and returns to the filtered history',
  { timeout: 60_000 },
  async () => {
    // Serve the real console and its styles in Chromium, not in the SSR module runner.
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    const firstHistory = Promise.withResolvers()
    let historyFails = false
    let baselineFails = false
    let browser
    try {
      await server.listen()
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const page = await browser.newPage({
        serviceWorkers: 'block',
        viewport: { width: 1440, height: 1000 },
      })
      await page.clock.setFixedTime(new Date('2026-08-08T10:30:00Z'))
      await page.addInitScript((fixtureOrigin) => {
        if (window.location.origin !== fixtureOrigin) return
        document.cookie =
          '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict'
      }, origin)
      await page.route('**/*', async (route) => {
        const request = route.request()
        const url = new URL(request.url())
        if (url.origin !== origin || request.method() !== 'GET')
          return route.abort()
        if (!/^\/api(?:\/|$)/u.test(url.pathname)) {
          return ['document', 'script', 'stylesheet', 'font'].includes(
            request.resourceType(),
          )
            ? route.continue()
            : route.abort()
        }
        switch (url.pathname) {
          case '/api/v1/session':
            return route.fulfill({
              json: {
                ...ownerFixture.authResponses.getSession,
                capabilities: ['fleet.read', 'policy.read', 'policy.activate'],
              },
            })
          case '/api/v1/policy':
            return baselineFails
              ? route.fulfill({ status: 503, json: {} })
              : route.fulfill({ json: ownerFixture.ownerResponses.getPolicy })
          case '/api/v1/policy/revisions':
            await firstHistory.promise
            return historyFails
              ? route.fulfill({ status: 503, json: {} })
              : route.fulfill({
                  json: {
                    items:
                      url.searchParams.get('search') === 'missing'
                        ? []
                        : [sampleRevision()],
                    nextCursor: null,
                  },
                })
          case '/api/v1/policy/revisions/2':
            return route.fulfill({ json: sampleRevision() })
          default:
            return route.fulfill({ status: 404, json: {} })
        }
      })

      await page.goto(origin)
      await page
        .getByRole('complementary')
        .getByRole('link', { name: 'Software', exact: true })
        .click()
      await page
        .getByRole('navigation', { name: 'Software navigation' })
        .getByRole('link', { name: 'Admission', exact: true })
        .click()
      await expect(
        page.getByRole('status', { name: 'Loading policy' }),
      ).toBeVisible()
      firstHistory.resolve()

      const table = page.getByRole('table', {
        name: 'Historical revisions, newest first',
      })
      const row = table.getByRole('row', { name: /Revision 2/ })
      const baseline = page.getByRole('heading', {
        name: 'Fleet baseline revision 1',
      })
      const search = page.getByRole('textbox', { name: 'Search revisions' })
      await expect(row).toBeVisible()
      const rowTop = (await row.boundingBox()).y
      console.info(`Admission first row at 1440 × 1000: y=${rowTop}`)
      assert.ok(
        (await search.boundingBox()).y < rowTop &&
          rowTop < (await baseline.boundingBox()).y,
        'revision controls and first row must precede the current baseline editor',
      )
      await expect(row).toBeInViewport()
      await page
        .getByRole('link', { name: 'View current fleet baseline' })
        .click()
      await expect(baseline).toBeInViewport()
      await expect(
        page.getByRole('button', { name: 'Activate policy', exact: true }),
      ).toBeVisible()

      await search.fill('tree')
      await page.getByRole('button', { name: 'Apply filters' }).click()
      await expect(page).toHaveURL(/\bsearch=tree\b/)
      // The address changes before the page renders it. Wait for each change to
      // be on screen, or the next click acts on the view before it.
      await expect(
        page.getByRole('button', { name: 'Search: tree ×', exact: true }),
      ).toBeVisible()
      await table
        .getByRole('button', { name: 'Activated', exact: true })
        .click()
      await expect(page).toHaveURL(/\bsort=activatedAt\b/)
      await expect(
        table.getByRole('columnheader', { name: 'Activated', exact: true }),
      ).toHaveAttribute('aria-sort', 'descending')
      const filtered = new URL(page.url()).search
      await row.getByRole('link', { name: 'Revision 2' }).click()
      await expect(page).toHaveURL(/\/software\/admission\/revisions\/2\?/)
      await expect(
        page.getByRole('heading', { name: 'Revision 2', exact: true }),
      ).toBeVisible()
      await expect(
        page.getByRole('button', { name: 'Activate policy', exact: true }),
      ).toHaveCount(0)
      await page.getByRole('link', { name: 'Back to Admission' }).click()
      await expect(page).toHaveURL(
        new URL(`/software/admission${filtered}`, origin).href,
      )
      await expect(search).toHaveValue('tree')
      await expect(row).toBeVisible()

      historyFails = true
      await page.getByRole('button', { name: 'Refresh', exact: true }).click()
      await expect(
        page.getByRole('heading', { name: 'Refresh is partial' }),
      ).toBeVisible()
      await expect(row).toBeVisible()
      await page.reload()
      await expect(
        page.getByRole('heading', {
          name: 'The policy history could not be loaded',
        }),
      ).toBeVisible()
      await expect(baseline).toBeVisible()
      await expect(table).toHaveCount(0)

      historyFails = false
      await page.reload()
      await search.fill('missing')
      await page.getByRole('button', { name: 'Apply filters' }).click()
      await expect(
        page.getByText('No matching policy revisions', { exact: true }),
      ).toBeVisible()
      await expect(table).toHaveCount(0)

      baselineFails = true
      await page.reload()
      await expect(
        page.getByRole('heading', {
          name: 'The current policy could not be loaded',
        }),
      ).toBeVisible()
      await expect(
        page.getByRole('link', { name: 'View current fleet baseline' }),
      ).toHaveCount(0)

      historyFails = true
      await page.reload()
      await expect(
        page.getByRole('heading', { name: 'The policy could not be loaded' }),
      ).toBeVisible()
      await expect(table).toHaveCount(0)
    } finally {
      firstHistory.resolve()
      try {
        await browser?.close()
      } finally {
        await server.close()
      }
    }
  },
)
