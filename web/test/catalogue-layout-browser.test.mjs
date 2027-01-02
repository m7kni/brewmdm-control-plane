import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import roles from '../e2e/fixtures/role-capabilities.json' with { type: 'json' }
import { browserLaunchOptions } from '../e2e/fixtures/browser-network-isolation.ts'
import { consoleAnswer } from './fixtures/console-walk-api.mjs'

const fixtures = {
  session: {
    authenticated: true,
    userId: '33333333-3333-4333-8333-333333333333',
    displayName: 'Fixture operator',
    role: 'owner',
    ownerAuthority: true,
    scope: 'general',
    capabilities: roles.owner,
    idleExpiresAt: '2099-12-10T12:00:00Z',
    absoluteExpiresAt: '2099-12-10T12:00:00Z',
  },
  providers: [
    {
      provider: 'osv',
      status: 'failing',
      lastAttemptAt: '2026-08-08T10:10:00Z',
      lastSuccessAt: '2026-08-07T10:10:00Z',
      advisoriesSeen: 0,
      remedyPath: '/software/vulnerabilities',
    },
  ],
}

async function install(page, origin) {
  await page.route('**/*', (route) => {
    const request = route.request()
    const url = new URL(request.url())
    if (url.origin !== origin) return route.abort()
    if (request.method() !== 'GET') return route.abort()
    if (url.pathname === '/healthz')
      return route.fulfill({ json: { status: 'ok' } })
    if (!url.pathname.startsWith('/api/')) return route.continue()
    if (url.pathname === '/api/v1/session')
      return route.fulfill({
        headers: {
          'Set-Cookie':
            '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
        },
        json: fixtures.session,
      })
    if (url.pathname === '/api/v1/advisory/health')
      return route.fulfill({ json: { items: fixtures.providers } })
    const body = consoleAnswer(url.pathname, url)
    return body === undefined
      ? route.fulfill({ status: 503, json: {} })
      : route.fulfill({ json: body })
  })
}

async function show(page, origin, path) {
  await page.goto(origin + path)
  const alerts = page.getByRole('button', { name: /^Platform health WARN/u })
  await expect(alerts).toBeInViewport()
  await alerts.click()
  await expect(
    page.getByRole('dialog').getByText(/OSV advisory provider is failing/u),
  ).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toBeHidden()
  await page.evaluate(async () => {
    await document.fonts.ready
  })
}

async function position(locator) {
  await expect(locator).toBeVisible()
  const bounds = await locator.boundingBox()
  assert.ok(bounds)
  return {
    top: Math.round(bounds.y),
    bottom: Math.round(bounds.y + bounds.height),
  }
}

test(
  'configuration and package work stays within reach with a visible warning',
  { timeout: 60_000 },
  async (t) => {
    const bundle = await preview({
      preview: { host: '127.0.0.1', port: 0, strictPort: true },
    })
    t.after(() => bundle.close())
    const origin = `http://127.0.0.1:${bundle.httpServer.address().port}`
    const browser = await chromium.launch({
      headless: true,
      ...browserLaunchOptions(),
    })
    t.after(() => browser.close())

    for (const [width, height] of [
      [390, 844],
      [1280, 720],
    ]) {
      for (const colorScheme of ['light', 'dark']) {
        await t.test(`${width} px · ${colorScheme}`, async (scenario) => {
          const context = await browser.newContext({
            serviceWorkers: 'block',
            viewport: { width, height },
            colorScheme,
          })
          try {
            const page = await context.newPage()
            await install(page, origin)

            await show(page, origin, '/library')
            await expect(
              page.getByRole('link', { name: 'Screen capture', exact: true }),
            ).toBeVisible()
            const library = await position(
              page
                .getByRole('table', { name: 'Configurations' })
                .locator('tbody tr')
                .first(),
            )

            await show(page, origin, '/library/configuration/new')
            const search = page.getByLabel('Search types')
            const builder = await position(search)
            const starters = page.getByRole('region', {
              name: 'Starting points',
            })
            await expect(starters).toBeVisible()
            await search.fill('Screen Sharing')
            await expect(starters).toBeHidden()
            await expect(
              page.getByRole('button', {
                name: /Screen Sharing Host Settings/u,
              }),
            ).toBeVisible()

            await show(page, origin, '/software')
            await expect(
              page.getByRole('link', { name: 'openssl@3', exact: true }),
            ).toBeVisible()
            const packages = await position(
              page
                .getByRole('table', { name: 'Fleet packages' })
                .locator('tbody tr')
                .first(),
            )
            scenario.diagnostic(JSON.stringify({ library, builder, packages }))
            assert.ok(
              library.top < height - 35,
              'a configuration row starts above the fold',
            )
            assert.ok(
              builder.bottom <= height,
              'configuration type search is above the fold',
            )
            assert.ok(
              packages.top < height - 35,
              'a package row starts above the fold',
            )

            const dependencies = page.getByRole('checkbox', {
              name: 'Hide dependency-only packages',
            })
            const workflows = page.getByRole('navigation', {
              name: 'Software workflows',
            })
            const columns = page.getByRole('button', { name: 'Columns' })
            const exportCSV = page.getByRole('button', {
              name: 'Export CSV',
              exact: true,
            })
            const moreFilters = page.getByRole('button', {
              name: 'More filters',
            })
            if (width === 390) {
              await expect(dependencies).toBeHidden()
              await expect(workflows).toBeHidden()
              await expect(columns).toBeHidden()
              await expect(exportCSV).toBeHidden()
              await moreFilters.click()
              await dependencies.click()
              await expect(page).toHaveURL(/hideDependencies=true/u)
              await moreFilters.click()
              await expect(dependencies).toBeHidden()
              await moreFilters.click()
              await expect(dependencies).toBeChecked()
              await dependencies.click()
              await expect(page).not.toHaveURL(/hideDependencies=true/u)
              await moreFilters.click()
              await page
                .getByRole('button', { name: 'View and export' })
                .click()
              await page
                .getByRole('button', { name: 'Related software' })
                .click()
            } else {
              const before = await page
                .locator('tbody tr')
                .first()
                .boundingBox()
              await expect(dependencies).toBeHidden()
              await moreFilters.click()
              await expect(dependencies).toBeVisible()
              assert.equal(
                (await page.locator('tbody tr').first().boundingBox())?.y,
                before?.y,
              )
              await moreFilters.click()
              await expect(dependencies).toBeHidden()
            }
            await expect(columns).toBeVisible()
            await expect(
              page.getByText('Saved views', { exact: true }).first(),
            ).toBeVisible()
            await expect(exportCSV).toBeInViewport({ ratio: 1 })
            await exportCSV.click()
            const exportOptions = page.getByRole('menu')
            const visible = exportOptions.getByRole('menuitem', {
              name: /^Download visible CSV/u,
            })
            const matching = exportOptions.getByRole('menuitem', {
              name: /^Export all matching rows/u,
            })
            for (const option of [visible, matching]) {
              await expect(option).toBeEnabled()
              await expect(option).toBeInViewport({ ratio: 1 })
            }
            await page.keyboard.press('Escape')
            await expect(exportOptions).toBeHidden()
            await expect(exportCSV).toBeFocused()
            await expect(
              workflows.getByRole('link', { name: 'Updates', exact: true }),
            ).toHaveAttribute('href', '/software?outdated=true')
            await expect(
              workflows.locator('a[href="/library/apps"]'),
            ).toHaveCount(0)
            const software = page.getByRole('navigation', {
              name: 'Software navigation',
            })
            if (width === 390) await software.getByRole('button').click()
            const catalogue =
              width === 390
                ? page.getByRole('menuitem', { name: 'Catalogue', exact: true })
                : software.getByRole('link', { name: 'Catalogue', exact: true })
            await expect(catalogue).toHaveAttribute('href', '/library/apps')
            await catalogue.click()
            await expect(page).toHaveURL(origin + '/library/apps')
            await expect(
              page.getByRole('searchbox', { name: 'Search assets' }),
            ).toBeVisible()
          } finally {
            await context.close()
          }
        })
      }
    }
  },
)
