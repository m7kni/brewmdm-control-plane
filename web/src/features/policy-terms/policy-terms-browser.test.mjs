import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import ownerFixture from '../../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }

const { getFleetDashboard, getFleetPackages, getMaintenanceHealth, getPolicy } =
  ownerFixture.ownerResponses
const policyPath = '/api/v1/policy'
const otherReads = new Map([
  ['/api/v1/dashboard', getFleetDashboard],
  ['/api/v1/inventory/homebrew/package-rollups', getFleetPackages],
  ['/api/v1/maintenance/health', getMaintenanceHealth],
  ['/api/v1/advisory/health', { items: [] }],
  ['/api/v1/notifications/sinks', { items: [] }],
  [
    '/api/v1/mdm/credential-alarms',
    { asOf: getPolicy.policy.activatedAt, alarms: [] },
  ],
  ['/api/v1/package-taxonomy/tags', { items: [] }],
  [
    '/api/v1/policy/version-ceilings',
    {
      revision: getPolicy.policy.revision,
      ceilings: [],
      items: [],
      truncated: false,
    },
  ],
])

test(
  'Policy terms retries an unavailable read and returns from editing to the filtered list',
  { timeout: 60_000 },
  async (t) => {
    const server = await preview({
      preview: { host: '127.0.0.1', port: 0, strictPort: true },
    })
    const initialRead = Promise.withResolvers()
    let policyAvailable = false
    let browser
    try {
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const context = await browser.newContext({
        serviceWorkers: 'block',
        viewport: { width: 1440, height: 900 },
        reducedMotion: 'reduce',
      })
      await context.route('**/*', async (route) => {
        const request = route.request()
        const url = new URL(request.url())
        if (url.origin !== origin || request.method() !== 'GET')
          return route.abort()
        if (!url.pathname.startsWith('/api/')) return route.continue()
        if (url.pathname === '/api/v1/session')
          return route.fulfill({
            headers: {
              'Set-Cookie':
                '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
            },
            json: {
              ...ownerFixture.authResponses.getSession,
              idleExpiresAt: '2099-01-01T12:00:00Z',
              absoluteExpiresAt: '2099-01-01T13:00:00Z',
            },
          })
        if (url.pathname === policyPath) {
          if (policyAvailable) return route.fulfill({ json: getPolicy })
          await initialRead.promise
          return route.fulfill({ status: 503, json: {} })
        }
        return otherReads.has(url.pathname)
          ? route.fulfill({ json: otherReads.get(url.pathname) })
          : route.fulfill({ status: 404 })
      })
      const page = await context.newPage()
      page.setDefaultTimeout(10_000)
      const check = expect.configure({ timeout: 10_000 })
      await page.goto(origin)
      await page
        .getByRole('navigation', { name: 'Sections', exact: true })
        .getByRole('link', { name: 'Software', exact: true })
        .click()
      await page
        .getByRole('button', { name: 'Rules pages', exact: true })
        .click()
      await Promise.all([
        page.waitForRequest(
          (request) =>
            request.method() === 'GET' &&
            request.url() === `${origin}${policyPath}`,
        ),
        page
          .getByRole('navigation', { name: 'Software navigation', exact: true })
          .getByRole('link', { name: 'Policy terms', exact: true })
          .click(),
      ])
      await check(page).toHaveURL(`${origin}/software/policy-terms`)
      await check(
        page.getByRole('heading', {
          level: 1,
          name: 'Policy terms',
          exact: true,
        }),
      ).toBeVisible()
      const loading = page.getByRole('status', { name: 'Loading policy terms' })
      const failure = page.getByRole('heading', {
        name: 'The policy terms could not be loaded',
      })
      const table = page.getByRole('table', {
        name: 'Policy terms',
        exact: true,
      })
      const unrestricted = page.getByText(/every tap is unrestricted/u)
      const edit = page.getByRole('button', { name: 'Edit terms', exact: true })
      const checkUnknownPolicy = async () => {
        await check(table).toHaveCount(0)
        await check(unrestricted).toHaveCount(0)
        await check(edit).toBeDisabled()
      }
      await check(loading).toHaveAttribute('aria-busy', 'true')
      await checkUnknownPolicy()
      initialRead.resolve()
      await check(failure).toBeVisible()
      await check(loading).toHaveCount(0)
      await checkUnknownPolicy()

      policyAvailable = true
      await page.getByRole('button', { name: 'Try again', exact: true }).click()
      const firstRow = table.getByRole('row').nth(1)
      await check(firstRow).toContainText('GPL-3.0')
      await check(firstRow).toContainText('Forbidden SPDX licence')
      await check(failure).toHaveCount(0)
      const search = page.getByRole('searchbox', { name: 'Search terms' })
      await page.evaluate(() => document.fonts.ready.then(() => undefined))
      t.diagnostic(
        `Policy terms at 1440 x 900: first row ${JSON.stringify(await firstRow.boundingBox())}`,
      )
      check(
        await page
          .getByRole('main')
          .evaluate((main) => [window.scrollY, main.scrollTop]),
      ).toEqual([0, 0])
      await check(firstRow).toBeInViewport({ ratio: 1 })
      await check(search).toBeInViewport({ ratio: 1 })
      await check(edit).toBeInViewport({ ratio: 1 })
      await check(edit).toBeEnabled()

      // Version ceilings is set apart from the terms above it.
      const gap = await page
        .getByRole('heading', { level: 2, name: 'Version ceilings' })
        .evaluate((heading) => {
          const section = heading.closest('section')
          return (
            section.getBoundingClientRect().top -
            section.previousElementSibling.getBoundingClientRect().bottom
          )
        })
      check(gap).toBeGreaterThanOrEqual(16)
      // Nor does its edit button rest on the ceilings table.
      const editCeilings = await page
        .getByRole('button', { name: 'Edit version ceilings' })
        .boundingBox()
      const ceilings = await page
        .getByRole('table', { name: 'Version ceilings', exact: true })
        .boundingBox()
      check(
        ceilings.y - (editCeilings.y + editCeilings.height),
      ).toBeGreaterThanOrEqual(8)

      const packageRow = table.getByRole('row', {
        name: /homebrew\/core\/wget/u,
      })
      await check(packageRow).toBeVisible()
      await search.fill('gpl-3.0')
      await check(packageRow).toHaveCount(0)
      await edit.click()
      const dialog = page.getByRole('dialog', { name: 'Edit policy terms' })
      await check(dialog.getByLabel('Forbidden SPDX licences')).toHaveValue(
        'GPL-3.0',
      )
      await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
      await check(dialog).toBeHidden()
      await check(page).toHaveURL(`${origin}/software/policy-terms`)
      await check(search).toHaveValue('gpl-3.0')
      await check(firstRow).toContainText('GPL-3.0')
      await check(packageRow).toHaveCount(0)

      // The header's section name is dropped on a phone so the header is one row.
      const sectionName = page.locator(
        '.console-v2-shell > div > header > span',
      )
      await check(sectionName).toBeVisible()
      await page.setViewportSize({ width: 390, height: 844 })
      await check(sectionName).toHaveCount(1)
      await check(sectionName).toBeHidden()
    } finally {
      initialRead.resolve()
      try {
        await browser?.close()
      } finally {
        await server.close()
      }
    }
  },
)
