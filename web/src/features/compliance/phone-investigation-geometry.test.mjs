import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import { consoleAnswer } from '../../../test/fixtures/console-walk-api.mjs'
import adeFixture from '../fleet/ade-page.fixture.json' with { type: 'json' }

const width = 390
const height = 844
const automated = '/devices/enrolment/automated'
const warning = 'OSV advisory provider is failing.'
const fixtureAt = '2026-12-31T12:00:00Z'
let server
let browser
let origin

before(async () => {
  server = await preview({
    preview: { host: '127.0.0.1', port: 0, strictPort: true },
  })
  origin = `http://127.0.0.1:${server.httpServer.address().port}`
  browser = await chromium.launch({ headless: true, ...browserLaunchOptions() })
})
after(async () => {
  await browser?.close()
  await server?.close()
})

async function phone(t, colorScheme, path) {
  const page = await browser.newPage({
    viewport: { width, height },
    deviceScaleFactor: 1,
    colorScheme,
    isMobile: true,
    hasTouch: true,
    serviceWorkers: 'block',
  })
  t.after(() => page.close())
  await page.clock.setFixedTime(new Date(fixtureAt))
  const adeQueries = []
  await page.route('**/*', (route) => {
    const request = route.request()
    const url = new URL(request.url())
    if (url.origin !== origin) return route.abort()
    if (!url.pathname.startsWith('/api/v1/')) return route.continue()
    if (request.method() !== 'GET') return route.abort()
    if (url.pathname === '/api/v1/session')
      return route.fulfill({
        headers: {
          'Set-Cookie':
            '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
        },
        json: {
          authenticated: true,
          userId: '11111111-1111-4111-8111-111111111111',
          displayName: 'Fixture operator',
          role: 'operator',
          ownerAuthority: false,
          scope: 'general',
          capabilities: [
            'fleet.read',
            'policy.read',
            'conformance.read',
            'operations.read',
            'endpoint-secrets.manage',
            'remediation.manage',
          ],
          idleExpiresAt: '2099-01-01T01:00:00Z',
          absoluteExpiresAt: '2099-01-01T02:00:00Z',
        },
      })
    if (url.pathname === '/api/v1/advisory/health')
      return route.fulfill({
        json: {
          items: [
            {
              provider: 'osv',
              status: 'failing',
              lastAttemptAt: fixtureAt,
              lastSuccessAt: fixtureAt,
              advisoriesSeen: 0,
              remedyPath: '/software/vulnerabilities',
            },
          ],
        },
      })
    if (
      url.pathname === '/api/v1/mdm/ade-devices' &&
      url.searchParams.get('view') === 'filtered'
    ) {
      adeQueries.push(Object.fromEntries(url.searchParams))
      return route.fulfill({
        json: {
          ...adeFixture,
          devices: adeFixture.devices.filter(
            (device) =>
              (!url.searchParams.has('model') ||
                device.model === url.searchParams.get('model')) &&
              (!url.searchParams.has('assignment') ||
                device.assignmentState ===
                  url.searchParams.get('assignment')) &&
              (!url.searchParams.has('serial') ||
                device.serial.includes(url.searchParams.get('serial'))),
          ),
          fleetNoProfileCount: 1,
        },
      })
    }
    const json = consoleAnswer(url.pathname, url)
    return json === undefined
      ? route.fulfill({ status: 404 })
      : route.fulfill({ json })
  })
  await page.goto(origin + path)
  await expect(page.locator('html')).toHaveAttribute('data-theme', colorScheme)
  const alerts = page.getByRole('button', { name: /^Platform health WARN/u })
  await expect(alerts).toBeInViewport()
  await alerts.click()
  await expect(
    page.getByRole('dialog').getByText(warning, { exact: false }).first(),
  ).toBeInViewport()
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toBeHidden()
  return { page, adeQueries }
}

async function firstResult(t, description, row, target) {
  await expect(row).toBeVisible()
  const geometry = await row.evaluate((element) => {
    const bounds = element.getBoundingClientRect()
    return {
      top: bounds.top,
      bottom: bounds.bottom,
      viewport: innerHeight,
      excessWidth:
        document.documentElement.scrollWidth -
        document.documentElement.clientWidth,
    }
  })
  t.diagnostic(`${description} ${JSON.stringify(geometry)}`)
  assert.ok(
    geometry.top < 744,
    'The first result needs to start in the phone viewport with at least 100 pixels to inspect it',
  )
  assert.equal(
    geometry.excessWidth,
    0,
    'The workspace must not require horizontal scrolling',
  )
  await expect(target).toBeInViewport({ ratio: 1 })
}

for (const colorScheme of ['light', 'dark']) {
  test(
    `phone investigation results show an ADE row before extra filters (${colorScheme})`,
    { timeout: 60_000 },
    async (t) => {
      const { page, adeQueries } = await phone(t, colorScheme, automated)
      const table = page.getByRole('table', { name: 'ADE device records' })
      const first = table.getByRole('row').nth(1)
      await firstResult(
        t,
        `ADE ${colorScheme}`,
        first,
        first.getByRole('link').first(),
      )

      const serial = page.getByRole('searchbox', {
        name: 'Search by serial number',
      })
      const more = page.getByRole('button', {
        name: 'Additional filters',
        exact: false,
      })
      const assignment = page.getByRole('combobox', {
        name: 'Assignment state',
      })
      await expect(serial).toBeVisible()
      await expect(assignment).toBeHidden()
      await more.click()
      await expect(more).toHaveAttribute('aria-expanded', 'true')
      await assignment.selectOption('assigned')
      await page.getByLabel('Model', { exact: true }).fill('MacBook Pro')
      await page
        .getByRole('button', { name: 'Apply filters', exact: true })
        .click()
      await expect(
        table.getByRole('link', { name: 'PENDING', exact: true }),
      ).toBeVisible()
      await expect(
        table.getByRole('link', { name: 'ACTIVE', exact: true }),
      ).toHaveCount(0)
      assert.deepEqual(adeQueries.at(-1), {
        view: 'filtered',
        assignment: 'assigned',
        model: 'MacBook Pro',
      })
      await expect(more).toHaveAttribute('aria-expanded', 'false')
      const applied = page.getByRole('list', { name: 'Applied ADE filters' })
      await expect(applied).toContainText('Assignment state: Assigned')
      await expect(applied).toContainText('Model: MacBook Pro')
      await expect(assignment).toBeHidden()
      await page
        .getByRole('button', { name: 'Clear filters', exact: true })
        .click()
      await expect(
        table.getByRole('link', { name: 'ACTIVE', exact: true }),
      ).toBeVisible()
      await expect(applied).toHaveCount(0)
      assert.deepEqual(adeQueries.at(-1), { view: 'filtered' })

      await page.setViewportSize({ width: 1280, height: 720 })
      await expect(assignment).toBeVisible()
      await expect(more).toBeHidden()
    },
  )

  test(
    `phone investigation results show a Compliance finding without duplicate page links (${colorScheme})`,
    { timeout: 60_000 },
    async (t) => {
      const { page } = await phone(t, colorScheme, '/compliance')
      const table = page.getByRole('table', {
        name: 'Compliance findings by rule',
      })
      const first = table.getByRole('row').nth(1)
      await firstResult(
        t,
        `Compliance ${colorScheme}`,
        first,
        first.getByRole('link').first(),
      )

      await expect(table.locator('..')).toBeVisible()
      expect(
        await table.evaluate(
          (node) =>
            node.parentElement.scrollWidth - node.parentElement.clientWidth,
        ),
      ).toBe(0)
      await expect(
        first.getByText('Policy deviations', { exact: true }),
      ).toBeVisible()
      await expect(first.getByText('Source time unavailable')).toBeVisible()
      await first.locator('summary').tap()
      await expect(first.getByText('Agent-managed devices only.')).toBeVisible()
      await first.locator('summary').tap()
      await expect(
        first.getByRole('link', {
          name: 'Inspect failing devices for No policy deviation',
        }),
      ).toBeVisible()

      const repeated = page.getByRole('button', {
        name: 'Related compliance pages',
      })
      await expect(repeated).toHaveCount(0)
      await expect(
        page.getByRole('navigation', { name: 'Compliance investigation' }),
      ).toHaveCount(0)
      await expect(
        page.getByRole('navigation', { name: 'Compliance management' }),
      ).toHaveCount(0)
      const search = page.getByRole('searchbox', { name: 'Search rules' })
      await search.fill('policy deviation')
      await expect(page).toHaveURL(/\?q=policy\+deviation$/u)
      await expect(
        table.getByRole('row').filter({ hasText: 'No policy deviation' }),
      ).toBeVisible()

      await page.setViewportSize({ width: 1280, height: 720 })
      await expect(repeated).toHaveCount(0)
      await expect(first).toBeVisible()
    },
  )
}
