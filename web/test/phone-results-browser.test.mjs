import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../e2e/fixtures/browser-network-isolation.ts'
import fixture from '../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }
import roles from '../e2e/fixtures/role-capabilities.json' with { type: 'json' }
import linux from '../../internal/endpoint/testdata/linux-agent-reports.v1.json' with { type: 'json' }
import { consoleAnswer } from './fixtures/console-walk-api.mjs'

let server, browser, origin
test.before(async () => {
  server = await createServer({
    server: { host: '127.0.0.1', port: 0, hmr: false, ws: false },
  })
  await server.listen()
  origin = 'http://127.0.0.1:' + server.httpServer.address().port
  browser = await chromium.launch({ headless: true, ...browserLaunchOptions() })
})
test.after(async () => {
  try {
    await browser?.close()
  } finally {
    await server?.close()
  }
})

const profileName = 'Engineering and creative team screen capture restrictions'
const devices = [
  'Engineering MacBook Pro workstation north',
  'Engineering MacBook Pro workstation south',
]
const at = '2026-10-13T11:00:00Z'
const operationPath = '/api/v1/operations'
const operation = consoleAnswer(operationPath).items[0]
const summary = {
  ...operation,
  targetCounts: { ...operation.targetCounts, failed: 1 },
}
const failed = {
  endpointId: '44444444-4444-4444-8444-444444444444',
  endpointName: 'Pilot workstation',
  state: 'failed',
  terminalDisposition: 'attempts-exhausted',
  attemptCount: 3,
  outputSummary: null,
  outputManifest: null,
}
const single = {
  ...summary,
  operationId: '66666666-6666-4666-8666-666666666666',
  targetCounts: { ...summary.targetCounts, succeeded: 0 },
}

function reply(url) {
  const path = url.pathname
  if (path === '/api/v1/mdm/credential-alarms')
    return {
      asOf: at,
      alarms: [
        {
          kind: 'ade-token',
          expiresAt: '2026-10-19T12:00:00Z',
          window: '7d',
          recordedAt: at,
        },
      ],
    }
  if (path === '/api/v1/audit-events/emergency')
    return {
      events: [
        {
          kind: 'confirmation',
          eventId: operation.operationId,
          occurredAt: at,
        },
      ],
      hasMore: false,
    }
  if (path === operationPath)
    return { schemaVersion: 1, items: [summary, single], nextCursor: null }
  for (const row of [summary, single])
    if (path === operationPath + '/' + row.operationId)
      return {
        operation: {
          ...row,
          targets: url.searchParams.get('state') === 'failed' ? [failed] : [],
          nextCursor: null,
        },
      }
  const data = consoleAnswer(path, url)
  if (path === '/api/v1/mdm/builder/library')
    return {
      ...data,
      items: [{ ...data.items[0], name: profileName }, data.items[1]],
    }
  if (path === '/api/v1/devices') {
    const agent = data.items[0]
    return {
      ...data,
      items: devices.map((deviceName, i) => ({
        ...agent,
        id: '22222222-2222-4222-8222-22222222222' + i,
        deviceName,
        logicalName: 'Engineering workstation ' + (i + 1),
        ddmFacts: null,
        mdmEnrolment: null,
        liveness: i ? 'stale' : 'current',
        facts: { ...agent.facts, status: i ? 'stale' : 'current' },
        sourceVersions: {
          ...linux.inventory.sourceVersions,
          agentVersion: '1.2.3-wave.45.a1b2c3d',
        },
        ...(i ? {} : { checkInHours: '.'.repeat(167) + '+' }),
      })),
      nextCursor: null,
    }
  }
  return data
}
async function open(t, route, viewport, colorScheme = 'light') {
  const page = await browser.newPage({
    colorScheme,
    viewport,
    serviceWorkers: 'block',
    reducedMotion: 'reduce',
    locale: 'en-GB',
    timezoneId: 'UTC',
  })
  t.after(() => page.close())
  page.setDefaultTimeout(8000)
  const writes = []
  await page.route('**/*', (route) => {
    const request = route.request(),
      url = new URL(request.url())
    if (url.origin !== origin) return route.abort()
    if (!url.pathname.startsWith('/api/')) return route.continue()
    if (request.method() !== 'GET') {
      writes.push(url.pathname)
      return route.abort()
    }
    if (url.pathname === '/api/v1/session')
      return route.fulfill({
        headers: {
          'Set-Cookie':
            '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
        },
        json: {
          ...fixture.authResponses.getSession,
          capabilities: roles.owner,
        },
      })
    const body = reply(url)
    return body === undefined
      ? route.fulfill({ status: 503, json: {} })
      : route.fulfill({ json: body })
  })
  await page.goto(origin + route)
  await expect(page.locator('html')).toHaveAttribute('data-theme', colorScheme)
  await expect(page.locator('html')).toHaveAttribute('data-density', 'compact')
  await expect(
    page.getByRole('button', { name: /WARN .*open alerts/u }),
  ).toBeVisible()
  await page.evaluate(() => document.fonts.ready)
  return { page, writes }
}
async function fits(t, table, number) {
  const rows = table.locator('tbody tr')
  await expect(rows.nth(number - 1)).toBeVisible()
  const positions = await rows.evaluateAll(
    (rows, count) =>
      rows.slice(0, count).map((row) => {
        const { top, bottom } = row.getBoundingClientRect()
        return {
          top,
          bottom,
          overflow:
            row.closest('[data-slot="table-container"]').scrollWidth -
            row.closest('[data-slot="table-container"]').clientWidth,
        }
      }),
    number,
  )
  t.diagnostic(JSON.stringify(positions))
  for (const row of positions) {
    assert.ok(
      row.top >= 0 && row.bottom <= table.page().viewportSize().height,
      'entire card visible ' + JSON.stringify(row),
    )
    assert.equal(row.overflow, 0, 'card needs no horizontal scrolling')
  }
}

for (const colorScheme of ['light', 'dark'])
  for (const viewport of [
    { width: 360, height: 800 },
    { width: 390, height: 844 },
  ]) {
    const size = viewport.width + ' ' + colorScheme
    test(
      'phone inventory with mixed facts and alerts ' + size,
      { timeout: 60000 },
      async (t) => {
        const { page } = await open(
          t,
          '/devices?sort=name&direction=asc',
          viewport,
          colorScheme,
        )
        const table = page.getByRole('table', { name: 'All devices' })
        await expect(
          table.getByRole('link', { name: devices[1], exact: true }),
        ).toBeVisible()
        await expect(
          table.getByText('MDM only', { exact: true }).first(),
        ).toBeVisible()
        await fits(t, table, 2)
        const overlap = await table
          .locator('td[data-label="Status"]')
          .evaluateAll((cells) =>
            cells
              .filter((cell) => cell.scrollWidth > cell.clientWidth + 1)
              .map((cell) => cell.textContent),
          )
        assert.deepEqual(overlap, [], 'status must fit before the next field')
        const first = table.getByRole('row').filter({ hasText: devices[0] })
        await first.getByRole('button', { name: 'Show details' }).click()
        await expect(first.getByText('Current facts')).toBeVisible()
        await first.getByRole('button', { name: 'Hide details' }).click()
        await first.getByRole('button', { name: 'Device actions' }).click()
        await expect(
          page.getByRole('menuitem', { name: 'Copy device ID' }),
        ).toBeVisible()
        await page.keyboard.press('Escape')
        await page.getByLabel('Sort devices').selectOption('lastSeenAt')
        await expect(page).toHaveURL(/sort=lastSeenAt/u)
        await page.getByText('Filters', { exact: true }).first().click()
        await page
          .getByRole('combobox', { name: 'Platform', exact: true })
          .selectOption('macos')
        await expect(page).toHaveURL(/platform=macos/u)
      },
    )
    test(
      'phone configuration keeps identity and delivery together ' + size,
      { timeout: 60000 },
      async (t) => {
        const { page } = await open(t, '/library', viewport, colorScheme)
        const table = page.getByRole('table', { name: 'Configurations' })
        await expect(
          table.getByRole('link', { name: profileName, exact: true }),
        ).toBeVisible()
        await fits(t, table, 1)
        const evidence = table.getByRole('link', {
          name: 'Delivery evidence for ' + profileName,
        })
        await expect(evidence).toBeInViewport({ ratio: 1 })
        await page.getByLabel('Search configurations').fill('Engineering')
        await expect(table.locator('tbody tr')).toHaveCount(1)
        await table.getByRole('button', { name: 'Name', exact: true }).click()
        await expect(page).toHaveURL(/sort=name/u)
        await evidence.click()
        await expect(
          page.getByRole('region', { name: 'Per-device delivery evidence' }),
        ).toBeVisible()
      },
    )
    test(
      'phone operations begin with a complete result ' + size,
      { timeout: 60000 },
      async (t) => {
        const { page } = await open(t, '/activity', viewport, colorScheme)
        const table = page.getByRole('table', { name: 'Recorded operations' })
        await expect(table.getByText('openssl@3').first()).toBeVisible()
        await fits(t, table, 1)
        const button = page.getByRole('button', { name: /Operation filters/u })
        await button.click()
        await page
          .getByLabel('State', { exact: true })
          .selectOption('completed-with-failures')
        await expect(page).toHaveURL(/state=completed-with-failures/u)
        await button.click()
        await expect(
          page.getByRole('button', { name: /State: Completed with failures/u }),
        ).toBeVisible()
        await table
          .getByRole('link', { name: /1 failed/u })
          .first()
          .click()
        await expect(
          page.getByRole('table', { name: 'Operation target outcomes' }),
        ).toContainText('Pilot workstation')
      },
    )
  }

test(
  'operation failures open the affected targets and preserve the list without a retry',
  { timeout: 60000 },
  async (t) => {
    const { page, writes } = await open(
      t,
      '/activity?state=completed-with-failures',
      { width: 1280, height: 800 },
    )
    const table = page.getByRole('table', { name: 'Recorded operations' })
    for (const [i, record] of [summary, single].entries()) {
      const row = table.locator('tbody tr').nth(i)
      const link = row.getByRole('link', { name: /1 failed/u })
      await expect(link).toBeVisible()
      await link.click()
      await expect(page).toHaveURL(
        origin + '/activity/operations/' + record.operationId + '?state=failed',
      )
      const results = page.getByRole('table', {
        name: 'Operation target outcomes',
      })
      await expect(results).toContainText('Pilot workstation')
      await expect(results).toContainText('Attempts exhausted')
      await page.getByRole('link', { name: 'Back to Operations' }).click()
      await expect(page).toHaveURL(/state=completed-with-failures/u)
    }
    assert.deepEqual(writes, [])
  },
)

test(
  'operation date range shows the full local date and time on a laptop',
  { timeout: 60000 },
  async (t) => {
    const { page } = await open(t, '/activity', { width: 1280, height: 800 })
    const input = page.getByLabel('Created from', { exact: true })
    if (!(await input.isVisible()))
      await page.getByText('Date range', { exact: true }).click()
    for (const label of ['Created from', 'Created before']) {
      const field = page.getByLabel(label, { exact: true })
      await expect(field).toBeInViewport({ ratio: 1 })
      const sizes = await field.evaluate((el) => {
        const copy = el.cloneNode()
        copy.style.cssText =
          'position:fixed;visibility:hidden;width:max-content;max-width:none;min-width:0'
        el.after(copy)
        const natural = copy.getBoundingClientRect().width
        copy.remove()
        return { actual: el.getBoundingClientRect().width, natural }
      })
      t.diagnostic(JSON.stringify(sizes))
      assert.ok(sizes.actual >= sizes.natural, 'full date and time fit')
    }
    await input.fill('2026-10-01T09:35')
    await expect(page).toHaveURL(/from=2026-10-01T09%3A35/u)
  },
)
