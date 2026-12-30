import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import { ownerReadResponseFixtures } from '../../../e2e/fixtures/owner-device-fixture.ts'

const { getDevice, listDevices } = ownerReadResponseFixtures
const [device] = listDevices.items
// The correlated enrolment has its own ID. It must not resolve to this endpoint.
const unknownId = device.ddmFacts.enrolmentId
const valuesPath = '/devices/attributes'
const recordPath = `/devices/${device.id}`
const collectedAt = '2026-01-01T00:00:00Z'
const definition = { definitionId: 'rack', name: 'Rack', valueType: 'string' }
const value = {
  definitionId: definition.definitionId,
  valueType: definition.valueType,
  source: 'agent',
  collectedAt,
  stale: false,
}
const attributes = {
  definitions: {
    revision: 1,
    issuedAt: collectedAt,
    definitions: [definition],
  },
  values: [
    { ...value, deviceId: device.id, value: 'East wing' },
    { ...value, deviceId: unknownId, value: 'West wing', stale: true },
  ],
}

async function withConsole(fleetRead, exercise) {
  const server = await preview({
    preview: { host: '127.0.0.1', port: 0, strictPort: true },
  })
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
      deviceScaleFactor: 1,
    })
    const page = await context.newPage()
    const inventory = { status: 'complete', reads: [] }
    await context.route('**/*', (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin) return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      if (request.method() !== 'GET') return route.fulfill({ status: 405 })
      switch (url.pathname) {
        case '/api/v1/session':
          return route.fulfill({
            headers: {
              'Set-Cookie':
                '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
            },
            json: {
              authenticated: true,
              userId: '55555555-5555-4555-8555-555555555555',
              displayName: 'Fixture operator',
              role: 'custom',
              ownerAuthority: false,
              scope: 'general',
              capabilities: fleetRead
                ? ['custom-attributes.read', 'fleet.read']
                : ['custom-attributes.read'],
              idleExpiresAt: '2099-01-01T01:00:00Z',
              absoluteExpiresAt: '2099-01-01T02:00:00Z',
            },
          })
        case '/api/v1/custom-attributes':
          return route.fulfill({ json: attributes })
        case '/api/v1/devices': {
          const cursor = url.searchParams.get('cursor')
          inventory.reads.push(cursor)
          if (inventory.status === 'unavailable' || cursor !== null)
            return route.fulfill({ status: 503 })
          return route.fulfill({
            json: {
              ...listDevices,
              items: [device],
              nextCursor: inventory.status === 'partial' ? device.id : null,
            },
          })
        }
        case `/api/v1${recordPath}`:
          return route.fulfill({ json: getDevice })
        case '/api/v1/mdm/enrolments':
          return route.fulfill({ json: { enrolments: [], nextCursor: null } })
        default:
          return route.fulfill({ status: 404 })
      }
    })
    await exercise({ page, context, origin, inventory })
  } finally {
    try {
      await browser?.close()
    } finally {
      await server.close()
    }
  }
}

function valueRows(page) {
  const table = page.getByRole('table', {
    name: 'Reported custom attribute values',
  })
  return {
    table,
    named: table.getByRole('row').filter({ hasText: 'East wing' }),
    unknown: table.getByRole('row').filter({ hasText: 'West wing' }),
  }
}

function inventoryFailure(page, cursor) {
  return page.waitForResponse((response) => {
    const url = new URL(response.url())
    return (
      url.pathname === '/api/v1/devices' &&
      url.searchParams.get('cursor') === cursor &&
      response.status() === 503
    )
  })
}

test(
  'attribute values link the named endpoint and keep opaque IDs on incomplete inventory',
  { timeout: 60_000 },
  async (t) => {
    await withConsole(true, async ({ page, context, origin, inventory }) => {
      await context.grantPermissions(['clipboard-read', 'clipboard-write'], {
        origin,
      })
      await page.goto(`${origin}/devices`)
      await expect(
        page.getByRole('table', { name: 'All devices' }),
      ).toBeVisible()
      await page
        .getByRole('navigation', { name: 'Devices navigation' })
        .getByRole('link', { name: 'Attributes', exact: true })
        .click()
      await expect(page).toHaveURL(`${origin}${valuesPath}`)
      const { table, named, unknown } = valueRows(page)
      const link = named.getByRole('link', { name: device.name, exact: true })
      const copy = named.getByRole('button', { name: 'Copy device ID' })
      const search = page.getByRole('searchbox', { name: 'Search' })
      const refresh = page.getByRole('button', { name: 'Refresh attributes' })
      await expect(link).toBeVisible()
      await t.test('Attribute values initial desktop density', async (t) => {
        const rows = table.locator('tbody tr')
        await expect(search).toHaveValue('')
        await expect(
          rows.first().getByRole('cell', { name: 'East wing', exact: true }),
        ).toBeVisible()
        await expect(rows.first()).toContainText('Rack (string)')
        await page.evaluate(() => document.fonts.ready.then(() => undefined))
        const geometry = await rows.evaluateAll(
          (rows) =>
            new Promise((resolve) => {
              const observer = new IntersectionObserver(
                (entries) => {
                  observer.disconnect()
                  const { top, bottom } = rows[0].getBoundingClientRect()
                  resolve({
                    firstRowTop: top,
                    firstRowBottom: bottom,
                    wholeRows: entries.filter(
                      ({ intersectionRatio }) => intersectionRatio >= 0.999,
                    ).length,
                  })
                },
                { threshold: 0.999 },
              )
              rows.forEach((row) => observer.observe(row))
            }),
        )
        const frame = await table.evaluate((element) => {
          let unscrolled = scrollY === 0 && scrollX === 0
          for (let node = element; node !== null; node = node.parentElement) {
            unscrolled &&= node.scrollTop === 0 && node.scrollLeft === 0
          }
          return {
            width: innerWidth,
            height: innerHeight,
            scale: devicePixelRatio,
            unscrolled,
          }
        })
        t.diagnostic(
          `Attribute values density ${JSON.stringify({ ...frame, ...geometry })}`,
        )
        assert.deepEqual(frame, {
          width: 1440,
          height: 900,
          scale: 1,
          unscrolled: true,
        })
        assert.ok(
          geometry.wholeRows > 0,
          'Attribute values: no complete data row in the initial viewport',
        )
        await expect(rows.first()).toBeInViewport({ ratio: 0.999 })
        await expect(copy).toBeEnabled()
        for (const control of [search, link, copy, refresh]) {
          await expect(control).toBeVisible()
          await expect(control).toBeInViewport({ ratio: 0.999 })
        }
      })

      inventory.status = 'partial'
      const partial = inventoryFailure(page, device.id)
      await refresh.click()
      await partial
      await expect(named.getByText(device.id, { exact: true })).toBeVisible()
      await expect(
        link,
        'A reported value with an authorised endpoint name must link to its device record',
      ).toHaveAttribute('href', `${recordPath}?tab=overview`)
      // A later inventory failure must not discard the page that supplied this name.
      await expect.poll(() => inventory.reads).toContain(device.id)
      await expect(unknown.getByText(unknownId, { exact: true })).toBeVisible()
      await expect(unknown.getByRole('link')).toHaveCount(0)
      await expect(unknown).toContainText('Stale: no current agent report')
      await copy.click()
      await expect(
        named.getByRole('button', { name: 'Copied', exact: true }),
      ).toBeEnabled()
      assert.equal(
        await page.evaluate(() => navigator.clipboard.readText()),
        device.id,
      )

      await search.fill(device.name)
      await expect(unknown).toHaveCount(0)
      const sortByDefinition = table.getByRole('columnheader', {
        name: 'Definition ID',
      })
      await sortByDefinition.getByRole('button').click()
      await expect(sortByDefinition).toHaveAttribute('aria-sort', 'ascending')
      await link.click()
      await expect(page).toHaveURL(`${origin}${recordPath}?tab=overview`)
      await expect(
        page.getByRole('heading', { level: 1, name: device.name, exact: true }),
      ).toBeVisible()
      await page.goBack()
      await expect(page).toHaveURL(`${origin}${valuesPath}`)
      await expect(search).toHaveValue(device.name)
      await expect(sortByDefinition).toHaveAttribute('aria-sort', 'ascending')
      await expect(link).toBeVisible()

      await search.fill('')
      await expect(unknown).toBeVisible()
      inventory.status = 'unavailable'
      const failed = inventoryFailure(page, null)
      await refresh.click()
      await failed
      await expect(link).toHaveCount(0)
      await expect(named.getByText(device.id, { exact: true })).toBeVisible()
      await expect(unknown).toContainText('West wing')
      await expect(
        page.getByText('Custom attributes could not be loaded'),
      ).toHaveCount(0)
    })
  },
)

test(
  'attribute readers without fleet access see the values without fetching names',
  { timeout: 60_000 },
  async () => {
    await withConsole(false, async ({ page, origin, inventory }) => {
      await page.goto(`${origin}${valuesPath}`)
      const { table, named, unknown } = valueRows(page)
      await expect(named.getByText(device.id, { exact: true })).toBeVisible()
      await expect(unknown).toContainText('West wing')
      await expect(table.getByRole('link')).toHaveCount(0)
      assert.deepEqual(inventory.reads, [])
    })
  },
)
