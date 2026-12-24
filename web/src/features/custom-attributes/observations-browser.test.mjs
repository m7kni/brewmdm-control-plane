import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

async function attributeFixture(t) {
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
  const page = await browser.newPage({ serviceWorkers: 'block' })
  const origin = `http://127.0.0.1:${server.httpServer.address().port}`
  await page.addInitScript((fixtureOrigin) => {
    if (window.location.origin !== fixtureOrigin) return
    document.cookie =
      '__Host-brewmdm-csrf=fixture-csrf; Path=/; Secure; SameSite=Strict'
  }, origin)
  return { page, origin }
}

test(
  'an attribute reader can export filtered script attempts separately from current values',
  { timeout: 60_000 },
  async (t) => {
    const { page, origin } = await attributeFixture(t)
    const collectedAt = '2026-01-01T00:00:00Z'
    const lastAttemptAt = '2026-01-02T00:00:00Z'
    const script = {
      definitionId: 'cycles',
      valueType: 'integer',
      source: 'script',
      scriptRevision: 3,
      collectedAt,
      lastAttemptAt,
      lastError: 'timed-out',
      stale: true,
    }
    await page.route(`${origin}/api/v1/custom-attributes`, (route) =>
      route.fulfill({
        json: {
          definitions: {
            revision: 1,
            issuedAt: collectedAt,
            definitions: [
              {
                definitionId: 'cycles',
                name: 'Battery cycles',
                valueType: 'integer',
                script: { interpreter: 'bash', body: 'true', revision: 3 },
              },
            ],
          },
          values: [
            { ...script, deviceId: 'first', value: 0 },
            {
              ...script,
              deviceId: 'second',
              value: null,
              collectedAt: lastAttemptAt,
            },
            {
              deviceId: 'third',
              definitionId: 'other',
              source: 'agent',
              valueType: 'boolean',
              value: false,
              collectedAt,
              stale: false,
            },
          ],
        },
      }),
    )
    await page.goto(
      `${origin}/src/features/custom-attributes/observations.fixture.html`,
    )
    const table = page.getByRole('table', {
      name: 'Reported custom attribute values',
    })
    const first = table.getByRole('row').filter({ hasText: 'first' })
    await expect(first).toContainText('Last good: 0')
    await expect(first).toContainText('Revision 3')
    await expect(first).toContainText('timed out')
    await expect(first.locator('time')).toHaveCount(2)
    await expect(
      table.getByRole('row').filter({ hasText: 'second' }).locator('time'),
    ).toHaveCount(1)
    const download = page.getByRole('button', {
      name: 'Download visible script observations CSV',
    })
    const search = page.getByRole('searchbox')
    await search.fill('third')
    await expect(download).toBeDisabled()
    await search.fill('Battery cycles')
    await expect(download).toBeEnabled()
    await search.fill('first')
    await expect(
      table.getByRole('row').filter({ hasText: 'second' }),
    ).toHaveCount(0)
    const pending = page.waitForEvent('download')
    await download.click()
    const csv = await readFile(await (await pending).path(), 'utf8')
    assert.deepEqual(csv.trimEnd().split('\r\n').slice(1), [
      `"first","cycles","Battery cycles","integer","","0","${collectedAt}","Stale: the script timed out","3","${lastAttemptAt}","timed-out"`,
    ])
  },
)

test(
  'custom attributes keep search and retained rows through failed reads',
  { timeout: 60_000 },
  async (t) => {
    const { page, origin } = await attributeFixture(t)
    const first = Promise.withResolvers()
    let reads = 0
    const populated = {
      definitions: {
        revision: 1,
        issuedAt: '2026-01-01T00:00:00Z',
        definitions: [
          { definitionId: 'rack', name: 'Rack', valueType: 'string' },
        ],
      },
      values: [
        {
          deviceId: 'fixture-device',
          definitionId: 'rack',
          valueType: 'string',
          value: 'East wing',
          collectedAt: '2026-01-01T00:00:00Z',
          source: 'agent',
          stale: false,
        },
      ],
    }
    await page.route(`${origin}/api/v1/custom-attributes`, async (route) => {
      assert.equal(route.request().method(), 'GET')
      switch (++reads) {
        case 1:
          await first.promise
          return route.fulfill({ status: 503, json: {} })
        case 2:
          return route.fulfill({ json: populated })
        case 3:
          return route.fulfill({ status: 503, json: {} })
        case 4:
          return route.fulfill({ status: 403, json: {} })
        case 5:
          return route.fulfill({
            json: {
              definitions: { ...populated.definitions, definitions: [] },
              values: [],
            },
          })
        default:
          throw new Error('Unexpected custom attribute read')
      }
    })
    await page.goto(
      `${origin}/src/features/custom-attributes/observations.fixture.html`,
    )
    const search = page.getByRole('searchbox', { name: 'Search' })
    const definitions = page.getByRole('table', {
      name: 'Custom attribute definitions',
    })
    const values = page.getByRole('table', {
      name: 'Reported custom attribute values',
    })
    const refresh = page.getByRole('button', { name: 'Refresh attributes' })
    const retry = page.getByRole('button', { name: 'Try again' })
    const noDefinitions = page.getByText('No custom attribute definitions', {
      exact: true,
    })
    try {
      await expect(search).toBeVisible()
      const loading = page.getByRole('status', {
        name: 'Loading custom attributes',
      })
      await expect(loading).toBeVisible()
      await expect(loading).toHaveAttribute('aria-busy', 'true')
      await expect(noDefinitions).toHaveCount(0)
      await search.fill('unmatched search')
    } finally {
      first.resolve()
    }
    await expect(retry).toBeEnabled()
    await expect(search).toHaveValue('unmatched search')
    await expect(noDefinitions).toHaveCount(0)
    await expect(definitions).toHaveCount(0)
    await retry.click()
    await expect(definitions).toContainText('No definitions match this search')
    await expect(values).toContainText('No reported values match this search')
    await search.fill('')
    await expect(
      definitions.getByRole('cell', { name: 'Rack', exact: true }),
    ).toBeVisible()
    await expect(values.getByRole('cell', { name: 'East wing' })).toBeVisible()

    await refresh.click()
    await expect(page.getByText(/showing the last read/iu)).toBeVisible()
    await expect(
      definitions.getByRole('cell', { name: 'Rack', exact: true }),
    ).toBeVisible()
    await expect(values.getByRole('cell', { name: 'East wing' })).toBeVisible()
    await retry.click()
    await expect(definitions).toHaveCount(0)
    await expect(values).toHaveCount(0)
    await expect(noDefinitions).toHaveCount(0)
    await expect(retry).toBeEnabled()

    await search.fill('still unmatched')
    await retry.click()
    await expect(noDefinitions).toBeVisible()
    await expect(
      values.getByText('No custom attribute values reported', { exact: true }),
    ).toBeVisible()
    await expect(search).toHaveValue('still unmatched')
    assert.equal(reads, 5)
  },
)
