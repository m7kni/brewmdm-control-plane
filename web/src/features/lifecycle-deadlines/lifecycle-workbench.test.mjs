import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const deviceID = '11111111-1111-4111-8111-111111111111'
const observationID = '22222222-2222-4222-8222-222222222222'
const endpoint = '/api/v1/inventory/homebrew/lifecycle-deadlines'
const fixture =
  '/src/features/lifecycle-deadlines/lifecycle-workbench.fixture.html'
const deadline = (id, title, deadlineMonth, overrides = {}) => ({
  id,
  title,
  deadlineMonth,
  status: 'supported',
  summary: 'Published milestone.',
  affectedDevices: [],
  unknownDevices: [],
  affectedPackages: [],
  unknownPackages: [],
  truncated: false,
  ...overrides,
})
const report = {
  deadlines: [
    deadline('macos-x86_64-tier-3', 'Tier 3 for Intel', '2026-09', {
      affectedDevices: [
        { id: deviceID, name: 'Design Mac', architecture: 'x86_64' },
      ],
      truncated: true,
    }),
    deadline('macos-x86_64-removal', 'Intel support ends', '2027-09'),
    deadline('unsigned-cask-removal', 'Cask signing', '2026-10', {
      status: 'unknown',
      unknownPackages: [{ kind: 'cask', identity: 'homebrew/cask/example' }],
    }),
  ],
  prefixDrift: {
    status: 'supported',
    summary: 'Prefix classification.',
    evaluatedAt: '2026-10-24T06:30:00Z',
    staleCutoff: '2026-10-23T06:30:00Z',
    policyRevision: 3,
    affectedDevices: [],
    unknownDevices: [
      {
        id: deviceID,
        name: 'Design Mac',
        observation: {
          observationId: observationID,
          collectedAt: '2026-10-22T06:00:00Z',
          acceptedAt: '2026-10-22T06:00:01Z',
          freshness: 'stale',
        },
      },
    ],
    truncated: false,
  },
}

test(
  'lifecycle deadlines can be sorted, narrowed and inspected without losing the list',
  { timeout: 60_000 },
  async () => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    let browser
    const firstRead = Promise.withResolvers()
    try {
      await server.listen()
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
        timeout: 15_000,
      })
      const page = await browser.newPage({ serviceWorkers: 'block' })
      await page.addInitScript((fixtureOrigin) => {
        if (window.location.origin === fixtureOrigin)
          document.cookie =
            '__Host-brewmdm-csrf=fixture-csrf; Path=/; Secure; SameSite=Strict'
      }, origin)
      let reads = 0
      await page.route('**/*', async (route) => {
        const request = route.request()
        const url = new URL(request.url())
        if (url.origin !== origin || request.method() !== 'GET')
          return route.abort()
        if (url.pathname === endpoint) {
          if (++reads === 1) {
            await firstRead.promise
            return route.fulfill({ json: report })
          }
          return route.fulfill({ status: 503, json: { error: 'unavailable' } })
        }
        if (
          !/^\/api(?:\/|$)/u.test(url.pathname) &&
          ['document', 'script', 'stylesheet'].includes(request.resourceType())
        )
          return route.continue()
        return route.abort()
      })
      await page.goto(`${origin}${fixture}`)
      await expect(
        page.getByRole('status', { name: 'Loading lifecycle deadlines' }),
      ).toBeVisible()
      firstRead.resolve()
      const table = page.getByRole('table', {
        name: 'Homebrew lifecycle deadlines by month',
      })
      const firstRow = table.getByRole('row').nth(1)
      await expect(firstRow).toContainText('Tier 3 for Intel')
      await table
        .getByRole('button', { name: 'Deadline month', exact: true })
        .click()
      await expect(firstRow).toContainText('Intel support ends')

      const search = page.getByRole('searchbox')
      const evidence = page.getByLabel('Deadline evidence')
      await evidence.selectOption('unknown')
      await expect(firstRow).toContainText('Cask signing')
      await search.fill('DESIGN MAC')
      await expect(
        table.getByText('No deadlines match these filters.'),
      ).toBeVisible()
      await evidence.selectOption('supported')
      await expect(firstRow).toContainText('Tier 3 for Intel')
      const open = firstRow.getByRole('button', { name: 'Tier 3 for Intel' })
      await open.click()
      const drawer = page.getByRole('dialog', { name: 'Deadline evidence' })
      await expect(drawer.getByText('Published milestone.')).toBeVisible()
      await expect(
        drawer.getByRole('link', { name: 'Design Mac' }),
      ).toHaveAttribute('href', `/devices/${deviceID}`)
      await expect(
        drawer.getByText('Only the first matching items are shown.'),
      ).toBeVisible()
      await expect(
        drawer.getByRole('button', { name: 'Copy deadline ID' }),
      ).toBeVisible()
      await drawer
        .getByRole('button', { name: 'Close Deadline evidence' })
        .click()
      await expect(open).toBeFocused()
      await expect(search).toHaveValue('DESIGN MAC')
      await expect(evidence).toHaveValue('supported')
      await expect(
        table.getByRole('columnheader', {
          name: 'Deadline month',
          exact: true,
        }),
      ).toHaveAttribute('aria-sort', 'descending')
      await expect(page.getByText('Latest report is stale')).toBeVisible()

      await page.getByRole('button', { name: 'Refresh', exact: true }).click()
      await expect(
        page.getByText(
          /The latest lifecycle deadline evidence could not be loaded/u,
        ),
      ).toBeVisible()
      await expect(firstRow).toContainText('Tier 3 for Intel')
      await page.reload()
      await expect(
        page.getByText('The lifecycle deadlines could not be loaded'),
      ).toBeVisible()
      await expect(table).toBeHidden()
    } finally {
      firstRead.resolve()
      try {
        await browser?.close()
      } finally {
        await server.close()
      }
    }
  },
)
