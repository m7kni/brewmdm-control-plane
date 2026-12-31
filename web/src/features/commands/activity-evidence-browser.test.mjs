import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import { consoleAnswer } from '../../../test/fixtures/console-walk-api.mjs'

const actor = '11111111-1111-4111-8111-111111111111'
const invocationId = '22222222-2222-4222-8222-222222222222'
const succeeded = '33333333-3333-4333-8333-333333333333'
const failed = '44444444-4444-4444-8444-444444444444'
const releaseId = '55555555-5555-4555-8555-555555555555'
const unreported = '66666666-6666-4666-8666-666666666666'
const stillWaiting = '77777777-7777-4777-8777-777777777777'
const at = '2026-12-01T10:00:00.000Z'
const controlRoute = '/api/v1/command-analytics/user-origin/control'
const releaseRoute = '/api/v1/endpoint-update/releases'
const commandRoute = '/api/v1/commands'

const result = {
  endpointId: succeeded,
  exitStatus: 0,
  targetState: 'succeeded',
  outputManifestDigest: 'a'.repeat(64),
  completedAt: at,
  output: 'Synthetic command output',
  truncated: false,
}
const mixed = {
  id: invocationId,
  subcommand: 'doctor',
  targetEndpointIds: [succeeded, failed, unreported, stillWaiting],
  results: [
    result,
    {
      ...result,
      endpointId: failed,
      targetState: 'failed',
      exitStatus: 1,
      output: 'Synthetic failure',
      truncated: true,
    },
  ],
  failures: [{ endpointId: unreported, reason: 'attempts-exhausted' }],
}
const pendingRing = {
  state: 'pending',
  counts: { assigned: 0, staged: 0, applied: 0, failed: 0 },
  failureRatio: { basisPoints: 0, limitBasisPoints: 1000, denominator: 10000 },
  terminalFailureCauses: [],
  lastRefusalCauses: [],
  stuckCount: 0,
}
const release = {
  id: releaseId,
  version: '1.2.3',
  endpointUpdateVariant: 'production',
  state: 'halted',
  createdAt: at,
  rings: {
    canary: {
      ...pendingRing,
      state: 'halted',
      counts: { assigned: 2, staged: 1, applied: 0, failed: 1 },
      failureRatio: { ...pendingRing.failureRatio, basisPoints: 10000 },
      terminalFailureCauses: [{ cause: 'installer-failed', count: 1 }],
    },
    early: pendingRing,
    broad: pendingRing,
  },
}
const transition = {
  ring: 'canary',
  fromState: 'active',
  toState: 'halted',
  reason: 'automatic-failure-threshold',
  actorUserId: null,
  occurredAt: at,
}

test(
  'Activity separates receipts, recorded outcomes, capture settings and release history',
  { timeout: 70_000 },
  async (t) => {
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
    const page = await browser.newPage({
      serviceWorkers: 'block',
      viewport: { width: 1280, height: 720 },
    })
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    let owner = true
    let mayReadFleet = true
    let commandItems = [mixed]
    let controlEnabled = true
    let controlReads = 0
    let loseControlReceipt = false
    const mutations = []
    const releaseReads = []
    await page.route('**/*', (route) => {
      const request = route.request()
      const url = new URL(request.url())
      const path = url.pathname
      if (url.origin !== origin) return route.abort()
      if (request.method() !== 'GET') {
        if (path !== controlRoute || request.method() !== 'PUT')
          return route.abort()
        const body = request.postDataJSON()
        mutations.push(body)
        controlEnabled = body.enabled
        return route.fulfill({ status: loseControlReceipt ? 503 : 204 })
      }
      if (!path.startsWith('/api/')) return route.continue()
      if (path === '/api/v1/session')
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId: actor,
            displayName: 'Fixture operator',
            role: owner ? 'owner' : 'operator',
            ownerAuthority: owner,
            capabilities: [
              'commands.read',
              'endpoint.update.read',
              ...(mayReadFleet ? ['fleet.read'] : []),
            ],
            scope: 'general',
            idleExpiresAt: '2099-12-10T12:00:00Z',
            absoluteExpiresAt: '2099-12-10T12:00:00Z',
          },
        })
      if (path === controlRoute) {
        controlReads++
        return route.fulfill({ json: { enabled: controlEnabled } })
      }
      if (path === commandRoute)
        return route.fulfill({ json: { items: commandItems } })
      if (path === releaseRoute) {
        releaseReads.push(Object.fromEntries(url.searchParams))
        return route.fulfill({ json: { items: [release], nextCursor: null } })
      }
      if (path === `${releaseRoute}/${releaseId}`)
        return route.fulfill({
          json: { release: { ...release, transitionHistory: [transition] } },
        })
      const json = consoleAnswer(path, url)
      return json === undefined
        ? route.fulfill({ status: 404 })
        : route.fulfill({ json })
    })

    await t.test(
      'mixed command counts keep a delivery closure separate from a failed exit',
      async () => {
        await page.goto(`${origin}/activity/commands`)
        const table = page.getByRole('table', { name: 'Command invocations' })
        const row = table.getByRole('row', { name: /doctor/u })
        for (const label of [
          '1 succeeded',
          '1 failed with result',
          '1 closed without result',
          '1 result not yet recorded',
        ])
          await expect(row).toContainText(label)
        const search = page.getByRole('searchbox', {
          name: 'Search invocations',
        })
        await search.fill('doctor')
        await expect(
          page.getByRole('button', { name: /Search: doctor/u }),
        ).toBeAttached()
        await row.getByRole('button', { name: 'View results' }).click()
        const details = page.getByRole('dialog', { name: 'Results for doctor' })
        await expect(
          details.getByRole('region', { name: 'Invocation receipt' }),
        ).toContainText('Accepted for 4 devices')
        await expect(
          details.getByText(/Execution could not be confirmed/u),
        ).toBeVisible()
        await expect(
          details.locator(`a[href="/devices/${unreported}"]`),
        ).toBeVisible()
        await expect(
          details.getByRole('button', { name: /retry|run again/iu }),
        ).toHaveCount(0)
        await details.getByLabel('Device result').selectOption(failed)
        await expect(details.getByText('Synthetic failure')).toBeVisible()
        await expect(details.getByText('Target: failed')).toBeVisible()
        await expect(details.locator('time')).toHaveAttribute('datetime', at)
        await details.getByText('Output evidence reference').click()
        await expect(
          details.getByRole('button', { name: 'Copy output manifest digest' }),
        ).toBeVisible()
        await details
          .getByRole('button', { name: 'Close Results for doctor' })
          .click()
        await expect(search).toHaveValue('doctor')

        mayReadFleet = false
        await page.reload()
        await row.getByRole('button', { name: 'View results' }).click()
        await expect(
          details.getByText(/Execution could not be confirmed/u),
        ).toBeVisible()
        await expect(
          details.locator(`a[href="/devices/${unreported}"]`),
        ).toHaveCount(0)
        commandItems = []
        await page.reload()
        await expect(page.getByText('No command invocations yet')).toBeVisible()
        await expect(table).toHaveCount(0)
      },
    )

    await t.test(
      'capture settings need authority and explicit confirmation outside history',
      async () => {
        await page.goto(`${origin}/activity/command-analytics`)
        await expect(
          page.getByRole('heading', { name: 'Command analytics', exact: true }),
        ).toBeVisible()
        assert.equal(controlReads, 0)
        const search = page.getByRole('searchbox', {
          name: 'Search fleet rollup',
        })
        await search.fill('selected package')
        await page
          .getByRole('button', { name: 'Capture settings', exact: true })
          .click()
        const settings = page.getByRole('dialog', { name: 'Capture settings' })
        await settings
          .getByRole('button', { name: 'Disable user-origin analytics' })
          .click()
        const confirm = page.getByRole('dialog', {
          name: 'Disable user-origin analytics',
        })
        await expect(
          confirm.getByText(/retained user-origin analytics window/u),
        ).toBeVisible()
        assert.deepEqual(mutations, [])
        await confirm
          .getByRole('button', { name: 'Cancel', exact: true })
          .click()
        assert.deepEqual(mutations, [])
        await settings
          .getByRole('button', { name: 'Disable user-origin analytics' })
          .click()
        await confirm
          .getByRole('button', { name: 'Disable and remove windows' })
          .click()
        await expect(
          settings.getByText('User-origin command analytics are disabled.'),
        ).toBeVisible()
        assert.deepEqual(mutations, [{ enabled: false }])
        assert.equal(controlReads, 2)
        await settings
          .getByRole('button', { name: 'Close Capture settings' })
          .click()
        await expect(settings).toHaveCount(0)
        await expect(search).toHaveValue('selected package')

        loseControlReceipt = true
        await page
          .getByRole('button', { name: 'Capture settings', exact: true })
          .click()
        await settings
          .getByRole('button', { name: 'Enable user-origin analytics' })
          .click()
        await expect(settings.getByRole('alert')).toContainText(
          'The setting change could not be confirmed.',
        )
        assert.deepEqual(mutations, [{ enabled: false }, { enabled: true }])
        await expect(
          settings.getByRole('button', {
            name: 'Enable user-origin analytics',
          }),
        ).toHaveCount(0)
        await settings
          .getByRole('button', { name: 'Retry loading setting' })
          .click()
        await expect(
          settings.getByText('Collection enabled.', { exact: true }),
        ).toBeVisible()
        assert.deepEqual(mutations, [{ enabled: false }, { enabled: true }])
        assert.equal(controlReads, 4)

        owner = false
        await page.reload()
        await expect(
          page.getByRole('heading', { name: 'Command analytics', exact: true }),
        ).toBeVisible()
        await expect(
          page.getByRole('button', { name: 'Capture settings', exact: true }),
        ).toHaveCount(0)
        assert.equal(controlReads, 4)
      },
    )

    await t.test(
      'released outcomes and ring history lead back to the exact filtered list',
      async () => {
        const query = 'search=1.2&state=halted&sort=version&direction=asc'
        const list = `${origin}/activity/releases?${query}`
        await page.goto(list)
        const table = page.getByRole('table', { name: 'Agent update releases' })
        const row = table.getByRole('row', { name: /1\.2\.3/u })
        await expect(row).toContainText('Halted at Canary')
        await expect(row).toContainText('0 applied')
        await expect(row).toContainText('1 failed')
        await expect(row).toContainText('3 pending')
        assert.deepEqual(releaseReads.at(-1), {
          search: '1.2',
          state: 'halted',
          sort: 'version',
          direction: 'asc',
        })
        await row.getByRole('link', { name: '1.2.3', exact: true }).click()
        const canary = page.getByRole('region', { name: 'Canary ring' })
        await expect(canary).toContainText(
          'Failure ratio among applied or failed targets: 100%',
        )
        await expect(canary).toContainText('Installer Failed (1)')
        await expect(
          page.getByRole('button', { name: 'Promote release' }),
        ).toHaveCount(0)
        await page.getByRole('tab', { name: /Transition history/u }).click()
        const history = page.getByRole('tabpanel', {
          name: /Transition history/u,
        })
        await expect(history).toContainText('Automatic failure-ratio halt')
        await expect(history).toContainText('Canary: Active to Halted')
        await expect(history.locator('time')).toHaveAttribute('datetime', at)
        const detailUrl = page.url()
        assert.match(detailUrl, /detailTab=history$/u)
        await page.reload()
        await expect(
          page.getByRole('tab', { name: /Transition history/u }),
        ).toHaveAttribute('aria-selected', 'true')
        const back = page.getByRole('link', { name: 'Back to Agent releases' })
        await expect(back).toHaveAttribute(
          'href',
          `/activity/releases?${query}`,
        )
        await back.click()
        await expect(page).toHaveURL(list)
        await expect(
          page.getByRole('searchbox', { name: 'Search releases' }),
        ).toHaveValue('1.2')
        await expect(
          table.getByRole('columnheader', { name: 'Version' }),
        ).toHaveAttribute('aria-sort', 'ascending')
        await page.goBack()
        await expect(page).toHaveURL(detailUrl)
        await expect(history).toContainText('Automatic failure-ratio halt')
      },
    )
  },
)
