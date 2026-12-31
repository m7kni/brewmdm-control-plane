import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import { consoleAnswer } from '../../../test/fixtures/console-walk-api.mjs'
import ubuntuFacts from '../fleet/ubuntu-device-facts.fixture.json' with { type: 'json' }

const deviceId = '88888888-8888-4888-8888-888888888888'
const observationId = '77777777-7777-4777-8777-777777777777'
const queuedRunId = '66666666-6666-4666-8666-666666666666'
const refusedRunId = '55555555-5555-4555-8555-555555555555'
const userId = '33333333-3333-4333-8333-333333333333'
const ts = '2026-12-28T10:00:00Z'
const freshObserved = new Date(Date.now() - 60_000).toISOString()
const future = '2099-12-28T10:00:00Z'

const planPackages = [
  {
    name: 'jq',
    architecture: 'amd64',
    installed: '1.7.1-3build1',
    candidate: '1.7.1-3ubuntu0.24.04.1',
    component: 'universe',
    sha256: 'a'.repeat(64),
    selection: 'requested',
  },
  {
    name: 'libjq1',
    architecture: 'amd64',
    installed: '1.7.1-3build1',
    candidate: '1.7.1-3ubuntu0.24.04.1',
    component: 'universe',
    sha256: 'b'.repeat(64),
    selection: 'linked',
  },
]

test(
  'Ubuntu security updates plan review from device detail and Activity detail with separate transaction vs inventory and cancel',
  { timeout: 120_000 },
  async (t) => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    t.after(() => server.close())
    await server.listen()
    const browser = await chromium.launch(browserLaunchOptions())
    t.after(() => browser.close())
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    const page = await browser.newPage({ serviceWorkers: 'block' })

    let queuedState = 'waiting-for-host'
    let createPayload = null
    let createIdemKey = null
    let cancelled = false

    const makeQueuedDetail = () => ({
      runId: queuedRunId,
      deviceId,
      deviceName: 'Ubuntu prod 01',
      observationId,
      indexExpiresAt: future,
      state: queuedState,
      closedReason: null,
      refusalReason: null,
      requestedCount: 1,
      linkedCount: 1,
      packageCount: 2,
      requestedByUserId: userId,
      requestedByDisplayName: 'Fixture operator',
      viaAgentCredential: false,
      createdAt: ts,
      expiresAt: future,
      deliveredAt: null,
      finishedAt: null,
      rebootRequiredBefore: null,
      rebootRequiredAfter: null,
      dpkgExitCode: null,
      canCancel: queuedState === 'waiting-for-host',
      signingKeyEpoch: null,
      issuedAt: null,
      packages: planPackages,
      transactionResult: null,
      latestInventory: {
        collectedAt: ts,
        assessmentState: 'complete',
        observationId,
        observedAt: ts,
        indexExpiresAt: future,
        rebootRequired: null,
        statusAt: ts,
        pendingPlannedPackages: [
          {
            name: 'jq',
            architecture: 'amd64',
            installed: '1.7.1-3build1',
            candidate: '1.7.1-3ubuntu0.24.04.1',
            eligibility: 'eligible',
          },
        ],
      },
    })

    const refusedDetail = {
      runId: refusedRunId,
      deviceId,
      deviceName: 'Ubuntu prod 01',
      observationId,
      indexExpiresAt: future,
      state: 'refused',
      closedReason: null,
      refusalReason: 'package-lock-busy',
      requestedCount: 1,
      linkedCount: 1,
      packageCount: 2,
      requestedByUserId: userId,
      requestedByDisplayName: 'Automation owner',
      viaAgentCredential: true,
      createdAt: ts,
      expiresAt: future,
      deliveredAt: ts,
      finishedAt: ts,
      rebootRequiredBefore: false,
      rebootRequiredAfter: null,
      dpkgExitCode: null,
      canCancel: false,
      signingKeyEpoch: 1,
      issuedAt: ts,
      packages: planPackages,
      transactionResult: {
        outcome: 'refused',
        refusalReason: 'package-lock-busy',
        startedAt: null,
        finishedAt: ts,
        rebootRequiredBefore: false,
        rebootRequiredAfter: null,
        dpkgExitCode: null,
        packages: [
          {
            name: 'jq',
            architecture: 'amd64',
            expectedInstalled: '1.7.1-3build1',
            expectedCandidate: '1.7.1-3ubuntu0.24.04.1',
            observedBefore: '1.7.1-3build1',
            observedAfter: '1.7.1-3build1',
            status: 'unchanged',
          },
        ],
        receivedAt: ts,
      },
      latestInventory: {
        collectedAt: ts,
        assessmentState: 'complete',
        observationId,
        observedAt: ts,
        indexExpiresAt: future,
        rebootRequired: true,
        statusAt: ts,
        pendingPlannedPackages: [
          {
            name: 'jq',
            architecture: 'amd64',
            installed: '1.7.1-3build1',
            candidate: '1.7.1-3ubuntu0.24.04.1',
            eligibility: 'eligible',
          },
        ],
      },
    }

    const deviceList = consoleAnswer('/api/v1/devices', new URL(origin))
    const baseDevice = deviceList.items[0]
    const linuxDevice = {
      ...baseDevice,
      id: deviceId,
      name: 'Ubuntu prod 01',
      deviceName: 'Ubuntu prod 01',
      platform: 'linux',
      facts: null,
      mdmEnrolment: null,
      ddmFacts: null,
      runtimeSurfaceStatus: null,
      livenessEvaluation: deviceList.livenessEvaluation,
      linuxFormulaExecutor: true,
    }

    await page.route('**/*', (route) => {
      const req = route.request()
      const url = new URL(req.url())
      if (url.origin !== origin) return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      if (url.pathname === '/api/v1/session') {
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=synthetic-csrf; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId,
            displayName: 'Fixture operator',
            role: 'owner',
            ownerAuthority: true,
            scope: 'general',
            capabilities: [
              'fleet.read',
              'operations.read',
              'operations.create',
              'operations.cancel',
            ],
            idleExpiresAt: future,
            absoluteExpiresAt: future,
          },
        })
      }
      if (url.pathname === `/api/v1/devices/${deviceId}`) {
        return route.fulfill({ json: linuxDevice })
      }
      if (url.pathname === `/api/v1/devices/${deviceId}/facts`) {
        return route.fulfill({
          json: {
            deviceId,
            observationId,
            collectedAt: ubuntuFacts.collectedAt,
            acceptedAt: '2026-11-30T12:00:01Z',
            facts: ubuntuFacts,
          },
        })
      }
      if (
        url.pathname ===
          `/api/v1/devices/${deviceId}/ubuntu-security-updates` &&
        req.method() === 'GET'
      ) {
        return route.fulfill({
          json: {
            deviceId,
            deviceName: 'Ubuntu prod 01',
            platform: 'linux',
            reported: true,
            runnerVersion: '1.0.0',
            switchState: 'enabled',
            trustState: 'ready',
            keyEpoch: 1,
            keyFingerprint: 'k'.repeat(43),
            keyEligible: true,
            keyHoldReason: null,
            lastRefusal: null,
            rebootRequired: false,
            statusAt: ts,
            lastPolledAt: ts,
            assessment: {
              state: 'complete',
              observationId,
              observedAt: freshObserved,
              indexDate: freshObserved,
              indexExpiresAt: future,
              expired: false,
              updates: [
                {
                  name: 'jq',
                  architecture: 'amd64',
                  installed: '1.7.1-3build1',
                  candidate: '1.7.1-3ubuntu0.24.04.1',
                  component: 'universe',
                  sha256: 'a'.repeat(64),
                  eligibility: 'eligible',
                  planStatus: 'ready',
                  requiredUpgrades: [{ name: 'libjq1', architecture: 'amd64' }],
                },
                {
                  name: 'libjq1',
                  architecture: 'amd64',
                  installed: '1.7.1-3build1',
                  candidate: '1.7.1-3ubuntu0.24.04.1',
                  component: 'universe',
                  sha256: 'b'.repeat(64),
                  eligibility: 'eligible',
                  planStatus: 'ready',
                  requiredUpgrades: [],
                },
              ],
            },
            activeRequest: createPayload ? makeQueuedDetail() : null,
            recentRequests: [refusedDetail],
          },
        })
      }
      if (
        url.pathname ===
          `/api/v1/devices/${deviceId}/ubuntu-security-updates/plan` &&
        req.method() === 'POST'
      ) {
        return route.fulfill({
          json: {
            deviceId,
            observationId,
            observedAt: ts,
            indexDate: ts,
            indexExpiresAt: future,
            expiresAt: future,
            rebootRequired: false,
            requested: [planPackages[0]],
            linked: [planPackages[1]],
            packages: planPackages,
          },
        })
      }
      if (
        url.pathname ===
          `/api/v1/devices/${deviceId}/ubuntu-security-updates` &&
        req.method() === 'POST'
      ) {
        createPayload = req.postDataJSON()
        createIdemKey = req.headers()['idempotency-key']
        return route.fulfill({
          status: 201,
          json: { request: makeQueuedDetail(), replayed: false },
        })
      }
      if (url.pathname === '/api/v1/ubuntu-security-updates') {
        return route.fulfill({
          json: {
            items: [makeQueuedDetail(), refusedDetail],
            nextCursor: null,
          },
        })
      }
      if (url.pathname === `/api/v1/ubuntu-security-updates/${queuedRunId}`) {
        return route.fulfill({ json: makeQueuedDetail() })
      }
      if (
        url.pathname === `/api/v1/ubuntu-security-updates/${queuedRunId}/cancel`
      ) {
        cancelled = true
        queuedState = 'cancelled'
        return route.fulfill({ json: makeQueuedDetail() })
      }
      if (url.pathname === `/api/v1/ubuntu-security-updates/${refusedRunId}`) {
        return route.fulfill({ json: refusedDetail })
      }
      const fallback = consoleAnswer(url.pathname, url)
      return fallback === undefined
        ? route.fulfill({ json: { items: [], nextCursor: null } })
        : route.fulfill({ json: fallback })
    })

    // 1. Navigate to Ubuntu device detail Inventory tab -> select jq -> review plan dialog separates Requested & Linked -> confirm queue.
    await page.goto(`${origin}/devices/${deviceId}?tab=inventory`)
    await expect(
      page
        .getByRole('navigation', { name: 'Device record tabs' })
        .getByRole('link', { name: 'Inventory', exact: true }),
    ).toBeVisible()
    const section = page.locator(
      'section[aria-label="Ubuntu security updates"]',
    )
    await expect(section).toBeVisible()
    await expect(section).toContainText('Enabled on host')
    await expect(section).toContainText('+1 linked (libjq1)')

    await section.getByRole('checkbox', { name: 'Select jq (amd64)' }).check()
    await section
      .getByRole('button', { name: 'Review update plan (1)' })
      .click()

    const dialog = page.getByRole('dialog', {
      name: 'Review Ubuntu security update plan',
    })
    await expect(dialog).toBeVisible()
    await expect(
      dialog.locator('section[aria-label="Requested packages"]'),
    ).toContainText('jq')
    await expect(
      dialog.locator('section[aria-label="Linked dependency upgrades"]'),
    ).toContainText('libjq1')
    await expect(dialog).toContainText(
      'BrewMDM never reboots the host or rolls back an installation automatically.',
    )

    await dialog
      .getByRole('button', { name: 'Confirm and queue update' })
      .click()
    await expect(dialog).toBeHidden()
    assert.ok(createIdemKey && createIdemKey.length > 0)
    assert.equal(createPayload.reviewedPackages.length, 2)

    // 2. Follow link to Activity detail & cancel while waiting for host.
    await section.getByRole('link', { name: 'Open run in Activity' }).click()
    await expect(page).toHaveURL(
      `${origin}/activity/ubuntu-security-updates/${queuedRunId}`,
    )
    await expect(
      page.getByRole('button', { name: 'Cancel request' }),
    ).toBeVisible()
    await page.getByRole('button', { name: 'Cancel request' }).click()
    const cancelDialog = page.getByRole('dialog', {
      name: 'Cancel Ubuntu security update request',
    })
    await cancelDialog.getByRole('button', { name: 'Cancel request' }).click()
    await expect(cancelDialog).toBeHidden()
    assert.equal(cancelled, true)
    await expect(page.locator('main')).toContainText('Cancelled')

    // 3. Navigate to Activity > Ubuntu security updates list -> open refused run -> check refusal reason, Agent credential, reboot unknown, and separate APT transaction vs Latest inventory.
    await page
      .getByRole('link', { name: 'Back to Ubuntu security updates' })
      .click()
    await expect(page).toHaveURL(`${origin}/activity/ubuntu-security-updates`)
    await expect(page.locator('main')).toContainText('Agent credential')
    await expect(page.locator('main')).toContainText(
      'Another package manager holds the APT or dpkg lock',
    )

    await page
      .locator(`a[href="/activity/ubuntu-security-updates/${refusedRunId}"]`)
      .click()
    await expect(page).toHaveURL(
      `${origin}/activity/ubuntu-security-updates/${refusedRunId}`,
    )
    const txSection = page.locator(
      'section[aria-label="APT transaction result"]',
    )
    const invSection = page.locator(
      'section[aria-label="Latest host inventory"]',
    )
    await expect(txSection).toContainText('Refused')
    await expect(txSection).toContainText(
      'Another package manager holds the APT or dpkg lock',
    )
    await expect(txSection).toContainText('Unknown')
    await expect(invSection).toContainText('Reboot required')
    await expect(
      page.getByRole('button', { name: 'Cancel request' }),
    ).toHaveCount(0)
  },
)

test(
  'Ubuntu updates panel marks aged observations stale and Activity discards stale Load more responses after filter change',
  { timeout: 120_000 },
  async (t) => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    t.after(() => server.close())
    await server.listen()
    const browser = await chromium.launch(browserLaunchOptions())
    t.after(() => browser.close())
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    const page = await browser.newPage({ serviceWorkers: 'block' })

    let releaseDelayedPage2 = null
    const delayedPage2Arrived = new Promise((resolve) => {
      releaseDelayedPage2 = resolve
    })
    let fulfillDelayedPage2 = null

    const page1All = {
      runId: '11111111-1111-4111-8111-111111111111',
      deviceId,
      deviceName: 'Ubuntu page 1',
      observationId,
      state: 'succeeded',
      closedReason: null,
      refusalReason: null,
      requestedCount: 1,
      linkedCount: 0,
      packageCount: 1,
      requestedByUserId: userId,
      requestedByDisplayName: 'Fixture operator',
      viaAgentCredential: false,
      createdAt: ts,
      expiresAt: future,
      deliveredAt: ts,
      finishedAt: ts,
      rebootRequiredBefore: false,
      rebootRequiredAfter: false,
      dpkgExitCode: 0,
      canCancel: false,
    }
    const page2Stale = {
      ...page1All,
      runId: '22222222-2222-4222-8222-222222222222',
      deviceName: 'Stale page 2 host',
      state: 'succeeded',
    }
    const filteredRefused = {
      ...page1All,
      runId: refusedRunId,
      deviceName: 'Filtered refused host',
      state: 'refused',
      refusalReason: 'package-lock-busy',
    }

    const deviceList = consoleAnswer('/api/v1/devices', new URL(origin))
    const baseDevice = deviceList.items[0]
    const agedLinuxDevice = {
      ...baseDevice,
      id: deviceId,
      name: 'Ubuntu aged 01',
      deviceName: 'Ubuntu aged 01',
      platform: 'linux',
      facts: null,
      mdmEnrolment: null,
      ddmFacts: null,
      runtimeSurfaceStatus: null,
      livenessEvaluation: deviceList.livenessEvaluation,
      linuxFormulaExecutor: true,
    }

    await page.route('**/*', async (route) => {
      const req = route.request()
      const url = new URL(req.url())
      if (url.origin !== origin) return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      if (url.pathname === '/api/v1/session') {
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=synthetic-csrf; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId,
            displayName: 'Fixture operator',
            role: 'owner',
            ownerAuthority: true,
            scope: 'general',
            capabilities: [
              'fleet.read',
              'operations.read',
              'operations.create',
              'operations.cancel',
            ],
            idleExpiresAt: future,
            absoluteExpiresAt: future,
          },
        })
      }
      if (url.pathname === `/api/v1/devices/${deviceId}`) {
        return route.fulfill({ json: agedLinuxDevice })
      }
      if (url.pathname === `/api/v1/devices/${deviceId}/facts`) {
        return route.fulfill({
          json: {
            deviceId,
            observationId,
            collectedAt: ubuntuFacts.collectedAt,
            acceptedAt: '2026-11-30T12:00:01Z',
            facts: ubuntuFacts,
          },
        })
      }
      if (
        url.pathname ===
          `/api/v1/devices/${deviceId}/ubuntu-security-updates` &&
        req.method() === 'GET'
      ) {
        const agedObserved = new Date(Date.now() - 8000 * 1000).toISOString()
        return route.fulfill({
          json: {
            deviceId,
            deviceName: 'Ubuntu aged 01',
            platform: 'linux',
            reported: true,
            runnerVersion: '1.0.0',
            switchState: 'enabled',
            trustState: 'ready',
            keyEpoch: 1,
            keyFingerprint: 'k'.repeat(43),
            keyEligible: true,
            keyHoldReason: null,
            lastRefusal: null,
            rebootRequired: false,
            statusAt: agedObserved,
            lastPolledAt: agedObserved,
            assessment: {
              state: 'complete',
              observationId,
              observedAt: agedObserved,
              indexDate: agedObserved,
              indexExpiresAt: future,
              expired: false,
              updates: [
                {
                  name: 'jq',
                  architecture: 'amd64',
                  installed: '1.7.1-3build1',
                  candidate: '1.7.1-3ubuntu0.24.04.1',
                  component: 'universe',
                  sha256: 'a'.repeat(64),
                  eligibility: 'eligible',
                  planStatus: 'ready',
                  requiredUpgrades: [],
                },
              ],
            },
            activeRequest: null,
            recentRequests: [],
          },
        })
      }
      if (url.pathname === '/api/v1/ubuntu-security-updates') {
        const state = url.searchParams.get('state')
        const before = url.searchParams.get('before')
        if (state === 'refused') {
          return route.fulfill({
            json: { items: [filteredRefused], nextCursor: null },
          })
        }
        if (before) {
          releaseDelayedPage2()
          await new Promise((resolve) => {
            fulfillDelayedPage2 = resolve
          })
          return route.fulfill({
            json: {
              items: [page2Stale],
              nextCursor: {
                before: ts,
                beforeRunId: page2Stale.runId,
              },
            },
          })
        }
        return route.fulfill({
          json: {
            items: [page1All],
            nextCursor: { before: ts, beforeRunId: page1All.runId },
          },
        })
      }
      const fallback = consoleAnswer(url.pathname, url)
      return fallback === undefined
        ? route.fulfill({ json: { items: [], nextCursor: null } })
        : route.fulfill({ json: fallback })
    })

    // 1. Aged observation (> 7200s) is marked Stale even though expired: false and indexExpiresAt is in the future.
    await page.goto(`${origin}/devices/${deviceId}?tab=inventory`)
    const section = page.locator(
      'section[aria-label="Ubuntu security updates"]',
    )
    await expect(section).toContainText('Stale')
    await expect(
      section.getByRole('checkbox', { name: 'Select jq (amd64)' }),
    ).toHaveCount(0)

    // 2. Activity Load more response arriving after a filter change is discarded.
    await page.goto(`${origin}/activity/ubuntu-security-updates`)
    await expect(page.locator('main')).toContainText('Ubuntu page 1')
    await page.getByRole('button', { name: 'Load more' }).click()
    await delayedPage2Arrived

    await page
      .getByRole('combobox', { name: 'Filter by state' })
      .selectOption('refused')
    await expect(page.locator('main')).toContainText('Filtered refused host')

    fulfillDelayedPage2()
    await page.waitForTimeout(100)
    await expect(page.locator('main')).toContainText('Filtered refused host')
    await expect(page.locator('main')).not.toContainText('Stale page 2 host')
    await expect(page.getByRole('button', { name: 'Load more' })).toHaveCount(0)
  },
)

test(
  'Ubuntu activity uses the browser read contract for empty, failed, restricted and populated runs',
  { timeout: 60000 },
  async (t) => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    t.after(() => server.close())
    await server.listen()
    const origin = 'http://127.0.0.1:' + server.httpServer.address().port
    const browser = await chromium.launch(browserLaunchOptions())
    t.after(() => browser.close())
    const page = await browser.newPage({ serviceWorkers: 'block' })
    const endpoint = '/api/v1/ubuntu-security-updates'
    const list = '/activity/ubuntu-security-updates'
    const nonReads = []
    let state = 'empty'
    let missingHeader = false
    await page.route('**/*', (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin) return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      if (request.method() !== 'GET') {
        nonReads.push(request.method())
        return route.abort()
      }
      if (url.pathname === '/api/v1/session')
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=synthetic-csrf; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId,
            displayName: 'Fixture operator',
            role: 'custom',
            ownerAuthority: false,
            scope: 'general',
            capabilities: ['operations.read'],
            idleExpiresAt: future,
            absoluteExpiresAt: future,
          },
        })
      if (url.pathname.startsWith(endpoint)) {
        if (request.headers()['x-csrf-token'] !== 'synthetic-csrf') {
          missingHeader = true
          return route.fulfill({ status: 403 })
        }
        if (state === 'empty')
          return route.fulfill({ json: { items: [], nextCursor: null } })
        if (state === 'failed') return route.fulfill({ status: 503 })
        if (state === 'restricted') return route.fulfill({ status: 403 })
      }
      const answer = consoleAnswer(url.pathname, url)
      return answer === undefined
        ? route.fulfill({ status: 503 })
        : route.fulfill({ json: answer })
    })
    const main = page.locator('main')
    await page.goto(origin + list)
    await expect(
      main,
      'an authorised read with the browser header shows the empty list',
    ).toContainText('No authorised Ubuntu security update runs')
    const refresh = page.getByRole('button', { name: 'Refresh', exact: true })
    state = 'failed'
    await refresh.click()
    const retry = page.getByRole('button', { name: 'Try again', exact: true })
    await expect(retry).toBeVisible()
    await expect(main).not.toContainText(
      'No authorised Ubuntu security update runs',
    )
    state = 'loaded'
    await retry.click()
    const row = main
      .getByRole('link', { name: 'View details', exact: true })
      .first()
    await expect(row).toBeVisible()
    await expect(main.locator('a[href^="/devices/"]')).toHaveCount(0)
    await row.click()
    await expect(
      main.locator('section[aria-label="APT transaction result"]'),
    ).toBeVisible()
    await main
      .getByRole('link', { name: 'Back to Ubuntu security updates' })
      .click()
    await expect(row).toBeVisible()
    state = 'restricted'
    await refresh.click()
    await expect(row).toHaveCount(0)
    await expect(main).not.toContainText(
      'No authorised Ubuntu security update runs',
    )
    await expect(main).toContainText('not permitted')
    assert.equal(missingHeader, false)
    assert.deepEqual(nonReads, [])
  },
)
