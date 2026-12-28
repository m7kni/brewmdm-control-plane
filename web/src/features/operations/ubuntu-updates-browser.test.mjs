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
        return route.fulfill({
          json: {
            device: {
              id: deviceId,
              name: 'Ubuntu prod 01',
              platform: 'linux',
              authorityStatus: 'active',
              homebrewPrefix: '/home/linuxbrew/.linuxbrew',
              linuxFormulaExecutor: true,
              createdAt: ts,
              lastSeenAt: ts,
              updateRing: null,
              policyAssignmentState: 'none',
            },
          },
        })
      }
      if (url.pathname === `/api/v1/devices/${deviceId}/facts`) {
        return route.fulfill({
          json: {
            deviceId,
            collectedAt: ts,
            acceptedAt: ts,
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
              observedAt: ts,
              indexDate: ts,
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

    // 1. Navigate to Ubuntu device detail -> select jq -> review plan dialog separates Requested & Linked -> confirm queue.
    await page.goto(`${origin}/devices/${deviceId}`)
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
