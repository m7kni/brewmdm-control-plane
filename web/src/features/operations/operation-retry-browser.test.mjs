import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const userId = '11111111-1111-4111-8111-111111111111'
const sourceOperationId = '22222222-2222-4222-8222-222222222222'
const retriedAllOperationId = '33333333-3333-4333-8333-333333333333'
const retriedOneOperationId = '44444444-4444-4444-8444-444444444444'

const devSucceeded = 'aaaaaaa1-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
const devFailed1 = 'bbbbbbb1-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
const devFailed2 = 'bbbbbbb2-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
const devExpired1 = 'ccccccc1-cccc-4ccc-8ccc-cccccccccccc'
const devCancelled = 'ddddddd1-dddd-4ddd-8ddd-dddddddddddd'
const devRevoked = 'eeeeeee1-eeee-4eee-8eee-eeeeeeeeeeee'

const sourceCommand = {
  kind: 'homebrew-upgrade',
  target: { kind: 'cask', identity: 'homebrew/cask/example' },
  caskUpgradePolicy: 'include-self-updating',
}

function makeTarget(endpointId, state, terminalDisposition = state) {
  return {
    endpointId,
    state,
    attemptCount: state === 'cancelled' || state === 'expired' ? 0 : 1,
    terminalDisposition,
    outputManifest: null,
    outputSummary: null,
  }
}

function makeOperation(operationId, overrides = {}) {
  return {
    schemaVersion: 1,
    operationId,
    operation: sourceCommand,
    createdAt: 1786064400,
    creator: { kind: 'console-user', userId },
    targetSnapshotDigest: 'a'.repeat(64),
    state: 'terminal',
    targetCounts: {
      queued: 0,
      offered: 0,
      acknowledged: 0,
      running: 0,
      succeeded: 1,
      failed: 2,
      cancelled: 1,
      expired: 1,
      targetAuthorityRevoked: 1,
    },
    targets: [
      makeTarget(devSucceeded, 'succeeded'),
      makeTarget(devFailed1, 'failed'),
      makeTarget(devRevoked, 'target-authority-revoked', 'authority-revoked'),
    ],
    nextCursor: null,
    ...overrides,
  }
}

let server
let browser
let origin

test.before(async () => {
  server = await preview({
    preview: { host: '127.0.0.1', port: 0, strictPort: true },
  })
  origin = `http://127.0.0.1:${server.httpServer.address().port}`
  browser = await chromium.launch({ headless: true, ...browserLaunchOptions() })
})

test.after(async () => {
  try {
    await browser?.close()
  } finally {
    await server?.close()
  }
})

async function withSession(capabilities, handler, exercise) {
  const context = await browser.newContext({
    colorScheme: 'light',
    reducedMotion: 'reduce',
    serviceWorkers: 'block',
  })
  try {
    await context.route('**/*', async (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin) return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      if (url.pathname === '/api/v1/session') {
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId,
            displayName: 'Fixture operator',
            role: 'operator',
            ownerAuthority: false,
            scope: 'general',
            capabilities,
            idleExpiresAt: '2099-01-01T01:00:00Z',
            absoluteExpiresAt: '2099-01-01T02:00:00Z',
          },
        })
      }
      const response = await handler(request, url)
      if (response) return route.fulfill(response)
      return route.fulfill({ status: 404 })
    })
    const page = await context.newPage()
    page.setDefaultTimeout(7_500)
    await exercise(page)
  } finally {
    await context.close()
  }
}

test(
  'operation retry all collects multi-page failed and expired targets and opens the new operation',
  { timeout: 60_000 },
  async () => {
    const sourceOperation = makeOperation(sourceOperationId, {
      nextCursor: 'unfiltered-page-2',
      failureGroups: [
        {
          platform: 'macos',
          outcome: 'prediction-unavailable-or-ambiguous',
          policyUnchanged: true,
          count: 2,
        },
      ],
    })
    const retriedOperation = makeOperation(retriedAllOperationId, {
      state: 'active',
      targetCounts: {
        queued: 3,
        offered: 0,
        acknowledged: 0,
        running: 0,
        succeeded: 0,
        failed: 0,
        cancelled: 0,
        expired: 0,
        targetAuthorityRevoked: 0,
      },
      targets: [
        makeTarget(devFailed1, 'queued', null),
        makeTarget(devFailed2, 'queued', null),
        makeTarget(devExpired1, 'queued', null),
      ],
    })
    const createRequests = []

    await withSession(
      ['operations.read', 'operations.create', 'fleet.read'],
      async (request, url) => {
        if (
          request.method() === 'GET' &&
          url.pathname === `/api/v1/operations/${sourceOperationId}`
        ) {
          const state = url.searchParams.get('state')
          const cursor = url.searchParams.get('cursor')
          if (state === 'failed' && cursor === null) {
            return {
              json: {
                operation: {
                  ...sourceOperation,
                  targets: [makeTarget(devFailed1, 'failed')],
                  nextCursor: 'failed-page-2',
                },
              },
            }
          }
          if (state === 'failed' && cursor === 'failed-page-2') {
            return {
              json: {
                operation: {
                  ...sourceOperation,
                  targets: [makeTarget(devFailed2, 'failed')],
                  nextCursor: null,
                },
              },
            }
          }
          if (state === 'expired' && cursor === null) {
            return {
              json: {
                operation: {
                  ...sourceOperation,
                  targets: [
                    makeTarget(devExpired1, 'expired'),
                    makeTarget(devCancelled, 'cancelled'),
                  ],
                  nextCursor: null,
                },
              },
            }
          }
          return { json: { operation: sourceOperation } }
        }
        if (
          request.method() === 'GET' &&
          url.pathname === `/api/v1/operations/${retriedAllOperationId}`
        ) {
          return { json: { operation: retriedOperation } }
        }
        if (
          request.method() === 'POST' &&
          url.pathname === '/api/v1/operations'
        ) {
          createRequests.push({
            body: request.postDataJSON(),
            idempotencyKey: request.headers()['idempotency-key'],
          })
          return { status: 201, json: { operation: retriedOperation } }
        }
        return undefined
      },
      async (page) => {
        await page.goto(`${origin}/activity/operations/${sourceOperationId}`)
        const retryAll = page.getByRole('button', {
          name: 'Retry failed and expired targets',
        })
        await expect(retryAll).toBeVisible()
        await retryAll.click()

        const dialog = page.getByRole('dialog', {
          name: 'Retry failed and expired targets',
        })
        await expect(dialog).toContainText('3 devices (2 failed, 1 expired)')
        await expect(dialog).toContainText('include-self-updating')
        await expect(dialog).toContainText('2 devices')
        await expect(dialog).toContainText(
          'Homebrew could not preview the change',
        )
        await expect(dialog).toContainText(
          'policy is unchanged since the last attempt',
        )
        await dialog
          .getByRole('button', { name: 'Retry operation', exact: true })
          .click()

        await expect(page).toHaveURL(
          `${origin}/activity/operations/${retriedAllOperationId}`,
        )
        await expect(
          page.getByText(
            `Operation recorded from retry of ${sourceOperationId}`,
          ),
        ).toBeVisible()
        assert.equal(createRequests.length, 1)
        assert.ok(createRequests[0].idempotencyKey)
        assert.deepEqual(createRequests[0].body, {
          schemaVersion: 1,
          operation: sourceCommand,
          targetEndpointIds: [devFailed1, devFailed2, devExpired1],
        })
      },
    )
  },
)

test(
  'single-target retry surfaces refusal and preserves idempotency key until success',
  { timeout: 60_000 },
  async () => {
    const sourceOperation = makeOperation(sourceOperationId)
    const retriedSingle = makeOperation(retriedOneOperationId, {
      state: 'active',
      targetCounts: {
        queued: 1,
        offered: 0,
        acknowledged: 0,
        running: 0,
        succeeded: 0,
        failed: 0,
        cancelled: 0,
        expired: 0,
        targetAuthorityRevoked: 0,
      },
      targets: [makeTarget(devFailed1, 'queued', null)],
    })
    const createRequests = []

    await withSession(
      ['operations.read', 'operations.create'],
      async (request, url) => {
        if (
          request.method() === 'GET' &&
          url.pathname === `/api/v1/operations/${sourceOperationId}`
        ) {
          return { json: { operation: sourceOperation } }
        }
        if (
          request.method() === 'GET' &&
          url.pathname === `/api/v1/operations/${retriedOneOperationId}`
        ) {
          return { json: { operation: retriedSingle } }
        }
        if (
          request.method() === 'POST' &&
          url.pathname === '/api/v1/operations'
        ) {
          createRequests.push({
            body: request.postDataJSON(),
            idempotencyKey: request.headers()['idempotency-key'],
          })
          if (createRequests.length === 1) {
            return {
              status: 409,
              json: {
                error: 'version-ceiling',
                cause: 'A version ceiling holds this package back.',
              },
            }
          }
          return { status: 201, json: { operation: retriedSingle } }
        }
        return undefined
      },
      async (page) => {
        await page.goto(`${origin}/activity/operations/${sourceOperationId}`)
        const table = page.getByRole('table', {
          name: 'Operation target outcomes',
        })
        await expect(table.getByRole('button', { name: 'Retry' })).toHaveCount(
          1,
        )
        await table.getByRole('button', { name: 'Retry' }).click()

        const dialog = page.getByRole('dialog', {
          name: 'Retry operation on device',
        })
        await expect(dialog).toContainText(devFailed1)
        await dialog
          .getByRole('button', { name: 'Retry operation', exact: true })
          .click()

        await expect(dialog.getByRole('alert')).toContainText(
          /version ceiling/i,
        )
        await dialog
          .getByRole('button', { name: 'Retry operation', exact: true })
          .click()

        await expect(page).toHaveURL(
          `${origin}/activity/operations/${retriedOneOperationId}`,
        )
        assert.equal(createRequests.length, 2)
        assert.equal(
          createRequests[0].idempotencyKey,
          createRequests[1].idempotencyKey,
        )
        assert.deepEqual(createRequests[0].body, {
          schemaVersion: 1,
          operation: sourceCommand,
          targetEndpointIds: [devFailed1],
        })
      },
    )
  },
)

test(
  'session without operations.create cannot retry operations or individual targets',
  { timeout: 60_000 },
  async () => {
    const sourceOperation = makeOperation(sourceOperationId)
    await withSession(
      ['operations.read'],
      async (request, url) => {
        if (
          request.method() === 'GET' &&
          url.pathname === `/api/v1/operations/${sourceOperationId}`
        ) {
          return { json: { operation: sourceOperation } }
        }
        return undefined
      },
      async (page) => {
        await page.goto(`${origin}/activity/operations/${sourceOperationId}`)
        await expect(
          page.getByRole('table', { name: 'Operation target outcomes' }),
        ).toBeVisible()
        await expect(page.getByRole('button', { name: /Retry/ })).toHaveCount(0)
      },
    )
  },
)
