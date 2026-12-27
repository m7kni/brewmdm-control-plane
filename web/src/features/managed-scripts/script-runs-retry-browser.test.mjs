import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const api = '/api/v1/scripts'
const deviceId = '22222222-2222-4222-8222-222222222222'
const scriptId = '11111111-1111-4111-8111-111111111111'
const createdAt = '2026-12-13T10:00:00Z'

function makeScript(overrides = {}) {
  const draft = {
    interpreter: 'zsh',
    executionContext: 'root',
    body: 'true',
    parameters: [],
    timeoutMilliseconds: 45_000,
    outputBytesPerStream: 16_384,
  }
  return {
    id: scriptId,
    name: 'Disk check',
    description: '',
    latestRevision: 3,
    interpreter: draft.interpreter,
    executionContext: draft.executionContext,
    createdAt,
    archivedAt: null,
    assignments: 1,
    runs: 2,
    failedRuns: 1,
    latestRevisionApproved: true,
    assignmentList: [
      {
        id: '33333333-3333-4333-8333-333333333333',
        groupId: '44444444-4444-4444-8444-444444444444',
        groupName: 'Test Macs',
        frequency: 'on-demand',
        intervalSeconds: null,
        retryCount: 0,
        assignedAt: createdAt,
      },
    ],
    revisions: [{ revision: 3, createdAt, ...draft }],
    agentUpdateNeeded: 0,
    waitingForRoom: 0,
    ...overrides,
  }
}

function makeRun(n, failed) {
  return {
    runId: `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`,
    deviceId,
    deviceName: 'Fixture Mac',
    scriptId,
    scriptName: 'Disk check',
    scriptRevision: 1,
    trigger: 'run-now',
    runAs: 'root',
    startedAt: '2026-12-13T09:59:59Z',
    endedAt: '2026-12-13T09:59:59.500Z',
    durationMilliseconds: 500,
    outcome: 'exited',
    exitCode: failed ? 1 : 0,
    signal: null,
    refusalReason: null,
    failed,
    mayStillBeRunning: false,
    stdout: null,
    stderr: null,
    receivedAt: createdAt,
  }
}

test(
  'device script runs allow scripts.run to rerun a failed run at the current approved revision, show refusals, and link to the script',
  { timeout: 60_000 },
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
    const page = await browser.newPage()
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    const runPosts = []
    let runReads = 0
    await page.route(`${origin}/api/v1/**`, async (route) => {
      const request = route.request()
      const { pathname } = new URL(request.url())
      if (
        request.method() === 'POST' &&
        pathname === `${api}/${scriptId}/runs`
      ) {
        runPosts.push(request.postDataJSON())
        if (runPosts.length === 1) {
          return route.fulfill({
            status: 409,
            json: { cause: 'This Mac cannot accept another run right now.' },
          })
        }
        return route.fulfill({
          status: 201,
          json: {
            requests: [
              {
                id: '66666666-6666-4666-8666-666666666666',
                deviceId,
                scriptRevision: 3,
                expiresAt: '2026-12-14T10:00:00Z',
                agentUpdateNeeded: false,
              },
            ],
          },
        })
      }
      if (request.method() !== 'GET') return route.fulfill({ status: 405 })
      if (pathname === `/api/v1/devices/${deviceId}/script-runs`) {
        runReads += 1
        return route.fulfill({
          json: {
            items: [makeRun(1, true), makeRun(2, false)],
            waitingForUser: [],
          },
        })
      }
      if (pathname === `${api}/${scriptId}`) {
        return route.fulfill({ json: makeScript() })
      }
      return route.fulfill({ status: 404 })
    })

    await page.goto(
      `${origin}/test/fixtures/script-runs.fixture.html?kind=device&role=operator`,
    )
    const table = page.getByRole('table', { name: 'Managed scripts' })
    await expect(table.getByRole('button', { name: 'Run again' })).toHaveCount(
      1,
    )
    await table.getByRole('button', { name: 'Run again' }).click()

    const dialog = page.getByRole('dialog', {
      name: 'Run "Disk check" (r3) on Fixture Mac?',
    })
    await expect(dialog).toBeVisible()
    await expect(dialog).toContainText('Script (r3)')
    await expect(dialog).toContainText(
      'The failed run used r1; this queues the current revision r3.',
    )

    await dialog.getByRole('button', { name: 'Run now' }).click()
    await expect(dialog.getByRole('alert')).toContainText(
      'This Mac cannot accept another run right now.',
    )

    await dialog.getByRole('button', { name: 'Run now' }).click()
    await expect(dialog).toBeHidden()
    await expect(
      page.getByRole('link', { name: 'Open Disk check' }),
    ).toHaveAttribute('href', `/library/scripts/${scriptId}`)
    assert.deepEqual(runPosts, [
      { deviceIds: [deviceId], approvedRevision: 3 },
      { deviceIds: [deviceId], approvedRevision: 3 },
    ])
    assert.equal(runReads, 2)
  },
)

test(
  'script detail runs rerun failed runs without extra script reads and gate unapproved or unauthorised sessions',
  { timeout: 60_000 },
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
    const page = await browser.newPage()
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    const runPosts = []
    let approved = true

    await page.route(`${origin}/api/v1/**`, async (route) => {
      const request = route.request()
      const { pathname } = new URL(request.url())
      if (
        request.method() === 'POST' &&
        pathname === `${api}/${scriptId}/runs`
      ) {
        runPosts.push(request.postDataJSON())
        return route.fulfill({
          status: 201,
          json: {
            requests: [
              {
                id: '77777777-7777-4777-8777-777777777777',
                deviceId,
                scriptRevision: 3,
                expiresAt: '2026-12-14T10:00:00Z',
                agentUpdateNeeded: false,
              },
            ],
          },
        })
      }
      if (request.method() !== 'GET') return route.fulfill({ status: 405 })
      if (pathname === `${api}/${scriptId}`) {
        return route.fulfill({
          json: makeScript({ latestRevisionApproved: approved }),
        })
      }
      if (pathname === `${api}/${scriptId}/runs`) {
        return route.fulfill({
          json: { items: [makeRun(1, true)], waitingForUser: [] },
        })
      }
      if (pathname === `/api/v1/devices/${deviceId}/script-runs`) {
        return route.fulfill({
          json: { items: [makeRun(1, true)], waitingForUser: [] },
        })
      }
      if (pathname === '/api/v1/device-groups') {
        return route.fulfill({ json: { items: [], nextCursor: null } })
      }
      return route.fulfill({ status: 404 })
    })

    await page.goto(
      `${origin}/test/fixtures/script-timeout.fixture.html?role=operator&entry=${encodeURIComponent(`/library/scripts/${scriptId}`)}`,
    )
    const table = page.getByRole('table', { name: 'Script runs' })
    await table.getByRole('button', { name: 'Run again' }).click()
    const dialog = page.getByRole('dialog', {
      name: 'Run "Disk check" (r3) on Fixture Mac?',
    })
    await dialog.getByRole('button', { name: 'Run now' }).click()
    await expect(dialog).toBeHidden()
    await expect(
      page.getByRole('link', { name: 'Open Fixture Mac' }),
    ).toHaveAttribute('href', `/devices/${deviceId}`)
    assert.deepEqual(runPosts, [{ deviceIds: [deviceId], approvedRevision: 3 }])

    approved = false
    await page.goto(
      `${origin}/test/fixtures/script-runs.fixture.html?kind=device&role=operator`,
    )
    await page
      .getByRole('table', { name: 'Managed scripts' })
      .getByRole('button', { name: 'Run again' })
      .click()
    const refusalDialog = page.getByRole('dialog', {
      name: 'Run "Disk check" (r3) on Fixture Mac?',
    })
    await expect(refusalDialog.getByRole('alert')).toContainText(
      'Revision r3 is not approved, so you cannot run it yet.',
    )
    await expect(
      refusalDialog.getByRole('button', { name: 'Run now' }),
    ).toBeDisabled()
    await refusalDialog.getByRole('button', { name: 'Cancel' }).click()

    await page.goto(
      `${origin}/test/fixtures/script-runs.fixture.html?kind=device&role=auditor`,
    )
    await expect(
      page.getByRole('button', { name: 'View output' }),
    ).toBeVisible()
    await expect(page.getByRole('button', { name: 'Run again' })).toHaveCount(0)
  },
)
