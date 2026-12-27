import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import { ownerReadResponseFixtures } from '../../../e2e/fixtures/owner-device-fixture.ts'

const scriptId = '11111111-1111-4111-8111-111111111111'
const deviceId = '22222222-2222-4222-8222-222222222222'
const groupId = '33333333-3333-4333-8333-333333333333'
const requestId = '44444444-4444-4444-8444-444444444444'
const createdAt = '2026-12-13T10:00:00Z'

test(
  'script detail schedules future one-off runs, cancels pending runs with confirmation, and saves readable recurring units',
  { timeout: 120_000 },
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
    await page.addInitScript(() => {
      document.cookie =
        '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict'
    })

    let current = {
      id: scriptId,
      name: 'Scheduled maintenance',
      description: 'Fixture script for scheduling and readable units',
      latestRevision: 1,
      interpreter: 'zsh',
      executionContext: 'root',
      createdAt,
      archivedAt: null,
      assignments: 1,
      runs: 0,
      failedRuns: 0,
      latestRevisionApproved: true,
      agentUpdateNeeded: 0,
      waitingForRoom: 0,
      revisions: [
        {
          revision: 1,
          createdAt,
          interpreter: 'zsh',
          executionContext: 'root',
          body: 'echo ok',
          parameters: [],
          timeoutMilliseconds: 60_000,
          outputBytesPerStream: 4096,
        },
      ],
      assignmentList: [
        {
          id: '55555555-5555-4555-8555-555555555555',
          groupId,
          groupName: 'Office Macs',
          frequency: 'recurring',
          intervalSeconds: 3600,
          retryCount: 1,
          assignedAt: createdAt,
        },
      ],
      previousAssignments: [],
    }
    let scheduled = []
    const runPosts = []
    const cancelPosts = []
    const assignmentPuts = []

    await page.route(`${origin}/api/v1/**`, async (route) => {
      const request = route.request()
      const { pathname } = new URL(request.url())
      if (
        request.method() === 'POST' &&
        pathname === `/api/v1/scripts/${scriptId}/runs`
      ) {
        const body = request.postDataJSON()
        runPosts.push(body)
        const startsAt = body.startsAt ?? null
        const expiresAt = startsAt
          ? new Date(Date.parse(startsAt) + 86_400_000).toISOString()
          : '2099-01-02T10:00:00Z'
        if (startsAt !== null) {
          scheduled = [
            {
              id: requestId,
              deviceId,
              deviceName: 'Studio Mac',
              scriptId,
              scriptName: current.name,
              scriptRevision: 1,
              requestedAt: createdAt,
              startsAt,
              expiresAt,
            },
          ]
        }
        return route.fulfill({
          status: 201,
          json: {
            requests: [
              {
                id: requestId,
                deviceId,
                scriptRevision: 1,
                startsAt,
                expiresAt,
                agentUpdateNeeded: false,
              },
            ],
          },
        })
      }
      if (
        request.method() === 'POST' &&
        pathname ===
          `/api/v1/scripts/${scriptId}/scheduled-runs/${requestId}/cancel`
      ) {
        cancelPosts.push(request.postDataJSON())
        scheduled = []
        return route.fulfill({ status: 204 })
      }
      if (
        request.method() === 'PUT' &&
        pathname === `/api/v1/scripts/${scriptId}/assignments`
      ) {
        const body = request.postDataJSON()
        assignmentPuts.push(body)
        current = {
          ...current,
          assignmentList: body.assignments.map((item, idx) => ({
            id: `66666666-6666-4666-8666-00000000000${idx}`,
            groupId: item.groupId,
            groupName: 'Office Macs',
            frequency: item.frequency,
            intervalSeconds:
              item.frequency === 'recurring' ? item.intervalSeconds : null,
            retryCount: item.retryCount,
            assignedAt: createdAt,
          })),
        }
        return route.fulfill({ json: { assignments: current.assignmentList } })
      }
      if (request.method() !== 'GET') return route.fulfill({ status: 405 })
      if (pathname === `/api/v1/scripts/${scriptId}`)
        return route.fulfill({ json: current })
      if (pathname === `/api/v1/scripts/${scriptId}/scheduled-runs`)
        return route.fulfill({ json: { items: scheduled } })
      if (pathname === `/api/v1/scripts/${scriptId}/runs`)
        return route.fulfill({
          json: { items: [], waitingForUser: [], closedRequests: [] },
        })
      if (pathname === '/api/v1/device-groups')
        return route.fulfill({
          json: {
            items: [
              {
                id: groupId,
                ownership: null,
                name: 'Office Macs',
                description: null,
                kind: 'static',
                currentRevision: 1,
                memberCount: 1,
                endpointCount: 1,
                createdAt,
                updatedAt: createdAt,
              },
            ],
            nextCursor: null,
          },
        })
      if (pathname === `/api/v1/device-groups/${groupId}/rule`)
        return route.fulfill({ status: 404, json: {} })
      if (pathname === '/api/v1/devices') {
        const base = structuredClone(ownerReadResponseFixtures.listDevices)
        const sample = base.items[0]
        return route.fulfill({
          json: {
            ...base,
            items: [{ ...sample, id: deviceId, name: 'Studio Mac' }],
            nextCursor: null,
          },
        })
      }
      return route.fulfill({ status: 404 })
    })

    await page.goto(
      `${origin}/test/fixtures/script-timeout.fixture.html?role=admin&entry=${encodeURIComponent(`/library/scripts/${scriptId}`)}`,
    )

    // Readable recurring interval is displayed and editable in minutes.
    await expect(page.getByText('Every 1 hour')).toBeVisible()
    await page.getByRole('button', { name: 'Review assignments' }).click()
    await expect(page.locator('#assign-interval-0')).toHaveValue('1')
    await expect(page.locator('#assign-unit-0')).toHaveValue('hours')
    await page.locator('#assign-unit-0').selectOption('minutes')
    await page.locator('#assign-interval-0').fill('15')
    await page.getByRole('button', { name: 'Approve revision 1' }).click()
    await expect(page.getByText('Every 15 minutes')).toBeVisible()
    assert.equal(assignmentPuts.length, 1)
    assert.equal(assignmentPuts[0].assignments[0].intervalSeconds, 900)

    // Open Run now dialog, switch to Schedule for later, reject past time, then schedule future run.
    await page.getByRole('button', { name: 'Run now', exact: true }).click()
    const runDialog = page.getByRole('dialog')
    await runDialog.getByLabel('When to run').selectOption('scheduled')
    await runDialog.getByRole('checkbox', { name: /Studio Mac/u }).check()
    await runDialog
      .getByLabel('Start time (viewer local time)')
      .fill('2020-01-01T10:00')
    await runDialog.getByRole('button', { name: 'Schedule run (1)' }).click()
    await expect(runDialog.getByRole('alert')).toContainText(
      'Start time must be in the future.',
    )
    assert.equal(runPosts.length, 0)

    await runDialog
      .getByLabel('Start time (viewer local time)')
      .fill('2099-01-01T10:00')
    await runDialog.getByRole('button', { name: 'Schedule run (1)' }).click()
    await expect(runDialog).toBeHidden()
    assert.equal(runPosts.length, 1)
    assert.deepEqual(runPosts[0].deviceIds, [deviceId])
    assert.equal(runPosts[0].approvedRevision, 1)
    assert.match(runPosts[0].startsAt, /^2099-01-01T\d{2}:\d{2}:00\.000Z$/u)

    // Pending scheduled runs table shows the run and cancels it after confirmation.
    const pendingTable = page.getByRole('table', {
      name: 'Pending scheduled runs',
    })
    await expect(
      pendingTable.getByRole('link', { name: 'Studio Mac' }),
    ).toBeVisible()
    await pendingTable.getByRole('button', { name: 'Cancel' }).click()
    const confirmDialog = page.getByRole('dialog', {
      name: 'Cancel scheduled run on Studio Mac?',
    })
    await expect(confirmDialog).toBeVisible()
    await confirmDialog
      .getByRole('button', { name: 'Cancel scheduled run', exact: true })
      .click()
    await expect(confirmDialog).toBeHidden()
    assert.deepEqual(cancelPosts, [{}])
    await expect(
      page.getByText(
        /No one-off runs are currently scheduled for this script\./u,
      ),
    ).toBeVisible()
  },
)

test(
  'RunScriptNowDialog validates and submits a future start time',
  { timeout: 120_000 },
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
    await page.route(`${origin}/api/v1/**`, async (route) => {
      const request = route.request()
      const { pathname } = new URL(request.url())
      if (
        request.method() === 'POST' &&
        pathname === `/api/v1/scripts/${scriptId}/runs`
      ) {
        const body = request.postDataJSON()
        runPosts.push(body)
        return route.fulfill({
          status: 201,
          json: {
            requests: [
              {
                id: requestId,
                deviceId,
                scriptRevision: 1,
                startsAt: body.startsAt,
                expiresAt: '2099-01-02T10:00:00Z',
                agentUpdateNeeded: false,
              },
            ],
          },
        })
      }
      if (request.method() !== 'GET') return route.fulfill({ status: 405 })
      if (pathname === `/api/v1/devices/${deviceId}/script-runs`) {
        return route.fulfill({
          json: {
            items: [
              {
                runId: '77777777-7777-4777-8777-777777777777',
                deviceId,
                deviceName: 'Fixture Mac',
                scriptId,
                scriptName: 'Disk check',
                scriptRevision: 1,
                trigger: 'assignment',
                runAs: 'root',
                startedAt: createdAt,
                endedAt: createdAt,
                durationMilliseconds: 250,
                outcome: 'exited',
                exitCode: 1,
                signal: null,
                refusalReason: null,
                failed: true,
                mayStillBeRunning: false,
                stdout: null,
                stderr: null,
                receivedAt: createdAt,
              },
            ],
            waitingForUser: [],
          },
        })
      }
      if (pathname === `/api/v1/scripts/${scriptId}`) {
        return route.fulfill({
          json: {
            id: scriptId,
            name: 'Disk check',
            description: '',
            latestRevision: 1,
            interpreter: 'zsh',
            executionContext: 'root',
            createdAt,
            archivedAt: null,
            assignments: 1,
            runs: 1,
            failedRuns: 1,
            latestRevisionApproved: true,
            revisions: [],
            assignmentList: [],
            agentUpdateNeeded: 0,
            waitingForRoom: 0,
          },
        })
      }
      return route.fulfill({ status: 404 })
    })

    await page.goto(
      `${origin}/test/fixtures/script-runs.fixture.html?kind=device&role=operator`,
    )
    const table = page.getByRole('table', { name: 'Managed scripts' })
    await table.getByRole('button', { name: 'Run again' }).click()
    const dialog = page.getByRole('dialog', {
      name: 'Run "Disk check" (r1) on Fixture Mac?',
    })
    await dialog.getByLabel('When to run').selectOption('scheduled')
    await dialog
      .getByLabel('Start time (viewer local time)')
      .fill('2099-06-01T12:00')
    await dialog.getByRole('button', { name: 'Schedule run' }).click()
    await expect(dialog).toBeHidden()
    assert.equal(runPosts.length, 1)
    assert.match(runPosts[0].startsAt, /^2099-06-01T\d{2}:\d{2}:00\.000Z$/u)
  },
)
