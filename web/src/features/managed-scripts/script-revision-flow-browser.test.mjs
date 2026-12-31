import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const scriptId = '11111111-1111-4111-8111-111111111111'
const pilotGroupId = '22222222-2222-4222-8222-222222222222'
const canaryGroupId = '33333333-3333-4333-8333-333333333333'
const createdAt = '2026-12-13T10:00:00Z'

function makeGroup(id, name) {
  return {
    id,
    ownership: null,
    name,
    description: null,
    kind: 'static',
    currentRevision: 1,
    memberCount: 1,
    endpointCount: 1,
    createdAt,
    updatedAt: createdAt,
  }
}

test(
  'New revision warns with affected group names, prefills ended assignments across reload without saving, and compares revisions',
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
    await page.addInitScript((fixtureOrigin) => {
      if (location.origin === fixtureOrigin) {
        document.cookie =
          '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict'
      }
    }, origin)

    const groups = [
      makeGroup(pilotGroupId, 'Pilot Macs'),
      makeGroup(canaryGroupId, 'Canary Macs'),
    ]
    const initialAssignments = [
      {
        id: '44444444-4444-4444-8444-444444444444',
        groupId: pilotGroupId,
        groupName: 'Pilot Macs',
        frequency: 'recurring',
        intervalSeconds: 3600,
        retryCount: 2,
        assignedAt: createdAt,
      },
      {
        id: '55555555-5555-4555-8555-555555555555',
        groupId: canaryGroupId,
        groupName: 'Canary Macs',
        frequency: 'once',
        intervalSeconds: null,
        retryCount: 1,
        assignedAt: createdAt,
      },
    ]

    const r1 = {
      revision: 1,
      createdAt,
      interpreter: 'zsh',
      executionContext: 'root',
      body: 'echo step 1\necho step 2',
      parameters: [{ name: 'PARAM_CERT_PATH', value: '/tmp/fixture.pem' }],
      timeoutMilliseconds: 30_000,
      outputBytesPerStream: 4096,
    }

    let current = {
      id: scriptId,
      name: 'Revision check',
      description: '',
      latestRevision: 1,
      interpreter: r1.interpreter,
      executionContext: r1.executionContext,
      createdAt,
      archivedAt: null,
      assignments: 0,
      runs: 0,
      failedRuns: 0,
      latestRevisionApproved: false,
      assignmentList: [],
      previousAssignments: [],
      revisions: [r1],
      agentUpdateNeeded: 0,
      waitingForRoom: 0,
    }

    const assignmentWrites = []
    await page.route(`${origin}/api/v1/**`, async (route) => {
      const request = route.request()
      const { pathname } = new URL(request.url())
      if (
        request.method() === 'POST' &&
        pathname === `/api/v1/scripts/${scriptId}/revisions`
      ) {
        const draft = request.postDataJSON()
        const nextRevision = {
          ...draft,
          revision: current.latestRevision + 1,
          createdAt: '2026-12-14T10:00:00Z',
        }
        const ended = current.assignmentList
        current = {
          ...current,
          latestRevision: nextRevision.revision,
          interpreter: nextRevision.interpreter,
          executionContext: nextRevision.executionContext,
          assignments: 0,
          latestRevisionApproved: false,
          assignmentList: [],
          previousAssignments:
            ended.length > 0 ? ended : current.previousAssignments,
          revisions: [nextRevision, ...current.revisions],
        }
        return route.fulfill({ status: 201, json: current })
      }
      if (
        request.method() === 'PUT' &&
        pathname === `/api/v1/scripts/${scriptId}/assignments`
      ) {
        const body = request.postDataJSON()
        assignmentWrites.push(body)
        const saved = body.assignments.map((item, idx) => ({
          id: `66666666-6666-4666-8666-00000000000${idx + 1}`,
          groupId: item.groupId,
          groupName:
            groups.find((group) => group.id === item.groupId)?.name ??
            item.groupId,
          frequency: item.frequency,
          intervalSeconds:
            item.frequency === 'recurring' ? item.intervalSeconds : null,
          retryCount: item.retryCount,
          assignedAt: '2026-12-14T10:05:00Z',
        }))
        current = {
          ...current,
          assignments: saved.length,
          latestRevisionApproved: saved.length > 0,
          assignmentList: saved,
          previousAssignments: [],
        }
        return route.fulfill({ json: { assignments: saved } })
      }
      if (request.method() !== 'GET') return route.fulfill({ status: 405 })
      if (pathname === `/api/v1/scripts/${scriptId}`) {
        return route.fulfill({ json: current })
      }
      if (pathname === `/api/v1/scripts/${scriptId}/runs`) {
        return route.fulfill({ json: { items: [], waitingForUser: [] } })
      }
      if (pathname === `/api/v1/scripts/${scriptId}/scheduled-runs`) {
        return route.fulfill({ json: { items: [] } })
      }
      if (pathname === '/api/v1/device-groups') {
        return route.fulfill({ json: { items: groups, nextCursor: null } })
      }
      if (
        pathname === `/api/v1/device-groups/${pilotGroupId}/rule` ||
        pathname === `/api/v1/device-groups/${canaryGroupId}/rule`
      ) {
        return route.fulfill({ status: 404, json: {} })
      }
      return route.fulfill({ status: 404 })
    })

    const detailURL = `${origin}/test/fixtures/script-timeout.fixture.html?role=admin&entry=${encodeURIComponent(`/library/scripts/${scriptId}`)}`
    await page.goto(detailURL)
    const sections = page.getByRole('navigation', { name: 'Script sections' })
    for (const [label, id] of [
      ['Assigned groups', 'script-assignments'],
      ['Revisions', 'script-revisions'],
      ['Scheduled work', 'script-schedules'],
      ['Run history', 'script-runs'],
    ]) {
      await sections.getByRole('link', { name: label }).click()
      await expect(page.locator('#' + id)).toBeFocused()
    }

    await expect(
      page.getByText('PARAM_CERT_PATH', { exact: true }),
    ).toBeVisible()
    await expect(
      page
        .getByRole('alert')
        .filter({ hasText: 'Macs do not receive this revision' }),
      'A stored revision with server-accepted PARAM_CERT_PATH has no delivery warning',
    ).toHaveCount(0)

    // AC1: with no live assignments, the publish dialog explicitly says there are none.
    await page
      .getByRole('button', { name: 'New revision', exact: true })
      .click()
    const emptyDialog = page.getByRole('dialog', {
      name: 'New revision for Revision check',
    })
    await expect(emptyDialog).toContainText(
      'No live group assignments will end on publish.',
    )
    await emptyDialog.getByRole('button', { name: 'Cancel' }).click()

    // Simulate live assignments on r1, reload, and verify publish blast radius names each group.
    current = {
      ...current,
      assignments: initialAssignments.length,
      latestRevisionApproved: true,
      assignmentList: initialAssignments,
    }
    await page.goto(detailURL)
    await page
      .getByRole('button', { name: 'New revision', exact: true })
      .click()
    const dialog = page.getByRole('dialog', {
      name: 'New revision for Revision check',
    })
    await expect(dialog).toContainText('Pilot Macs')
    await expect(dialog).toContainText('Canary Macs')
    await expect(dialog).toContainText('Every 1 hour')

    await dialog.getByLabel('Interpreter').selectOption('bash')
    await dialog
      .getByRole('spinbutton', { name: 'Time-out (seconds)' })
      .fill('90')
    await dialog
      .getByRole('textbox', { name: 'Script body' })
      .fill('echo step 1\necho step 2 changed')
    await dialog.getByRole('button', { name: 'Publish revision' }).click()
    await expect(dialog).toBeHidden()

    // AC4: r2 starts with zero live assignments and no approval.
    await expect(
      page.getByText(/No Mac runs this revision until you approve it\./u),
    ).toBeVisible()
    await expect(
      page.getByRole('button', { name: 'Load previous assignments' }),
    ).toBeVisible()

    // AC2: reload the page and prefill without saving/approving until explicit save.
    await page.reload()
    await expect(
      page.getByText(/No Mac runs this revision until you approve it\./u),
    ).toBeVisible()
    await page
      .getByRole('button', { name: 'Load previous assignments' })
      .click()

    await expect(page.locator('#assign-group-0')).toHaveValue(pilotGroupId)
    await expect(page.locator('#assign-freq-0')).toHaveValue('recurring')
    await expect(page.locator('#assign-interval-0')).toHaveValue('1')
    await expect(page.locator('#assign-unit-0')).toHaveValue('hours')
    await expect(page.locator('#assign-retry-0')).toHaveValue('2')
    await expect(page.locator('#assign-group-1')).toHaveValue(canaryGroupId)
    await expect(page.locator('#assign-freq-1')).toHaveValue('once')
    await expect(page.locator('#assign-retry-1')).toHaveValue('1')
    assert.equal(assignmentWrites.length, 0)

    await page.getByRole('button', { name: 'Cancel', exact: true }).click()
    assert.equal(assignmentWrites.length, 0)

    // Prefill again and save explicitly.
    await page
      .getByRole('button', { name: 'Load previous assignments' })
      .click()
    await page
      .getByRole('button', { name: 'Approve revision 2', exact: true })
      .click()
    await expect(page.getByText('Saved 2 group assignments.')).toBeVisible()
    assert.deepEqual(assignmentWrites, [
      {
        assignments: [
          {
            groupId: pilotGroupId,
            approvedRevision: 2,
            frequency: 'recurring',
            intervalSeconds: 3600,
            retryCount: 2,
          },
          {
            groupId: canaryGroupId,
            approvedRevision: 2,
            frequency: 'once',
            intervalSeconds: 0,
            retryCount: 1,
          },
        ],
      },
    ])

    // AC3: compare revision 2 with revision 1, showing changed settings and lines.
    await page.getByRole('button', { name: 'Compare with r1' }).click()
    const settingsDiff = page.getByRole('table', {
      name: 'Changed settings from r1 to r2',
    })
    await expect(
      settingsDiff.getByRole('cell', { name: 'Interpreter' }),
    ).toBeVisible()
    await expect(
      settingsDiff.getByRole('cell', { name: '1 m 30 s' }),
    ).toBeVisible()
    await expect(page.getByText('- echo step 2')).toBeVisible()
    await expect(page.getByText('+ echo step 2 changed')).toBeVisible()
    await page.getByRole('button', { name: 'Show full revision' }).click()
    await expect(page.getByText('Compare with r1')).toBeVisible()
  },
)
