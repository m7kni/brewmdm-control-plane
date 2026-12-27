import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const groupId = '11111111-1111-4111-8111-111111111111'
const policyId = '22222222-2222-4222-8222-222222222222'
const scriptId = '33333333-3333-4333-8333-333333333333'
const approvalId = '44444444-4444-4444-8444-444444444444'
const createdAt = '2026-12-26T10:00:00Z'

const limits = {
  nameMaxChars: 80,
  maxChecks: 64,
  maxGroups: 64,
  maxPolicies: 200,
  osVersionMaxChars: 32,
  maxGraceDays: 365,
  maxRestrictedBundleIds: 32,
  bundleIdMaxChars: 255,
}

const platforms = [
  {
    platform: 'macos',
    checks: [
      { id: 'firewall', fact: 'firewall-enabled', collected: true },
      { id: 'storage-encryption', fact: 'filevault-enabled', collected: true },
    ],
  },
  {
    platform: 'ios',
    checks: [
      { id: 'passcode-present', fact: 'passcode-present', collected: true },
    ],
  },
]

test(
  'check policies attach approved macOS remediation script, hide it on non-macOS, show exhaustion, and clear on edit unless re-selected',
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

    let policies = []
    const createBodies = []
    const reviseBodies = []

    await page.route(`${origin}/api/v1/**`, async (route) => {
      const request = route.request()
      const { pathname } = new URL(request.url())
      if (
        request.method() === 'GET' &&
        pathname === '/api/v1/posture/check-policies'
      ) {
        return route.fulfill({
          json: { schemaVersion: 1, platforms, policies, limits },
        })
      }
      if (
        request.method() === 'POST' &&
        pathname === '/api/v1/posture/check-policies'
      ) {
        const body = request.postDataJSON()
        createBodies.push(body)
        const created = {
          id: policyId,
          name: body.name,
          platform: body.platform,
          revision: 1,
          ruleIds: body.ruleIds,
          graceDays: body.graceDays,
          notifyUserDuringGrace: body.notifyUserDuringGrace,
          groups: body.groupIds.map((id) => ({ id, memberCount: 3 })),
          retired: false,
          createdAt,
          updatedAt: createdAt,
          ...(body.remediationScript === undefined
            ? {}
            : {
                remediationScript: body.remediationScript,
                remediationSummary: { openEpisodes: 1, exhaustedEpisodes: 1 },
              }),
        }
        policies = [created]
        return route.fulfill({ json: { schemaVersion: 1, policy: created } })
      }
      if (
        request.method() === 'POST' &&
        pathname === `/api/v1/posture/check-policies/${policyId}/revise`
      ) {
        const body = request.postDataJSON()
        reviseBodies.push(body)
        const updated = {
          ...policies[0],
          name: body.name,
          revision: body.expectedRevision + 1,
          ruleIds: body.ruleIds,
          graceDays: body.graceDays,
          notifyUserDuringGrace: body.notifyUserDuringGrace,
          groups: body.groupIds.map((id) => ({ id, memberCount: 3 })),
          remediationScript: body.remediationScript,
          remediationSummary:
            body.remediationScript === undefined
              ? undefined
              : { openEpisodes: 0, exhaustedEpisodes: 0 },
        }
        policies = [updated]
        return route.fulfill({ json: { schemaVersion: 1, policy: updated } })
      }
      if (request.method() === 'GET' && pathname === '/api/v1/scripts') {
        return route.fulfill({
          json: {
            items: [
              {
                id: scriptId,
                name: 'Enable macOS firewall',
                description: 'Turns on the firewall',
                latestRevision: 2,
                interpreter: 'zsh',
                executionContext: 'root',
                createdAt,
                archivedAt: null,
                assignments: 1,
                runs: 0,
                failedRuns: 0,
                latestRevisionApproved: true,
              },
            ],
          },
        })
      }
      if (
        request.method() === 'GET' &&
        pathname === `/api/v1/scripts/${scriptId}`
      ) {
        return route.fulfill({
          json: {
            id: scriptId,
            name: 'Enable macOS firewall',
            description: 'Turns on the firewall',
            latestRevision: 2,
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
            revisions: [],
            assignmentList: [
              {
                id: approvalId,
                groupId,
                groupName: 'Office Macs',
                frequency: 'on-demand',
                intervalSeconds: null,
                retryCount: 0,
                assignedAt: createdAt,
              },
            ],
            previousAssignments: [],
          },
        })
      }
      if (request.method() === 'GET' && pathname === '/api/v1/device-groups') {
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
                memberCount: 3,
                endpointCount: 3,
                createdAt,
                updatedAt: createdAt,
              },
            ],
            nextCursor: null,
          },
        })
      }
      return route.fulfill({ status: 404, json: {} })
    })

    await page.goto(
      `${origin}/test/fixtures/check-policy-remediation.fixture.html?role=admin`,
    )

    // 1. Open Create dialog: switching to iOS hides the remediation script picker.
    await page.getByRole('button', { name: 'New check policy' }).click()
    const dialog = page.getByRole('dialog')
    await expect(dialog.getByLabel('Approved remediation script')).toBeVisible()
    await dialog.getByLabel('Platform').selectOption('ios')
    await expect(dialog.getByLabel('Approved remediation script')).toHaveCount(
      0,
    )

    // 2. Switch back to macOS, choose firewall + grace 2 + approved script + retry cap 0.
    await dialog.getByLabel('Platform').selectOption('macos')
    await dialog.getByLabel('Name').fill('Mac firewall baseline')
    await dialog.getByRole('checkbox', { name: /Firewall/u }).check()
    await dialog.getByLabel('Grace period (days)').fill('2')
    await expect(
      dialog.getByText(/Waits until the rule grace period ends/u),
    ).toBeVisible()
    await dialog
      .getByLabel('Approved remediation script')
      .selectOption(scriptId)
    await expect(dialog.getByLabel('Pinned approval assignment')).toHaveValue(
      approvalId,
    )
    await dialog.getByLabel('Retry cap (0-5)').fill('0')
    await dialog.getByRole('button', { name: 'Create policy' }).click()
    await expect(dialog).toBeHidden()

    assert.equal(createBodies.length, 1)
    assert.deepEqual(createBodies[0].remediationScript, {
      scriptId,
      scriptRevision: 2,
      approvalAssignmentId: approvalId,
      retryCap: 0,
    })

    // 3. Policy list shows remediation script and retry exhaustion badge.
    await expect(
      page.getByText(/Enable macOS firewall \(rev 2, retry cap 0\)/u),
    ).toBeVisible()
    await expect(page.getByText('1 retries exhausted')).toBeVisible()

    // 4. Editing clears remediation unless explicitly re-selected and shows withdrawal notice.
    await page.getByRole('button', { name: 'Edit' }).click()
    const editDialog = page.getByRole('dialog')
    await expect(
      editDialog.getByText(/Saving a new revision withdraws the current/u),
    ).toBeVisible()
    await expect(
      editDialog.getByLabel('Approved remediation script'),
    ).toHaveValue('')
    await editDialog.getByRole('button', { name: 'Save revision' }).click()
    await expect(editDialog).toBeHidden()
    assert.equal(reviseBodies.length, 1)
    assert.equal(reviseBodies[0].remediationScript, undefined)
    await expect(page.getByText('None', { exact: true })).toBeVisible()

    // 5. Re-editing and explicitly re-selecting re-attaches remediation with retry cap 2.
    await page.getByRole('button', { name: 'Edit' }).click()
    const reselectDialog = page.getByRole('dialog')
    await reselectDialog
      .getByLabel('Approved remediation script')
      .selectOption(scriptId)
    await expect(
      reselectDialog.getByLabel('Pinned approval assignment'),
    ).toHaveValue(approvalId)
    await reselectDialog.getByLabel('Retry cap (0-5)').fill('2')
    await reselectDialog.getByRole('button', { name: 'Save revision' }).click()
    await expect(reselectDialog).toBeHidden()
    assert.equal(reviseBodies.length, 2)
    assert.deepEqual(reviseBodies[1].remediationScript, {
      scriptId,
      scriptRevision: 2,
      approvalAssignmentId: approvalId,
      retryCap: 2,
    })
  },
)

test(
  'discarding stale remediation script approval responses preserves latest script assignments, loading state, and error state',
  { timeout: 120_000 },
  async (t) => {
    const scriptA = scriptId
    const scriptB = '55555555-5555-4555-8555-555555555555'
    const approvalA = approvalId
    const approvalB = '66666666-6666-4666-8666-666666666666'
    const groupB = '77777777-7777-4777-8777-777777777777'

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

    const pendingRequests = []
    const createBodies = []

    await page.route(`${origin}/api/v1/**`, async (route) => {
      const request = route.request()
      const { pathname } = new URL(request.url())
      if (
        request.method() === 'GET' &&
        pathname === '/api/v1/posture/check-policies'
      ) {
        return route.fulfill({
          json: { schemaVersion: 1, platforms, policies: [], limits },
        })
      }
      if (
        request.method() === 'POST' &&
        pathname === '/api/v1/posture/check-policies'
      ) {
        const body = request.postDataJSON()
        createBodies.push(body)
        return route.fulfill({
          json: {
            schemaVersion: 1,
            policy: {
              id: policyId,
              name: body.name,
              platform: body.platform,
              revision: 1,
              ruleIds: body.ruleIds,
              graceDays: body.graceDays,
              notifyUserDuringGrace: body.notifyUserDuringGrace,
              groups: [],
              retired: false,
              createdAt,
              updatedAt: createdAt,
              remediationScript: body.remediationScript,
            },
          },
        })
      }
      if (request.method() === 'GET' && pathname === '/api/v1/scripts') {
        return route.fulfill({
          json: {
            items: [
              {
                id: scriptA,
                name: 'Enable macOS firewall',
                description: 'Turns on the firewall',
                latestRevision: 2,
                interpreter: 'zsh',
                executionContext: 'root',
                createdAt,
                archivedAt: null,
                assignments: 1,
                runs: 0,
                failedRuns: 0,
                latestRevisionApproved: true,
              },
              {
                id: scriptB,
                name: 'Repair FileVault escrow',
                description: 'Refreshes recovery key escrow',
                latestRevision: 3,
                interpreter: 'zsh',
                executionContext: 'root',
                createdAt,
                archivedAt: null,
                assignments: 1,
                runs: 0,
                failedRuns: 0,
                latestRevisionApproved: true,
              },
            ],
          },
        })
      }
      if (
        request.method() === 'GET' &&
        (pathname === `/api/v1/scripts/${scriptA}` ||
          pathname === `/api/v1/scripts/${scriptB}`)
      ) {
        const id = pathname.endsWith(scriptA) ? scriptA : scriptB
        await new Promise((resolve) => {
          pendingRequests.push({ id, route, resolve })
        })
        return
      }
      if (request.method() === 'GET' && pathname === '/api/v1/device-groups') {
        return route.fulfill({ json: { items: [], nextCursor: null } })
      }
      return route.fulfill({ status: 404, json: {} })
    })

    const waitForPending = async (count) => {
      await expect
        .poll(() => pendingRequests.length, { timeout: 5_000 })
        .toBeGreaterThanOrEqual(count)
    }
    const fulfillDetail = async (entry, assignmentList) => {
      const isA = entry.id === scriptA
      await entry.route.fulfill({
        json: {
          id: entry.id,
          name: isA ? 'Enable macOS firewall' : 'Repair FileVault escrow',
          description: '',
          latestRevision: isA ? 2 : 3,
          interpreter: 'zsh',
          executionContext: 'root',
          createdAt,
          archivedAt: null,
          assignments: assignmentList.length,
          runs: 0,
          failedRuns: 0,
          latestRevisionApproved: true,
          agentUpdateNeeded: 0,
          waitingForRoom: 0,
          revisions: [],
          assignmentList,
          previousAssignments: [],
        },
      })
      entry.resolve()
    }

    await page.goto(
      `${origin}/test/fixtures/check-policy-remediation.fixture.html?role=admin`,
    )
    await page.getByRole('button', { name: 'New check policy' }).click()
    const dialog = page.getByRole('dialog')
    const scriptSelect = dialog.getByLabel('Approved remediation script')
    const approvalSelect = dialog.getByLabel('Pinned approval assignment')

    // Case 1: Select A, switch to B before A resolves, resolve B first then A late.
    await scriptSelect.selectOption(scriptA)
    await waitForPending(1)
    await scriptSelect.selectOption(scriptB)
    await waitForPending(2)

    const [reqA1, reqB1] = pendingRequests.splice(0, 2)
    assert.equal(reqA1.id, scriptA)
    assert.equal(reqB1.id, scriptB)

    await fulfillDetail(reqB1, [
      {
        id: approvalB,
        groupId: groupB,
        groupName: 'Lab Macs',
        frequency: 'on-demand',
        intervalSeconds: null,
        retryCount: 0,
        assignedAt: createdAt,
      },
    ])
    await expect(approvalSelect).toBeEnabled()
    await expect(approvalSelect).toHaveValue(approvalB)

    // Late A response with A's assignment must NOT overwrite B's options or selection.
    await fulfillDetail(reqA1, [
      {
        id: approvalA,
        groupId,
        groupName: 'Office Macs',
        frequency: 'on-demand',
        intervalSeconds: null,
        retryCount: 0,
        assignedAt: createdAt,
      },
    ])
    await page.evaluate(
      () =>
        new Promise((resolve) =>
          requestAnimationFrame(() => requestAnimationFrame(resolve)),
        ),
    )
    await expect(scriptSelect).toHaveValue(scriptB)
    await expect(approvalSelect).toHaveValue(approvalB)
    await expect(approvalSelect.locator('option')).toHaveText([
      'Lab Macs (on-demand)',
    ])
    await expect(dialog.getByRole('alert')).toHaveCount(0)

    // Case 2: Select A, switch to B while both are in flight; A fails late while B is still loading.
    await scriptSelect.selectOption(scriptA)
    await waitForPending(1)
    await scriptSelect.selectOption(scriptB)
    await waitForPending(2)

    const [reqA2, reqB2] = pendingRequests.splice(0, 2)
    assert.equal(reqA2.id, scriptA)
    assert.equal(reqB2.id, scriptB)

    await reqA2.route.fulfill({
      status: 500,
      json: {
        error: 'unavailable',
        cause: 'Stale script A lookup failed.',
      },
    })
    reqA2.resolve()
    await page.evaluate(
      () =>
        new Promise((resolve) =>
          requestAnimationFrame(() => requestAnimationFrame(resolve)),
        ),
    )
    // Stale A failure must not clear B's loading state or show A's error alert.
    await expect(approvalSelect).toBeDisabled()
    await expect(approvalSelect.locator('option')).toHaveText([
      'Loading approvals...',
    ])
    await expect(dialog.getByRole('alert')).toHaveCount(0)

    // Now resolve B and verify submission carries B's revision and approval.
    await fulfillDetail(reqB2, [
      {
        id: approvalB,
        groupId: groupB,
        groupName: 'Lab Macs',
        frequency: 'on-demand',
        intervalSeconds: null,
        retryCount: 0,
        assignedAt: createdAt,
      },
    ])
    await expect(approvalSelect).toBeEnabled()
    await expect(approvalSelect).toHaveValue(approvalB)
    await dialog.getByLabel('Name').fill('Latest script selection wins')
    await dialog.getByRole('checkbox', { name: /Firewall/u }).check()
    await dialog.getByRole('button', { name: 'Create policy' }).click()
    await expect(dialog).toBeHidden()
    assert.equal(createBodies.length, 1)
    assert.deepEqual(createBodies[0].remediationScript, {
      scriptId: scriptB,
      scriptRevision: 3,
      approvalAssignmentId: approvalB,
      retryCap: 0,
    })
  },
)
