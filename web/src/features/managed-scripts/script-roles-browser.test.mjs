import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const api = '/api/v1/scripts'
const deviceId = '22222222-2222-4222-8222-222222222222'
const createdAt = '2026-12-13T10:00:00Z'

function script(id, name, latestRevisionApproved) {
  const draft = {
    interpreter: 'zsh',
    executionContext: 'root',
    body: 'true',
    parameters: [],
    timeoutMilliseconds: 45_000,
    outputBytesPerStream: 16_384,
  }
  return {
    id,
    name,
    description: '',
    latestRevision: 1,
    interpreter: draft.interpreter,
    executionContext: draft.executionContext,
    createdAt,
    archivedAt: null,
    assignments: latestRevisionApproved ? 1 : 0,
    runs: 0,
    failedRuns: 0,
    latestRevisionApproved,
    assignmentList: latestRevisionApproved
      ? [
          {
            id: '33333333-3333-4333-8333-333333333333',
            groupId: '44444444-4444-4444-8444-444444444444',
            groupName: 'Test Macs',
            frequency: 'on-demand',
            intervalSeconds: null,
            retryCount: 0,
            assignedAt: createdAt,
          },
        ]
      : [],
    revisions: [{ revision: 1, createdAt, ...draft }],
    agentUpdateNeeded: 0,
    waitingForRoom: 0,
  }
}

const approved = script(
  '11111111-1111-4111-8111-111111111111',
  'Approved script',
  true,
)
const draft = script(
  '55555555-5555-4555-8555-555555555555',
  'Unapproved script',
  false,
)

test(
  'Admins get every script control and Operators only run approved scripts',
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
    const runs = []
    await page.route(`${origin}/api/v1/**`, (route) => {
      const request = route.request()
      const { pathname } = new URL(request.url())
      if (request.method() === 'POST' && pathname.endsWith('/runs')) {
        runs.push([pathname, request.postDataJSON()])
        return route.fulfill({
          status: 201,
          json: {
            requests: [
              {
                id: '66666666-6666-4666-8666-666666666666',
                deviceId,
                scriptRevision: 1,
                expiresAt: createdAt,
                agentUpdateNeeded: false,
              },
            ],
          },
        })
      }
      if (request.method() !== 'GET') return route.fulfill({ status: 405 })
      if (pathname === api)
        return route.fulfill({ json: { items: [approved, draft] } })
      if (pathname === '/api/v1/device-groups')
        return route.fulfill({ json: { items: [], nextCursor: null } })
      if (/\/(?:runs|script-runs)$/u.test(pathname))
        return route.fulfill({ json: { items: [], waitingForUser: [] } })
      if (pathname.endsWith('/scheduled-runs'))
        return route.fulfill({ json: { items: [] } })
      const found = [approved, draft].find(
        (item) => pathname === `${api}/${item.id}`,
      )
      return found === undefined
        ? route.fulfill({ status: 404 })
        : route.fulfill({ json: found })
    })
    const open = (role, entry) =>
      page.goto(
        `${origin}/test/fixtures/script-timeout.fixture.html?role=${role}&entry=${encodeURIComponent(entry)}`,
      )
    const button = (name) => page.getByRole('button', { name, exact: true })
    const writes = ['New revision', 'Archive', 'Review assignments']

    for (const [role, manages] of [
      ['owner', true],
      ['admin', true],
      ['operator', false],
    ]) {
      await open(role, '/library/scripts')
      await expect(
        page.getByRole('row', { name: /Approved script/u }).first(),
      ).toBeVisible()
      await expect(page.getByText('Approved', { exact: true })).toHaveCount(1)
      await expect(button('Upload script')).toHaveCount(manages ? 1 : 0)

      for (const item of [approved, draft]) {
        await open(role, `/library/scripts/${item.id}`)
        await expect(
          page.getByRole('heading', { name: item.name, exact: true }),
        ).toBeVisible()
        await expect(button('Run now')).toHaveCount(
          manages || item === approved ? 1 : 0,
        )
        await expect(page.getByText(/is not approved, so/u)).toHaveCount(
          !manages && item === draft ? 1 : 0,
        )
        for (const name of writes)
          await expect(button(name)).toHaveCount(manages ? 1 : 0)
      }

      // The device picker offers an Operator the approved script alone.
      await page.goto(
        `${origin}/test/fixtures/script-runs.fixture.html?kind=device&role=${role}`,
      )
      await button('Run script now').click()
      const dialog = page.getByRole('dialog')
      await expect(
        dialog.getByLabel('Script', { exact: true }).locator('option'),
      ).toHaveText(
        manages
          ? [/^Approved script/u, /^Unapproved script/u]
          : [/^Approved script/u],
      )
      await dialog.getByRole('button', { name: 'Run now' }).click()
      await expect(dialog).toBeHidden()
      assert.deepEqual(runs.splice(0), [
        [
          `${api}/${approved.id}/runs`,
          { deviceIds: [deviceId], approvedRevision: 1 },
        ],
      ])
    }

    await open('auditor', '/library/scripts')
    await expect(page.getByText(/scripts\.run/u).first()).toBeVisible()
    await expect(button('Upload script')).toHaveCount(0)

    await open('admin', `/library/scripts/${approved.id}`)
    await button('Archive').click()
    await page.route(`${origin}${api}/${approved.id}/archive`, (route) =>
      route.fulfill({ status: 204 }),
    )
    await page.route(`${origin}${api}/${approved.id}`, (route) =>
      route.fulfill({ status: 503 }),
    )
    await button('Archive script').click()
    await expect(page.getByText(/script could not be refreshed/u)).toBeVisible()
    for (const name of ['Run now', ...writes])
      await expect(button(name)).toHaveCount(0)
    await expect(page.getByText('Archived', { exact: true })).toBeVisible()
    await expect(page.getByText('Test Macs', { exact: true })).toHaveCount(0)
  },
)
