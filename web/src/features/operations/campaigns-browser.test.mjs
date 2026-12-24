import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import { consoleAnswer } from '../../../test/fixtures/console-walk-api.mjs'

const campaignId = '33333333-3333-4333-8333-333333333333'
const batchId = '22222222-2222-4222-8222-222222222222'
const pageSize = 100

// The console against fixture answers. A saved group reports `members`, and
// `refuseOperation` answers one operation the way the server answers too many
// devices. `held.reads` collects campaign reads, and `held.devices` every device
// page after the first, for the test to release.
async function openConsole(
  t,
  { deviceCount = 0, members = 0, refuseOperation = false } = {},
) {
  const server = await createServer({
    server: { host: '127.0.0.1', port: 0, ws: false },
  })
  t.after(() => server.close())
  await server.listen()
  const browser = await chromium.launch(browserLaunchOptions())
  t.after(() => browser.close())
  const origin = `http://127.0.0.1:${server.httpServer.address().port}`
  const page = await browser.newPage({ serviceWorkers: 'block' })

  const list = consoleAnswer(
    '/api/v1/devices',
    new URL(`${origin}/api/v1/devices`),
  )
  const sample = list.items.find((device) => device.platform !== 'linux')
  const devices = Array.from({ length: deviceCount }, (_, index) => ({
    ...sample,
    id: `00000000-0000-4000-8000-${String(index).padStart(12, '0')}`,
    name: `Mac ${index}`,
    authorityStatus: 'active',
  }))
  const groups = consoleAnswer(
    '/api/v1/device-groups',
    new URL(`${origin}/api/v1/device-groups`),
  )
  const writes = []
  const held = { reads: null, devices: null }
  const campaignAnswer = (state, targets = 1) => {
    const { campaign } = consoleAnswer(
      `/api/v1/operation-campaigns/${campaignId}`,
      new URL(origin),
    )
    return {
      campaign: {
        ...campaign,
        state,
        targets: Array.from({ length: targets }, () => ({})),
      },
    }
  }
  await page.route('**/*', (route) => {
    const request = route.request()
    const url = new URL(request.url())
    if (url.origin !== origin) return route.abort()
    if (!url.pathname.startsWith('/api/')) return route.continue()
    if (url.pathname === '/api/v1/session')
      return route.fulfill({
        headers: {
          'Set-Cookie':
            '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
        },
        json: {
          authenticated: true,
          userId: '11111111-1111-4111-8111-111111111111',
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
          idleExpiresAt: '2099-12-10T12:00:00Z',
          absoluteExpiresAt: '2099-12-10T12:00:00Z',
        },
      })
    if (url.pathname === '/api/v1/devices') {
      const from = Number(url.searchParams.get('cursor') ?? 0)
      const next = from + pageSize
      const answer = {
        json: {
          ...list,
          items: devices.slice(from, next),
          nextCursor: next < devices.length ? String(next) : null,
        },
      }
      if (from === 0 || held.devices === null) return route.fulfill(answer)
      held.devices.push((failure) => route.fulfill(failure ?? answer))
      return
    }
    if (url.pathname === '/api/v1/device-groups')
      return route.fulfill({
        json: {
          ...groups,
          items: [
            {
              ...groups.items[0],
              memberCount: members,
              endpointCount: members,
            },
          ],
        },
      })
    if (request.method() === 'POST') {
      const body = request.postDataJSON()
      writes.push({
        path: url.pathname,
        body,
        key: request.headers()['idempotency-key'],
      })
      if (url.pathname === '/api/v1/operations')
        return refuseOperation
          ? route.fulfill({ status: 400, json: {} })
          : route.fulfill({
              status: 201,
              json: consoleAnswer(`/api/v1/operations/${batchId}`, url),
            })
      if (url.pathname.endsWith('/cancel'))
        return route.fulfill({ json: campaignAnswer('cancelled') })
      return route.fulfill({
        status: 201,
        json: campaignAnswer('active', body.targetEndpointIds?.length),
      })
    }
    if (url.pathname === `/api/v1/operation-campaigns/${campaignId}`) {
      if (held.reads === null)
        return route.fulfill({ json: campaignAnswer('active') })
      held.reads.push(() => route.fulfill({ json: campaignAnswer('active') }))
      return
    }
    const answer = consoleAnswer(url.pathname, url)
    return answer === undefined
      ? route.fulfill({ status: 503, json: {} })
      : route.fulfill({ json: answer })
  })
  return { page, origin, writes, held }
}

async function newOperation(page, origin) {
  await page.goto(`${origin}/activity?create=1`)
  const dialog = page.getByRole('dialog', { name: 'New operation' })
  await dialog.getByLabel('Package identity').fill('jq')
  return dialog
}

async function chooseGroup(dialog) {
  await dialog.getByLabel('Target selection').selectOption('group')
  await dialog
    .getByRole('checkbox', { name: 'Select Canary endpoints' })
    .check()
}

test(
  'up to 256 devices the console still makes one operation',
  { timeout: 300_000 },
  async (t) => {
    const { page, origin, writes } = await openConsole(t, { deviceCount: 256 })
    const dialog = await newOperation(page, origin)
    await dialog.getByRole('button', { name: 'Select all devices' }).click()
    await expect(dialog.getByText('Selected: 256 devices.')).toBeVisible()
    await dialog.getByRole('button', { name: 'Create operation' }).click()
    await expect(
      page.getByRole('link', { name: 'View operation outcomes' }),
    ).toBeVisible()
    assert.equal(writes.length, 1)
    assert.equal(writes[0].path, '/api/v1/operations')
    assert.equal(writes[0].body.targetEndpointIds.length, 256)
  },
)

test(
  'selecting 5,000 devices and choosing install sends one campaign for all of them',
  { timeout: 300_000 },
  async (t) => {
    const { page, origin, writes } = await openConsole(t, { deviceCount: 5000 })
    const dialog = await newOperation(page, origin)
    await dialog.getByRole('button', { name: 'Select all devices' }).click()
    await expect(dialog.getByText('Selected: 5000 devices.')).toBeVisible({
      timeout: 120_000,
    })
    await dialog.getByRole('button', { name: 'Create operation' }).click()
    const confirm = page.getByRole('dialog', {
      name: 'Install on 5,000 devices',
    })
    await expect(confirm).toContainText('The 5,000 devices you selected.')
    assert.deepEqual(writes, [])
    await confirm
      .getByRole('button', { name: 'Install on 5,000 devices', exact: true })
      .click()
    await expect(
      page.getByRole('link', { name: 'View campaign progress' }),
    ).toBeVisible()
    assert.equal(writes.length, 1)
    assert.equal(writes[0].path, '/api/v1/operation-campaigns')
    assert.equal(writes[0].body.targetEndpointIds.length, 5000)
    assert.deepEqual(writes[0].body.cumulativeStageBasisPoints, [10000])

    await page.getByRole('link', { name: 'View campaign progress' }).click()
    await expect(page.getByText('1 succeeded')).toBeVisible()
    await page.getByRole('button', { name: 'Cancel campaign' }).click()
    await page
      .getByRole('dialog', { name: 'Cancel campaign' })
      .getByRole('button', { name: 'Cancel campaign', exact: true })
      .click()
    await expect(page.getByText('Cancellation was recorded.')).toBeVisible()
    assert.equal(
      writes[1].path,
      `/api/v1/operation-campaigns/${campaignId}/cancel`,
    )
  },
)

// 260 members of which the server may leave some out: only it knows how many
// can run the action.
test(
  'a large group whose eligible devices fit one operation is not refused a cask upgrade',
  { timeout: 300_000 },
  async (t) => {
    const { page, origin, writes } = await openConsole(t, { members: 260 })
    const dialog = await newOperation(page, origin)
    await dialog.getByLabel('Package kind').selectOption('cask')
    await dialog
      .getByLabel('Self-updating applications')
      .selectOption('skip-self-updating')
    await chooseGroup(dialog)
    await dialog.getByRole('button', { name: 'Create operation' }).click()
    await expect(
      page.getByRole('link', { name: 'View operation outcomes' }),
    ).toBeVisible()
    assert.deepEqual(
      writes.map(({ path }) => path),
      ['/api/v1/operations'],
    )
  },
)

for (const refuseOperation of [false, true])
  test(
    refuseOperation
      ? 'a group the server refuses as one operation is sent as a campaign'
      : 'a large group whose eligible devices fit one operation makes one',
    { timeout: 300_000 },
    async (t) => {
      const { page, origin, writes } = await openConsole(t, {
        members: 260,
        refuseOperation,
      })
      const dialog = await newOperation(page, origin)
      await chooseGroup(dialog)
      await dialog.getByRole('button', { name: 'Create operation' }).click()
      await page
        .getByRole('dialog', { name: /260/ })
        .getByRole('button', { name: /^Install .*260/ })
        .click()
      await expect(
        page.getByRole('link', {
          name: refuseOperation
            ? 'View campaign progress'
            : 'View operation outcomes',
        }),
      ).toBeVisible()
      assert.deepEqual(
        writes.map(({ path }) => path),
        refuseOperation
          ? ['/api/v1/operations', '/api/v1/operation-campaigns']
          : ['/api/v1/operations'],
      )
      assert.equal(new Set(writes.map(({ key }) => key)).size, 1)
    },
  )

test(
  'a campaign read that started before a cancel does not undo it',
  { timeout: 300_000 },
  async (t) => {
    const { page, origin, held } = await openConsole(t)
    await page.goto(`${origin}/activity/campaigns/${campaignId}`)
    await expect(page.getByText('State: Active.')).toBeVisible()
    held.reads = []
    await page.getByRole('button', { name: 'Refresh' }).click()
    await expect.poll(() => held.reads.length).toBe(1)
    await page.getByRole('button', { name: 'Cancel campaign' }).click()
    await page
      .getByRole('dialog', { name: 'Cancel campaign' })
      .getByRole('button', { name: 'Cancel campaign', exact: true })
      .click()
    await expect(page.getByText('State: Cancelled.')).toBeVisible()
    const stale = page.waitForEvent('requestfinished', (request) =>
      request.url().endsWith(campaignId),
    )
    await held.reads[0]()
    await stale
    // The answer is applied in a later task than the one that received it.
    await page.waitForTimeout(500)
    await expect(page.getByText('State: Cancelled.')).toBeVisible()
  },
)

for (const fails of [false, true])
  test(
    fails
      ? 'a failed select all keeps the earlier selection and says so'
      : 'nothing can be submitted while every device is being selected',
    { timeout: 300_000 },
    async (t) => {
      const { page, origin, writes, held } = await openConsole(t, {
        deviceCount: 150,
      })
      held.devices = []
      const dialog = await newOperation(page, origin)
      await dialog.getByRole('checkbox', { name: 'Select Mac 0 ' }).check()
      const create = dialog.getByRole('button', { name: 'Create operation' })
      await expect(create).toBeEnabled()
      await dialog.getByRole('button', { name: 'Select all devices' }).click()
      await expect.poll(() => held.devices.length).toBe(1)
      await expect(create).toBeDisabled()
      await expect(
        dialog.getByText('Selecting every device. Wait before you create.'),
      ).toBeVisible()
      await held.devices[0](fails ? { status: 500, json: {} } : undefined)
      await expect(create).toBeEnabled()
      await expect(
        dialog.getByText(`Selected: ${fails ? 1 : 150} devices.`),
      ).toBeVisible()
      await expect(
        dialog.getByText(
          'Not every device was selected. The earlier selection is unchanged.',
        ),
      ).toHaveCount(fails ? 1 : 0)
      assert.deepEqual(writes, [])
    },
  )

test('a campaign-managed row leads to failures by stage and batch, then device outcomes', async (t) => {
  const { page, origin } = await openConsole(t)
  const list = consoleAnswer('/api/v1/operations', new URL(origin))
  list.items[0].campaign = { campaignId, stageNumber: 2, batchNumber: 1 }
  await page.route(
    (url) => url.pathname === '/api/v1/operations',
    (route) => route.fulfill({ json: list }),
  )
  const path = `/api/v1/operation-campaigns/${campaignId}`
  const { campaign } = consoleAnswer(path, new URL(origin))
  const counts = list.items[0].targetCounts
  campaign.state = 'active'
  campaign.currentStage = 2
  campaign.targets = [{}, {}, {}]
  campaign.targetCounts = { ...counts, queued: 1, failed: 1, pending: 0 }
  campaign.children = [
    {
      stageNumber: 1,
      batchNumber: 1,
      operationId: '44444444-4444-4444-8444-444444444444',
      state: 'terminal',
      targetCounts: counts,
    },
    {
      stageNumber: 2,
      batchNumber: 1,
      operationId: batchId,
      state: 'active',
      targetCounts: { ...counts, succeeded: 0, queued: 1, failed: 1 },
    },
  ]
  await page.route(
    (url) => url.pathname === path,
    (route) => route.fulfill({ json: { campaign } }),
  )
  await page.goto(`${origin}/activity`)
  const link = page.getByRole('link', { name: /Campaign-managed/ })
  await expect(link).toBeVisible()
  await link.click()
  await expect(page).toHaveURL(`${origin}/activity/campaigns/${campaignId}`)
  const table = page.getByRole('table', { name: 'Campaign batches' })
  const first = table.getByRole('row', { name: /Stage 1, batch 1/ })
  const second = table.getByRole('row', { name: /Stage 2, batch 1/ })
  await expect(first).toContainText('Complete')
  await expect(second).toContainText('Active')
  await expect(
    second.getByRole('cell', { name: '1', exact: true }),
  ).toBeVisible()
  await page.getByRole('checkbox', { name: 'Failed only' }).check()
  await expect(first).toHaveCount(0)
  await second.getByRole('link').click()
  await expect(page).toHaveURL(`${origin}/activity/operations/${batchId}`)
})
