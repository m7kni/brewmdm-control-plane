import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const userId = '11111111-1111-4111-8111-111111111111'
const operationId = '22222222-2222-4222-8222-222222222222'
const endpointId = '33333333-3333-4333-8333-333333333333'
const schedulePath = '/api/v1/operation-schedules'
const operationPath = `/api/v1/operations/${operationId}`
const pending = {
  id: 'fixture-pending',
  creatorUserId: userId,
  operation: 'install',
  packageKind: 'formula',
  packageIdentity: 'fixture-tree',
  targetCount: 1,
  notBefore: '2026-11-27T09:00:00Z',
  notAfter: '2026-11-27T10:00:00Z',
  state: 'pending',
  operationId: null,
  campaignId: null,
  terminalReason: null,
  createdAt: '2026-11-26T09:00:00Z',
  terminalAt: null,
}
const materialised = {
  ...pending,
  id: 'fixture-materialised',
  packageIdentity: 'fixture-other',
  state: 'materialized',
  operationId,
  terminalAt: pending.notBefore,
}
const campaignId = '44444444-4444-4444-8444-444444444444'
const startedCampaign = {
  ...materialised,
  id: 'fixture-campaign',
  targetCount: 600,
  operationId: null,
  campaignId,
}
const target = {
  endpointId,
  state: 'succeeded',
  attemptCount: 1,
  terminalDisposition: 'succeeded',
  outputManifest: null,
  outputSummary: null,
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

async function withOperations(theme, respond, exercise) {
  const context = await browser.newContext({
    colorScheme: theme,
    reducedMotion: 'reduce',
    serviceWorkers: 'block',
  })
  try {
    const writes = []
    await context.route('**/*', async (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin) return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      if (request.method() !== 'GET') {
        writes.push(`${request.method()} ${url.pathname}`)
        return route.fulfill({ status: 405 })
      }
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
            role: 'owner',
            ownerAuthority: true,
            scope: 'general',
            capabilities: [
              'operations.read',
              'operations.create',
              'operations.cancel',
            ],
            idleExpiresAt: '2099-01-01T01:00:00Z',
            absoluteExpiresAt: '2099-01-01T02:00:00Z',
          },
        })
      }
      const response = await respond(url)
      if (response) return route.fulfill(response)
      if (url.pathname === '/api/v1/operations')
        return route.fulfill({
          json: { schemaVersion: 1, items: [], nextCursor: null },
        })
      if (
        url.pathname === '/api/v1/devices' ||
        url.pathname === '/api/v1/device-groups'
      )
        return route.fulfill({ json: { items: [], nextCursor: null } })
      return route.fulfill({ status: 404 })
    })
    const page = await context.newPage()
    page.setDefaultTimeout(7_500)
    await page.goto(`${origin}/activity`)
    await expect(page.locator('html')).toHaveAttribute('data-theme', theme)
    await page
      .getByRole('button', { name: 'Scheduled operations', exact: true })
      .click()
    await exercise(page)
    assert.deepEqual(writes, [], 'these journeys do not confirm any mutations')
  } finally {
    await context.close()
  }
}

test(
  'saved-group targeting can page without dropping an exact selected revision',
  { timeout: 60_000 },
  async () => {
    const groupA = {
      id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      name: 'Fixture A',
      description: null,
      kind: 'static',
      ownership: null,
      currentRevision: 2,
      memberCount: 1,
      endpointCount: 1,
      createdAt: pending.createdAt,
      updatedAt: pending.createdAt,
    }
    const groupB = {
      ...groupA,
      id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
      name: 'Fixture B',
      currentRevision: 4,
    }
    await withOperations(
      'light',
      (url) => {
        if (url.pathname === schedulePath)
          return { json: { items: [], nextCursor: null } }
        if (url.pathname !== '/api/v1/device-groups') return
        return url.searchParams.has('cursor')
          ? {
              json: {
                items: [groupB, { ...groupA, currentRevision: 3 }],
                nextCursor: null,
              },
            }
          : { json: { items: [groupA], nextCursor: groupA.id } }
      },
      async (page) => {
        await page
          .getByRole('button', { name: 'New scheduled operation' })
          .click()
        const drawer = page.getByRole('dialog', {
          name: 'New scheduled operation',
        })
        await drawer.getByLabel('Target selection').selectOption('group')
        const results = drawer.getByRole('table', {
          name: 'Exact group revision results',
        })
        const selected = results.getByRole('checkbox', {
          name: 'Select Fixture A',
        })
        await selected.check()
        await drawer
          .getByRole('button', { name: 'Load more groups', exact: true })
          .click()
        const rows = results
          .getByRole('row')
          .filter({ has: page.getByRole('rowheader') })
        await expect(rows).toHaveCount(2)
        await expect(rows.nth(0)).toContainText(/Fixture A.*Revision 2/u)
        await expect(rows.nth(1)).toContainText(/Fixture B.*Revision 4/u)
        await expect(selected).toBeChecked()
      },
    )
  },
)

async function expectOutlinedControl(control) {
  await expect(control).toBeVisible()
  const { text, edge } = await control.evaluate((element) => {
    const canvas = document.createElement('canvas')
    canvas.width = canvas.height = 1
    const ctx = canvas.getContext('2d')
    const paint = (colour) => {
      ctx.fillStyle = colour
      ctx.fillRect(0, 0, 1, 1)
    }
    const luminance = () => {
      const [r, g, b] = [...ctx.getImageData(0, 0, 1, 1).data].map(
        (channel) => {
          const value = channel / 255
          return value <= 0.04045
            ? value / 12.92
            : ((value + 0.055) / 1.055) ** 2.4
        },
      )
      return 0.2126 * r + 0.7152 * g + 0.0722 * b
    }
    const ratio = (a, b) => (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05)
    const surfaces = []
    for (
      let parent = element.parentElement;
      parent;
      parent = parent.parentElement
    )
      surfaces.unshift(getComputedStyle(parent).backgroundColor)
    for (const surface of surfaces) paint(surface)
    const outside = luminance()
    const style = getComputedStyle(element)
    paint(style.backgroundColor)
    const inside = luminance()
    paint(style.borderTopColor)
    const border = luminance()
    ctx.clearRect(0, 0, 1, 1)
    for (const surface of surfaces) paint(surface)
    paint(style.backgroundColor)
    paint(style.color)
    return {
      text: ratio(luminance(), inside),
      edge:
        parseFloat(style.borderTopWidth) > 0
          ? Math.min(ratio(border, inside), ratio(border, outside))
          : 1,
    }
  })
  expect(text, 'control text contrast').toBeGreaterThanOrEqual(4.5)
  expect(edge, 'control edge contrast').toBeGreaterThanOrEqual(3)
}

async function expectInputRing(page, input, name) {
  await expectOutlinedControl(input)
  await input.focus()
  await page.keyboard.press('Tab')
  await page.keyboard.press('Shift+Tab')
  await expect(input).toBeFocused()
  await expect(
    input,
    `${name} must not paint the legacy focus outline`,
  ).toHaveCSS('outline-style', 'none')
  await expect(input).not.toHaveCSS('box-shadow', 'none')
}

for (const theme of ['light', 'dark']) {
  test(
    `operation controls: scheduled operations in ${theme}`,
    { timeout: 60_000 },
    async () => {
      const pageResponse = Promise.withResolvers()
      await withOperations(
        theme,
        async (url) => {
          if (url.pathname !== schedulePath) return
          if (url.searchParams.has('cursor')) {
            await pageResponse.promise
            return { status: 503 }
          }
          const items =
            url.searchParams.get('state') === 'expired' ? [] : [pending]
          return {
            json: { items, nextCursor: items.length ? 'fixture-next' : null },
          }
        },
        async (page) => {
          const table = page.getByRole('table', {
            name: 'Scheduled operations',
          })
          await expect(
            table.getByText('fixture-tree', { exact: false }),
          ).toBeVisible()
          const search = page.getByLabel('Search schedules', { exact: true })
          await expectInputRing(page, search, 'Schedule search')

          const cancel = table.getByRole('button', {
            name: 'Cancel schedule',
            exact: true,
          })
          await cancel.click()
          const confirmation = page.getByRole('dialog', {
            name: 'Cancel schedule',
          })
          await expect(
            confirmation.getByText(pending.id, { exact: true }),
          ).toBeVisible()
          await page.keyboard.press('Escape')
          await expect(confirmation).toBeHidden()

          await page
            .getByRole('button', { name: 'New scheduled operation' })
            .click()
          const drawer = page.getByRole('dialog', {
            name: 'New scheduled operation',
          })
          await drawer.getByLabel('Package kind').selectOption('cask')
          const kind = drawer.getByLabel('Operation', { exact: true })
          await expect(kind).toHaveValue('homebrew-uninstall')
          await expect(
            kind.getByRole('option', { name: 'Install', exact: true }),
          ).toHaveCount(0)
          await kind.selectOption('homebrew-upgrade')
          await expect(drawer.getByLabel('Cask upgrade policy')).toHaveValue(
            'skip-self-updating',
          )
          await expect(
            drawer.getByRole('button', { name: 'Create schedule' }),
          ).toBeDisabled()
          await drawer
            .getByRole('button', { name: 'Close New scheduled operation' })
            .click()

          const more = page.getByRole('button', { name: 'Load more schedules' })
          try {
            await more.click()
            await expect(more).toBeDisabled()
            await expect(table).toBeVisible()
          } finally {
            pageResponse.resolve()
          }
          await expect(
            page.getByText(/More schedules could not be loaded/),
          ).toBeVisible()
          await expect(table).toBeVisible()
          await page.getByRole('button', { name: 'Try again' }).click()
          await expect(
            page.getByText(/More schedules could not be loaded/),
          ).toBeHidden()
          const state = page.getByLabel('State', { exact: true })
          await expectOutlinedControl(state)
          await state.selectOption('expired')
          await expect(page).toHaveURL(/scheduleState=expired/u)
          await expect(page.getByText('No schedules found')).toBeVisible()
          await expect(
            page.getByRole('button', { name: 'Download visible CSV' }),
          ).toBeDisabled()
        },
      )
    },
  )

  test(
    `operation controls: operation detail in ${theme}`,
    { timeout: 60_000 },
    async () => {
      const refreshResponse = Promise.withResolvers()
      let failRefresh = false
      await withOperations(
        theme,
        async (url) => {
          if (url.pathname === schedulePath)
            return {
              json: {
                items: [materialised, startedCampaign],
                nextCursor: null,
              },
            }
          if (url.pathname !== operationPath) return
          if (failRefresh) {
            await refreshResponse.promise
            return { status: 503 }
          }
          return {
            json: {
              operation: {
                schemaVersion: 1,
                operationId,
                operation: {
                  kind: 'homebrew-install',
                  target: {
                    kind: 'formula',
                    identity: materialised.packageIdentity,
                  },
                },
                createdAt: Date.parse(pending.createdAt) / 1000,
                creator: { kind: 'console-user', userId },
                targetSnapshotDigest: 'a'.repeat(64),
                state: 'terminal',
                targetCounts: {
                  queued: 0,
                  offered: 0,
                  acknowledged: 0,
                  running: 0,
                  succeeded: 1,
                  failed: 0,
                  cancelled: 0,
                  expired: 0,
                  targetAuthorityRevoked: 0,
                },
                targets: url.searchParams.has('search') ? [] : [target],
                nextCursor: null,
              },
            },
          }
        },
        async (page) => {
          const schedules = page.getByRole('table', {
            name: 'Scheduled operations',
          })
          await expect(
            schedules.getByRole('button', { name: 'Cancel schedule' }),
          ).toHaveCount(0)
          await expect(
            schedules.getByRole('link', { name: 'Open campaign' }),
          ).toHaveAttribute('href', `/activity/campaigns/${campaignId}`)
          await schedules.getByRole('link', { name: 'Open operation' }).click()
          await expect(page).toHaveURL(
            `${origin}/activity/operations/${operationId}`,
          )
          const table = page.getByRole('table', {
            name: 'Operation target outcomes',
          })
          await expect(
            table.getByText('Target: Completed', { exact: true }),
          ).toBeVisible()
          await expect(
            page.getByRole('button', { name: 'Cancel operation' }),
          ).toHaveCount(0)
          await page.getByText('Advanced filters', { exact: true }).click()
          const search = page.getByLabel('Search device IDs', { exact: true })
          await expectInputRing(page, search, 'Target search')

          const refresh = page.getByRole('button', {
            name: 'Refresh',
            exact: true,
          })
          try {
            failRefresh = true
            await refresh.click()
            await expect(refresh).toBeDisabled()
            await expect(search).toBeDisabled()
            await expect(table).toBeVisible()
          } finally {
            refreshResponse.resolve()
          }
          const error = page.getByText(
            /Operation refresh could not be completed/,
          )
          await expect(error).toBeVisible()
          await expect(
            table.getByText('Target: Completed', { exact: true }),
          ).toBeVisible()
          failRefresh = false
          await refresh.click()
          await expect(error).toBeHidden()
          await search.fill('missing-fixture-device')
          await expect(page).toHaveURL(/search=missing-fixture-device/u)
          await expect(
            table.getByText('No recorded targets match this view.'),
          ).toBeVisible()
          await page
            .getByText('Operation record and CSV', { exact: true })
            .click()
          await expect(
            page.getByRole('button', { name: 'Download visible CSV' }),
          ).toBeDisabled()
          await page.getByRole('link', { name: 'Back to Operations' }).click()
          await expect(page).toHaveURL(`${origin}/activity`)
        },
      )
    },
  )
}

test(
  'failed target evidence fits the first viewport with filters and operation record available',
  { timeout: 60_000 },
  async () => {
    const failed = {
      ...target,
      state: 'failed',
      terminalDisposition: 'attempts-exhausted',
      terminalEvidence: {
        source: 'terminal-record',
        at: Date.parse(materialised.terminalAt) / 1000,
      },
    }
    const succeeded = { ...target, endpointId: userId }
    for (const theme of ['light', 'dark']) {
      await withOperations(
        theme,
        async (url) => {
          if (url.pathname === schedulePath)
            return { json: { items: [materialised], nextCursor: null } }
          if (url.pathname !== operationPath) return
          const targets = [succeeded, failed].filter(
            (entry) =>
              (!url.searchParams.has('state') ||
                url.searchParams.get('state') === entry.state) &&
              (!url.searchParams.has('search') ||
                entry.endpointId.includes(url.searchParams.get('search'))) &&
              (!url.searchParams.has('terminalDisposition') ||
                url.searchParams.get('terminalDisposition') ===
                  entry.terminalDisposition),
          )
          return {
            json: {
              operation: {
                schemaVersion: 1,
                operationId,
                operation: {
                  kind: 'homebrew-install',
                  target: {
                    kind: 'formula',
                    identity: materialised.packageIdentity,
                  },
                },
                createdAt: Date.parse(pending.createdAt) / 1000,
                creator: { kind: 'console-user', userId },
                targetSnapshotDigest: 'a'.repeat(64),
                state: 'terminal',
                targetCounts: {
                  queued: 0,
                  offered: 0,
                  acknowledged: 0,
                  running: 0,
                  succeeded: 1,
                  failed: 1,
                  cancelled: 0,
                  expired: 0,
                  targetAuthorityRevoked: 0,
                },
                targets,
                nextCursor: null,
              },
            },
          }
        },
        async (page) => {
          for (const [width, height] of [
            [1280, 720],
            [820, 900],
            [390, 844],
          ]) {
            await page.setViewportSize({ width, height })
            await page.goto(`${origin}/activity/operations/${operationId}`)
            const outcomes = page.getByRole('table', {
              name: 'Operation target outcomes',
            })
            const completed = outcomes.getByText('Target: Completed', {
              exact: true,
            })
            await expect(completed).toBeVisible()
            const box = await completed.boundingBox()
            const firstOutcomeBottom = Math.round(box.y + box.height)
            assert.ok(
              firstOutcomeBottom < height,
              `${theme} ${width}px: first target outcome ends at ${firstOutcomeBottom}px below the ${height}px viewport`,
            )

            const state = page.getByLabel('Target state', { exact: true })
            await expect(state).toBeInViewport({ ratio: 1 })
            await state.selectOption('failed')
            await expect(page).toHaveURL(/state=failed/u)
            await expect(completed).toHaveCount(0)
            const failure = outcomes.getByText('Target: Failed', {
              exact: true,
            })
            await expect(failure).toBeVisible()
            await expect(failure).toBeInViewport({ ratio: 1 })
            await expect(
              outcomes.getByText(
                /Target outcome recorded by the operation service:/,
              ),
            ).toBeVisible()
            const failingBox = await failure.boundingBox()
            console.log(
              `${theme} ${width}x${height}: first outcome bottom ${firstOutcomeBottom}px, failed outcome bottom ${Math.round(failingBox.y + failingBox.height)}px`,
            )
          }

          const advanced = page.getByText('Advanced filters', { exact: true })
          const search = page.getByLabel('Search device IDs')
          const disposition = page.getByLabel('Terminal disposition')
          await expect(search).toBeHidden()
          await advanced.click()
          await search.fill(endpointId.slice(0, 8))
          await expect(page).toHaveURL(/search=33333333/u)
          await disposition.selectOption('attempts-exhausted')
          await expect(page).toHaveURL(
            /terminalDisposition=attempts-exhausted/u,
          )
          await advanced.click()
          await expect(search).toBeHidden()
          await expect(
            page.getByRole('button', { name: /Device: 33333333/ }),
          ).toBeVisible()
          await expect(
            page.getByRole('button', {
              name: /Disposition: Attempts exhausted/i,
            }),
          ).toBeVisible()
          await page.reload()
          await expect(search).toBeHidden()
          await advanced.click()
          await expect(search).toHaveValue('33333333')
          await expect(disposition).toHaveValue('attempts-exhausted')
          await page.getByRole('button', { name: /Device: 33333333/ }).click()
          await expect(page).not.toHaveURL(/search=/u)
          await expect(page).toHaveURL(
            /terminalDisposition=attempts-exhausted/u,
          )
          await expect(page).toHaveURL(/state=failed/u)
          const copy = page.getByRole('button', {
            name: 'Copy target snapshot digest',
          })
          await expect(copy).toBeHidden()
          await page
            .getByText('Operation record and CSV', { exact: true })
            .click()
          await page
            .context()
            .grantPermissions(['clipboard-read', 'clipboard-write'], { origin })
          await copy.click()
          assert.equal(
            await page.evaluate(() => navigator.clipboard.readText()),
            'a'.repeat(64),
          )
          await expect(
            page.getByRole('button', { name: 'Copy creator identifier' }),
          ).toBeVisible()
          await expect(
            page.getByRole('button', { name: 'Download visible CSV' }),
          ).toBeEnabled()
        },
      )
    }
  },
)
