import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const groupId = '11111111-1111-4111-8111-111111111111'
const userId = '77777777-7777-4777-8777-777777777777'
const at = '2026-12-22T10:00:00Z'
const groupPath = `/api/v1/device-groups/${groupId}`

const delivery = (id, deviceName, waitingRequest) => ({
  id: `44444444-4444-4444-8444-44444444444${id}`,
  enrolmentId: `33333333-3333-4333-8333-33333333333${id}`,
  deviceName,
  attempt: 1,
  ownerRequested: false,
  state: 'delivered',
  closeReason: null,
  contested: false,
  waitingRequest,
  retryAvailable: false,
  endpointId: null,
  createdAt: at,
  deliveredAt: at,
  settledAt: null,
})

const reads = new Map([
  [
    groupPath,
    {
      result: {
        group: {
          id: groupId,
          name: 'Lab Macs',
          kind: 'static',
          description: null,
          currentRevision: 1,
          memberCount: 0,
          endpointCount: 0,
          createdAt: at,
          updatedAt: at,
          ownership: null,
        },
        revision: {
          groupId,
          revision: 1,
          name: 'Lab Macs',
          description: null,
          membershipDigest: 'a'.repeat(43),
          endpointIds: [],
          mdmMembers: [],
          createdByUserId: userId,
          createdAt: at,
        },
        replayed: false,
      },
    },
  ],
  [
    `${groupPath}/agent-rollout`,
    {
      groupId,
      enabled: true,
      targetGroupId: '22222222-2222-4222-8222-222222222222',
      targetGroupName: 'Managed Macs',
      revision: 1,
      updatedAt: at,
      install: { homebrewInstallerApproved: true },
    },
  ],
  [
    `${groupPath}/agent-rollout/deliveries`,
    {
      items: [
        delivery(1, 'Stuck Mac', 'serial-number'),
        delivery(2, 'Other Mac', null),
      ],
      nextCursor: null,
    },
  ],
])

test(
  'the group page explains an unused token only for the Mac with a waiting request',
  { timeout: 60_000 },
  async (t) => {
    const server = await preview({
      preview: { host: '127.0.0.1', port: 0, strictPort: true },
    })
    t.after(() => server.close())
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    const browser = await chromium.launch({
      headless: true,
      ...browserLaunchOptions(),
    })
    t.after(() => browser.close())
    const page = await browser.newPage({
      serviceWorkers: 'block',
      viewport: { width: 1440, height: 1000 },
      reducedMotion: 'reduce',
    })
    let role = 'owner'
    let approved = true
    const retryStarted = Promise.withResolvers()
    const finishRetry = Promise.withResolvers()
    t.after(() => finishRetry.resolve())
    const retryWrites = []
    let retryDelivery = null
    const retryTarget = delivery(4, 'Retry Mac', null)
    const retryPath = `/api/v1/mdm/enrolments/${retryTarget.enrolmentId}/agent-rollout/retry`
    const cursor = delivery(2, 'Other Mac', null).id
    await page.route('**/*', async (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin) return route.abort()
      if (url.pathname === retryPath && request.method() === 'POST') {
        retryWrites.push(url.pathname)
        retryStarted.resolve()
        await finishRetry.promise
        retryDelivery = {
          ...retryTarget,
          state: 'queued',
          attempt: 2,
          deliveredAt: null,
        }
        return route.fulfill({ status: 202, json: retryDelivery })
      }
      if (request.method() !== 'GET') return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      if (url.pathname === '/api/v1/session')
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId,
            displayName: 'Fixture Owner',
            role,
            ownerAuthority: role === 'owner',
            scope: 'general',
            capabilities: [
              'fleet.read',
              'device-groups.read',
              ...(role === 'owner' ? ['device.approve'] : []),
              ...(role === 'operator' ? [] : ['governance.read']),
              ...(role === 'owner' || role === 'admin'
                ? ['governance.mutate']
                : []),
            ],
            idleExpiresAt: '2099-01-01T01:00:00Z',
            absoluteExpiresAt: '2099-01-01T02:00:00Z',
          },
        })
      if (url.pathname === groupPath + '/agent-rollout')
        return route.fulfill({
          json: {
            ...reads.get(url.pathname),
            install: { homebrewInstallerApproved: approved },
          },
        })
      if (url.pathname === groupPath + '/agent-rollout/deliveries')
        return route.fulfill({
          json:
            url.searchParams.get('cursor') === cursor
              ? { items: [delivery(3, 'Earlier Mac', null)], nextCursor: null }
              : retryDelivery === null
                ? { ...reads.get(url.pathname), nextCursor: cursor }
                : { items: [retryDelivery], nextCursor: null },
        })
      return reads.has(url.pathname)
        ? route.fulfill({ json: reads.get(url.pathname) })
        : route.fulfill({ status: 404 })
    })

    await page.goto(`${origin}/devices/groups/${groupId}`)
    await page.getByRole('button', { name: 'Configure agent rollout' }).click()
    const rows = page
      .getByRole('table', { name: 'Automatic agent enrolments' })
      .getByRole('row')
    const stuck = rows.filter({ hasText: 'Stuck Mac' })
    const other = rows.filter({ hasText: 'Other Mac' })
    await expect(stuck).toContainText('gives this Mac’s serial number')
    await expect(stuck).toContainText('remove that file from the Mac')
    await expect(
      stuck.getByRole('link', { name: 'Review waiting requests' }),
    ).toHaveAttribute('href', /^\/devices\/enrolment\?/)
    await expect(other).toContainText('Sent to the Mac. Waiting for the agent.')
    await expect(other).not.toContainText('The token is unused')

    await t.test(
      'older enrolments remain reachable from the group',
      async () => {
        await page
          .getByRole('button', { name: 'Older enrolments' })
          .click({ timeout: 3000 })
        await expect(rows.filter({ hasText: 'Earlier Mac' })).toBeVisible()
        await expect(stuck).toHaveCount(0)
        await page.getByRole('button', { name: 'Newer enrolments' }).click()
        await expect(stuck).toBeVisible()
      },
    )
    for (const edited of [false, true]) {
      await t.test(
        'Escape closes only the ' +
          (edited ? 'edited' : 'unchanged') +
          ' rollout editor',
        async () => {
          await page.reload()
          const open = page.getByRole('button', {
            name: 'Configure agent rollout',
            exact: true,
          })
          await open.click()
          const drawer = page.getByRole('dialog', {
            name: 'Configure agent rollout',
            exact: true,
          })
          const change = drawer.getByRole('button', {
            name: 'Change automatic agent rollout',
          })
          await change.click()
          const editor = page.getByRole('dialog', {
            name: 'Automatic agent rollout',
            exact: true,
          })
          const enabled = editor.getByRole('checkbox', {
            name: 'Install and enrol agents automatically',
          })
          const question = page.getByRole('dialog', {
            name: 'Discard unsaved changes?',
          })
          await expect(enabled).toBeFocused()
          if (edited) await enabled.uncheck()
          await page.keyboard.press('Escape')
          if (edited) {
            await expect(question).toHaveCount(1)
            const keep = question.getByRole('button', { name: 'Keep editing' })
            await expect(keep).toBeFocused()
            await keep.click()
            await expect(question).toHaveCount(0)
            await expect(enabled).not.toBeChecked()
            await expect(enabled).toBeFocused()
            await page.keyboard.press('Escape')
            await expect(question).toHaveCount(1)
            await question
              .getByRole('button', { name: 'Discard', exact: true })
              .click()
          }
          await expect(question).toHaveCount(0)
          await expect(editor).toHaveCount(0)
          await expect(drawer).toBeVisible()
          await expect(change).toBeFocused()
          await page.keyboard.press('Escape')
          await expect(drawer).toHaveCount(0)
          await expect(open).toBeFocused()
        },
      )
    }
    await t.test(
      'a retry holds the drawer until the requested enrolment is recorded',
      async () => {
        retryDelivery = {
          ...retryTarget,
          state: 'closed',
          closeReason: 'expired',
          retryAvailable: true,
          settledAt: at,
        }
        await page.reload()
        await page
          .getByRole('button', { name: 'Configure agent rollout' })
          .click()
        const drawer = page.getByRole('dialog', {
          name: 'Configure agent rollout',
        })
        const close = drawer.getByRole('button', {
          name: 'Close Configure agent rollout',
        })
        const retryRow = rows.filter({ hasText: 'Retry Mac' })
        await retryRow.getByRole('button', { name: 'Try again' }).click()
        await retryStarted.promise
        await expect(close).toBeDisabled()
        await page.keyboard.press('Escape')
        await expect(drawer).toBeVisible()
        finishRetry.resolve()
        await expect(retryRow).toContainText('Waiting for the Mac to check in.')
        await expect(close).toBeEnabled()
        assert.deepEqual(retryWrites, [retryPath])
        retryDelivery = null
      },
    )
    approved = false
    for (role of ['operator', 'auditor', 'admin', 'owner']) {
      await t.test(
        role + ' sees the installer action only with settings access',
        async () => {
          await page.reload()
          await page
            .getByRole('button', { name: 'Configure agent rollout' })
            .click()
          await expect(page.getByText(/Not ready\./).first()).toBeVisible()
          const approve = page.getByRole('link', {
            name: 'Approve one in Settings',
          })
          if (role === 'owner' || role === 'admin') {
            await expect(approve).toHaveAttribute(
              'href',
              '/settings/features#setting-mdm.homebrewInstaller.pin',
            )
          } else {
            await expect(approve).toHaveCount(0)
            await expect(page.getByText(/Ask an Owner or Admin/)).toBeVisible()
          }
        },
      )
    }
  },
)
