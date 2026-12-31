import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import { ownerReadResponseFixtures } from '../../../e2e/fixtures/owner-device-fixture.ts'

test(
  'diagnostics finds named group and device targets and confirms the exact override',
  { timeout: 60_000 },
  async () => {
    const bundle = await preview({
      preview: { host: '127.0.0.1', port: 0, strictPort: true },
    })
    let browser
    try {
      const origin = `http://127.0.0.1:${bundle.httpServer.address().port}`
      const groupId = '3fc4de3f-d545-4c06-9cd1-ece31a64b923'
      const group = {
        id: groupId,
        name: 'Workshop Macs',
        ownership: null,
        description: null,
        kind: 'static',
        currentRevision: 1,
        memberCount: 1,
        endpointCount: 1,
        createdAt: '2026-08-20T08:00:00Z',
        updatedAt: '2026-08-20T08:00:00Z',
      }
      const fleet = ownerReadResponseFixtures.listDevices
      const device = {
        ...fleet.items[0],
        deviceName: 'Fixture workshop laptop',
        logicalName: 'Workshop bench',
      }
      const levels = {
        source: 'default',
        levels: { daemon: 'info', containment: 'info', rootHelper: 'info' },
        issuedAt: 1_800_000_000,
        expiresAt: 1_800_000_200,
      }
      const groupQueries = []
      const readTargets = []
      const writes = []
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const context = await browser.newContext({ serviceWorkers: 'block' })
      await context.route('**/*', (route) => {
        const request = route.request()
        const url = new URL(request.url())
        const method = request.method()
        if (url.origin !== origin) return route.abort('blockedbyclient')
        if (method === 'GET' && !url.pathname.startsWith('/api/'))
          return route.continue()
        if (method === 'GET' && url.pathname === '/api/v1/session') {
          const expiresAt = new Date(Date.now() + 60 * 60_000).toISOString()
          return route.fulfill({
            headers: {
              'Set-Cookie':
                '__Host-brewmdm-csrf=diagnostics-fixture; Path=/; Secure; SameSite=Strict',
            },
            json: {
              authenticated: true,
              userId: 'b5816d92-2f52-43c8-9ad4-7eb4720dd08e',
              displayName: 'Fixture operator',
              role: 'owner',
              ownerAuthority: true,
              capabilities: [
                'endpoint.update.read',
                'diagnostics.manage',
                'device-groups.read',
                'fleet.read',
              ],
              scope: 'general',
              idleExpiresAt: expiresAt,
              absoluteExpiresAt: expiresAt,
            },
          })
        }
        if (method === 'GET' && url.pathname === '/api/v1/diagnostics-levels')
          return route.fulfill({ json: levels })
        if (
          method === 'GET' &&
          url.pathname === '/api/v1/diagnostics-levels/overrides'
        )
          return route.fulfill({
            json: {
              groups: [],
              devices: [],
              nextGroupCursor: null,
              nextDeviceCursor: null,
            },
          })
        if (method === 'GET' && url.pathname === '/api/v1/device-groups') {
          groupQueries.push(url.search)
          return route.fulfill({
            json:
              url.search === '?cursor=next-fixture-group'
                ? { items: [group], nextCursor: null }
                : { items: [], nextCursor: 'next-fixture-group' },
          })
        }
        if (method === 'GET' && url.pathname === '/api/v1/devices') {
          return route.fulfill({
            json: { ...fleet, items: [device], nextCursor: null },
          })
        }
        if (
          method === 'GET' &&
          url.pathname === `/api/v1/device-groups/${groupId}/diagnostics-levels`
        ) {
          readTargets.push(groupId)
          return route.fulfill({ json: levels })
        }
        if (
          method === 'PUT' &&
          url.pathname === `/api/v1/devices/${device.id}/diagnostics-levels`
        ) {
          writes.push({ target: device.id, body: request.postDataJSON() })
          return route.fulfill({ status: 204 })
        }
        return route.fulfill({ status: 404, json: { error: 'not-found' } })
      })

      const page = await context.newPage()
      await page.goto(`${origin}/settings/diagnostics`)
      await expect(
        page.getByRole('heading', { name: 'Diagnostics level', exact: true }),
      ).toBeVisible()
      const lookup = page.getByRole('group', { name: 'Diagnostics target' })
      await lookup
        .getByRole('searchbox', { name: 'Search groups' })
        .fill('workshop')
      await page.getByRole('button', { name: 'Load more groups' }).click()
      await lookup
        .getByRole('checkbox', { name: 'Select Workshop Macs' })
        .check()
      assert.deepEqual(groupQueries.slice(0, 2), [
        '',
        '?cursor=next-fixture-group',
      ])
      assert.deepEqual(readTargets, [])
      await page
        .getByRole('button', { name: 'Check diagnostics levels' })
        .click()
      await expect(page.getByText('No active group override.')).toBeVisible()
      assert.ok(
        readTargets.length > 0 && readTargets.every((id) => id === groupId),
      )

      await page
        .getByRole('button', { name: 'Set diagnostics levels', exact: true })
        .click()
      const draft = page.getByRole('dialog', {
        name: 'Set diagnostics levels',
        exact: true,
      })
      await draft.getByLabel('Apply to').selectOption('device')
      await draft
        .getByRole('searchbox', { name: 'Search devices' })
        .fill('workshop laptop')
      await draft
        .getByRole('checkbox', { name: 'Select Fixture workshop laptop' })
        .check()
      await draft
        .getByRole('group', { name: 'Daemon level' })
        .getByText('Debug', { exact: true })
        .click()
      await draft.getByRole('button', { name: 'Review and set' }).click()
      const confirm = page.getByRole('dialog', {
        name: 'Set diagnostics levels?',
      })
      await expect(
        confirm.getByText('Fixture workshop laptop', { exact: true }),
      ).toBeVisible()
      await expect(confirm).toContainText('1 hour (3600 seconds)')
      await confirm.getByRole('button', { name: 'Cancel' }).click()
      await expect(draft).toBeVisible()
      await expect(
        draft.getByRole('spinbutton', { name: 'Duration amount' }),
      ).toHaveValue('3600')
      assert.deepEqual(writes, [])
      await draft.getByRole('button', { name: 'Review and set' }).click()
      await confirm
        .getByRole('button', { name: 'Set diagnostics levels', exact: true })
        .click()
      await expect(
        page.getByText('Diagnostics levels set.', { exact: true }),
      ).toBeVisible()
      assert.deepEqual(writes, [
        {
          target: device.id,
          body: {
            levels: { ...levels.levels, daemon: 'debug' },
            expiresInSeconds: 3600,
          },
        },
      ])
    } finally {
      try {
        await browser?.close()
      } finally {
        await bundle.close()
      }
    }
  },
)
