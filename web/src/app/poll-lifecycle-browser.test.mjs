import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'
import ownerFixture from '../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }
import roles from '../../e2e/fixtures/role-capabilities.json' with { type: 'json' }

const id = '22222222-2222-4222-8222-222222222222'
const empty = { items: [], nextCursor: null }
const active = {
  schemaVersion: 1,
  state: 'active',
  createdAt: 1786183200,
  operation: {
    kind: 'homebrew-install',
    target: { kind: 'formula', identity: 'jq' },
  },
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
}
const operation = {
  ...active,
  operationId: id,
  creator: { kind: 'console-user', userId: id },
  targetSnapshotDigest: 'a'.repeat(64),
  targets: [],
  nextCursor: null,
}
const campaign = {
  ...active,
  campaignId: id,
  currentStage: 1,
  stages: [],
  children: [],
  targets: [{ ordinal: 0 }],
  targetCounts: { ...active.targetCounts, pending: 0 },
  updatedAt: active.createdAt,
}

let server
let browser
let origin

before(async () => {
  server = await preview({ preview: { host: '127.0.0.1', port: 0 } })
  origin = `http://127.0.0.1:${server.httpServer.address().port}`
  browser = await chromium.launch({ headless: true, ...browserLaunchOptions() })
})

after(async () => {
  await browser?.close()
  await server?.close()
})

async function mount(t, routePath, source, json) {
  const page = await browser.newPage({ serviceWorkers: 'block' })
  t.after(() => page.close())
  await page.clock.install({ time: new Date('2026-08-08T10:00:00Z') })
  await page.clock.pauseAt(new Date('2026-08-08T10:01:00Z'))
  await page.route('**/*', (route) => {
    const url = new URL(route.request().url())
    if (url.origin !== origin) return route.abort()
    if (!url.pathname.startsWith('/api/')) return route.continue()
    if (url.pathname === '/api/v1/session')
      return route.fulfill({
        headers: {
          'Set-Cookie':
            '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
        },
        json: {
          authenticated: true,
          userId: id,
          displayName: 'Fixture owner',
          role: 'owner',
          ownerAuthority: true,
          scope: 'general',
          capabilities: roles.owner,
          idleExpiresAt: '2099-01-01T01:00:00Z',
          absoluteExpiresAt: '2099-01-01T02:00:00Z',
        },
      })
    if (url.pathname === source && json) return route.fulfill({ json })
    return route.fulfill({ status: 404, json: { error: 'not-found' } })
  })
  // Observe starts synchronously, so a duplicate cannot hide behind routing
  // latency. Hold the second read until the test releases it.
  await page.addInitScript((path) => {
    const send = window.fetch.bind(window)
    window.reads = []
    window.fetch = async (url, init) => {
      const request = url instanceof Request ? url : new Request(url, init)
      if (new URL(request.url).pathname === path) {
        window.reads.push(request.headers.get('X-BrewMDM-Background'))
        if (window.reads.length === 2)
          await new Promise((resolve) => {
            window.releaseRead = resolve
          })
      }
      return send(url, init)
    }
  }, source)
  const response = page.waitForResponse(
    (r) => new URL(r.url()).pathname === source,
  )
  await page.goto(origin + routePath)
  await (await response).finished()
  return page
}

for (const [route, path, body] of [
  ['/activity', '/advisory/health', { items: [] }],
  ['/', '/dashboard', ownerFixture.ownerResponses.getFleetDashboard],
  ['/activity', '/operations', { schemaVersion: 1, ...empty }],
  [`/activity/operations/${id}`, `/operations/${id}`, { operation }],
  [`/activity/campaigns/${id}`, `/operation-campaigns/${id}`, { campaign }],
  ['/activity/releases', '/endpoint-update/releases', empty],
  [
    '/devices/enrolment?platform=mac&method=agent',
    '/device-enrollment/claims',
    empty,
  ],
  ['/activity/audit-export', '/audit-events/stream', null],
]) {
  test(
    `a slow ${path} poll survives later timer ticks`,
    { timeout: 30_000 },
    async (t) => {
      const source = '/api/v1' + path
      const page = await mount(t, route, source, body)
      const reads = () => page.evaluate(() => window.reads)
      const advance = async () => {
        await page.clock.fastForward(30_000)
        return (await reads()).length
      }
      await expect.poll(advance).toBe(2)
      await page.clock.fastForward(30_000)
      await page.clock.fastForward(30_000)
      assert.deepEqual(await reads(), [null, '1'])
      const response = page.waitForResponse(
        (r) => new URL(r.url()).pathname === source,
      )
      await page.evaluate(() => window.releaseRead())
      await (await response).finished()
      await expect.poll(advance).toBe(3)
      assert.deepEqual(await reads(), [null, '1', '1'])
    },
  )
}

test(
  'the audit destination pauses while hidden and reads on return',
  { timeout: 30_000 },
  async (t) => {
    const page = await mount(
      t,
      '/activity/audit-export',
      '/api/v1/audit-events/stream',
      null,
    )
    const visibility = (hidden) =>
      page.evaluate((value) => {
        Object.defineProperty(document, 'hidden', { configurable: true, value })
        document.dispatchEvent(new Event('visibilitychange'))
      }, hidden)
    await visibility(true)
    await page.clock.runFor(300_000)
    assert.deepEqual(await page.evaluate(() => window.reads), [null])
    await visibility(false)
    await expect
      .poll(() => page.evaluate(() => window.reads))
      .toEqual([null, null])
  },
)
