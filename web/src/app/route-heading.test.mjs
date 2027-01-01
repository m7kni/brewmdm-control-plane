import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'

const library = JSON.parse(
  await readFile(
    new URL(
      '../features/mdm-configuration/library.fixture.json',
      import.meta.url,
    ),
    'utf8',
  ),
)
const profile = library.items.find((item) => item.name === 'Screen capture')
const id = '11111111-1111-4111-8111-111111111111'
const saved = '2026-12-01T10:00:00Z'
const group = {
  id,
  name: 'Fixture roster',
  description: null,
  kind: 'static',
  ownership: null,
  currentRevision: 1,
  memberCount: 0,
  endpointCount: 0,
  createdAt: saved,
  updatedAt: saved,
}
const answers = {
  '/api/v1/session': {
    authenticated: true,
    userId: id,
    displayName: 'Fixture operator',
    role: 'owner',
    ownerAuthority: true,
    scope: 'general',
    capabilities: [
      'fleet.read',
      'fleet-config:plan',
      'operations.read',
      'device-groups.read',
      'device.approve',
      'endpoint-secrets.manage',
      'policy.read',
    ],
    idleExpiresAt: '2099-12-10T12:00:00Z',
    absoluteExpiresAt: '2099-12-10T12:00:00Z',
  },
  '/api/v1/mdm/builder/library': library,
  [`/api/v1/device-groups/${id}`]: {
    result: {
      group,
      revision: {
        groupId: id,
        revision: 1,
        name: group.name,
        description: null,
        membershipDigest: 'a'.repeat(43),
        endpointIds: [],
        mdmMembers: [],
        createdByUserId: id,
        createdAt: saved,
      },
      replayed: false,
    },
  },
}

// Each of these pages draws its own heading. `ready` is content only the page
// draws, so that a page still loading is not mistaken for a passing one.
const routes = [
  {
    path: '/library/change-review',
    title: 'Change review',
    ready: /^Compare Git exports$/u,
  },
  {
    path: '/library/configuration/import',
    title: 'Import a configuration profile',
    ready: /Import an unsigned XML mobile configuration profile/u,
  },
  {
    path: '/library/configuration/new',
    title: 'New configuration',
    ready: /^Cancel$/u,
  },
  {
    path: `/library/configuration/profile/${profile.id}`,
    title: 'Screen capture',
    ready: /‹ Configuration/u,
  },
  {
    path: `/devices/groups/${id}`,
    title: 'Fixture roster',
    ready: /This group has no members at its current revision/u,
  },
  {
    path: '/settings/service-certificates',
    title: 'Service certificates',
    ready: /Deliver Wi-Fi, VPN and other service identities/u,
  },
  {
    path: '/settings/third-party-patcher',
    title: 'Third-Party-Patcher',
    ready: /These are the live controls/u,
  },
]

test(
  'a page that draws its own heading is the only heading',
  { timeout: 120_000 },
  async (t) => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    t.after(() => server.close())
    await server.listen()
    const browser = await chromium.launch(browserLaunchOptions())
    t.after(() => browser.close())
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    const page = await browser.newPage({ serviceWorkers: 'block' })
    await page.route('**/*', (route) => {
      const url = new URL(route.request().url())
      if (url.origin !== origin) return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      const answer = answers[url.pathname]
      if (answer === undefined) {
        return route.fulfill({ status: 404, json: { error: 'not-found' } })
      }
      // One configuration's page asks the library for that entry alone.
      const only = url.searchParams.get('configurationId')
      return route.fulfill({
        headers: {
          'Set-Cookie':
            '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
        },
        json:
          only === null
            ? answer
            : {
                ...answer,
                items: answer.items.filter(({ id }) => id === only),
              },
      })
    })

    for (const { path, title, ready } of routes) {
      await t.test(path, async () => {
        await page.goto(`${origin}${path}`)
        if (
          [
            '/library/configuration/import',
            '/settings/service-certificates',
          ].includes(path)
        )
          await page.getByRole('button', { name: 'About this page' }).click()
        await expect(page.getByText(ready).first()).toBeVisible({
          timeout: 20_000,
        })
        if (
          [
            '/library/configuration/import',
            '/settings/service-certificates',
          ].includes(path)
        )
          await page.keyboard.press('Escape')
        await expect(page.getByRole('heading', { level: 1 })).toHaveText([
          title,
        ])
        if (path === `/devices/groups/${id}`) {
          const rollout = page.getByRole('heading', {
            name: 'Automatic agent rollout',
            exact: true,
          })
          await expect(rollout).toHaveCount(0)
          await page
            .getByRole('button', { name: 'Configure agent rollout' })
            .click()
          await expect(
            page.getByRole('dialog', { name: 'Configure agent rollout' }),
          ).toBeVisible()
          await expect(rollout).toBeVisible()
        }
      })
    }
  },
)
