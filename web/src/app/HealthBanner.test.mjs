import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'

const asOf = '2026-12-01T00:00:00Z'
const advisory = {
  provider: 'osv',
  status: 'failing',
  lastAttemptAt: asOf,
  lastSuccessAt: null,
  advisoriesSeen: 0,
  remedyPath: '/software/vulnerabilities',
}
const alarms = [
  'apple-business-api',
  'apps-and-books-token',
  'push-certificate',
  'ade-token',
].map((kind) => ({
  kind,
  expiresAt: '2026-12-07T00:00:00Z',
  window: '7d',
  recordedAt: asOf,
}))

let server
let browser
let origin

before(async () => {
  server = await preview({ preview: { host: '127.0.0.1', port: 0 } })
  origin = `http://127.0.0.1:${server.httpServer.address().port}`
  browser = await chromium.launch({ headless: true, ...browserLaunchOptions() })
})

after(async () => {
  try {
    await browser?.close()
  } finally {
    await server?.close()
  }
})

const warnings = [
  ['OSV advisory provider', '/software/vulnerabilities'],
  ['Apple Business API key', '/settings#apple-business-connection'],
  ['Apps and Books token', '/settings/apps-and-books'],
  ['MDM push certificate', '/settings'],
]

for (const [label, role, grants, openWarnings] of [
  ['fleet only', 'operator', [], []],
  ['advisory access', 'custom', ['vulnerabilities.read'], [0]],
  ['governance access', 'custom', ['governance.read'], [1]],
  [
    'all destinations',
    'admin',
    ['vulnerabilities.read', 'governance.read', 'device.approve'],
    [0, 1, 2, 3],
  ],
]) {
  test(
    `health banner respects destination access: ${label}`,
    { timeout: 30_000 },
    async (t) => {
      const page = await browser.newPage({ serviceWorkers: 'block' })
      t.after(() => page.close())
      await page.route('**/*', (route) => {
        const url = new URL(route.request().url())
        if (url.origin !== origin) return route.abort()
        if (!url.pathname.startsWith('/api/')) return route.continue()
        switch (url.pathname) {
          case '/api/v1/session':
            return route.fulfill({
              headers: {
                'Set-Cookie':
                  '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
              },
              json: {
                authenticated: true,
                userId: '11111111-1111-4111-8111-111111111111',
                displayName: 'Fixture operator',
                role,
                ownerAuthority: false,
                scope: 'general',
                capabilities: ['fleet.read', ...grants],
                idleExpiresAt: '2099-01-01T01:00:00Z',
                absoluteExpiresAt: '2099-01-01T02:00:00Z',
              },
            })
          case '/api/v1/advisory/health':
            return route.fulfill({ json: { items: [advisory] } })
          case '/api/v1/mdm/credential-alarms':
            return route.fulfill({ json: { asOf, alarms } })
          default:
            return route.fulfill({ status: 404, json: { error: 'not-found' } })
        }
      })
      await page.goto(`${origin}/devices`)
      const pill = page.getByRole('button', {
        name: 'Platform health WARN 5 need attention, open alerts',
      })
      await expect(pill).toBeVisible()
      const banner = page.getByRole('dialog', { name: 'Platform alerts' })
      await pill.click()
      await expect(banner.getByRole('listitem')).toHaveCount(5)
      const warningLink = (name) =>
        banner.getByRole('listitem').filter({ hasText: name }).getByRole('link')
      for (const [name] of warnings)
        await expect(banner.getByText(name, { exact: false })).toBeVisible()
      await expect(
        banner.getByRole('link', { name: 'Renewal runbook' }),
      ).toHaveAttribute('target', '_blank')
      const linked = []
      for (const [name] of warnings)
        linked.push(
          ...(await warningLink(name).evaluateAll((links) =>
            links.map((link) => link.getAttribute('href')),
          )),
        )
      assert.deepEqual(
        linked,
        openWarnings.map((index) => warnings[index][1]),
        'health warning links must match the session grants',
      )

      if (label !== 'all destinations') return
      await warningLink('OSV advisory provider').click()
      await expect(page).toHaveURL(`${origin}/software/vulnerabilities`)
      await page.getByRole('button', { name: 'About this page' }).click()
      await expect(
        page.getByText(/Findings from mapped Homebrew packages/u),
      ).toBeVisible()
      await page.keyboard.press('Escape')
      await expect(page.locator('#console-content')).toContainText(
        'OSV advisory provider is failing.',
      )
      await pill.click()
      await warningLink('Apple Business API key').click()
      await expect(page).toHaveURL(
        `${origin}/settings#apple-business-connection`,
      )
      await expect(
        page.getByRole('region', { name: 'Apple Business connection' }),
      ).toBeVisible()
      await pill.click()
      await warningLink('Apps and Books token').click()
      await expect(page).toHaveURL(`${origin}/settings/apps-and-books`)
      await expect(
        page.getByRole('heading', { name: 'Apps and Books', exact: true }),
      ).toBeVisible()
    },
  )
}
