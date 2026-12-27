import { after, before, test } from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'
import roles from '../../e2e/fixtures/role-capabilities.json' with { type: 'json' }
import { consoleAnswer } from '../../test/fixtures/console-walk-api.mjs'

const at = '2026-12-10T12:00:00Z'
const runtimePath = '/api/v1/settings/runtime'
const overviewPath = '/api/v1/vulnerabilities'
const binding = 'Device management service and key version'
const runtimeSetting = {
  key: 'fixture.switch',
  group: 'database-maintenance',
  groupLabel: 'Fixture controls',
  label: 'Fixture policy switch',
  description: 'A synthetic runtime setting.',
  effect: null,
  kind: 'boolean',
  unit: null,
  minimum: null,
  maximum: null,
  maxItems: null,
  maxLength: null,
  default: false,
  value: false,
  isDefault: true,
  revision: 0,
  updatedAt: null,
  updatedBy: null,
}
const runtime = {
  settings: [
    runtimeSetting,
    ...Array.from({ length: 12 }, (_, i) => ({
      ...runtimeSetting,
      key: `fixture.control${i}`,
      label: `Fixture control ${i}`,
    })),
    {
      ...runtimeSetting,
      key: 'mdm.appleBusiness.binding',
      group: 'apple-business',
      groupLabel: 'Apple Business',
      label: binding,
      kind: 'text',
      value: '',
      default: '',
    },
  ],
  features: [
    {
      id: 'fixture-policy',
      name: 'Fixture policy',
      state: 'off',
      detail: 'A synthetic feature.',
      settingKey: runtimeSetting.key,
      issue: null,
    },
  ],
  writeAvailable: true,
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

async function consolePage(t) {
  const page = await browser.newPage({
    serviceWorkers: 'block',
    viewport: { width: 1280, height: 720 },
    reducedMotion: 'reduce',
  })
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
            userId: '33333333-3333-4333-8333-333333333333',
            displayName: 'Fixture operator',
            role: 'owner',
            ownerAuthority: true,
            scope: 'general',
            capabilities: roles.owner,
            idleExpiresAt: '2099-01-01T01:00:00Z',
            absoluteExpiresAt: '2099-01-01T02:00:00Z',
          },
        })
      case runtimePath:
        return route.fulfill({ json: runtime })
      case '/api/v1/mdm/ade/token-status':
        return route.fulfill({
          json: {
            ...consoleAnswer(url.pathname, url),
            betaCatalogue: {
              status: 'available',
              observedAt: at,
              lastAttemptAt: at,
              programmes: Array.from({ length: 8 }, (_, i) => ({
                os: 'macOS',
                title: `Fixture pilot ${i}`,
              })),
            },
          },
        })
      case '/api/v1/dashboard':
        return route.fulfill({
          json: {
            ...consoleAnswer(url.pathname, url),
            dailyHistory: {
              asOf: '2026-12-10',
              items: [
                {
                  day: '2026-12-10',
                  metric: 'vulnerabilities',
                  dimension: 'open',
                  count: 0,
                  observedAt: at,
                },
              ],
            },
          },
        })
      default: {
        const json = consoleAnswer(url.pathname, url)
        return json === undefined
          ? route.fulfill({ status: 503, json: {} })
          : route.fulfill({ json })
      }
    }
  })
  return page
}

function mainAnchor(page, id) {
  return page.getByRole('main').locator(`[id="${id}"]`)
}

async function follow(page, link, href) {
  const documentStart = await page.evaluate(() => performance.timeOrigin)
  await link.click()
  await expect(page).toHaveURL(origin + href)
  expect(await page.evaluate(() => performance.timeOrigin)).toBe(documentStart)
}

for (const [label, href] of [
  ['Package storage', '/settings/features#package-storage'],
  ['Configuration repository token', '/settings/features#git-credential'],
  ['Configuration proposal token', '/settings/features#git-proposal-token'],
  ['GitHub webhook', '/settings/features#git-webhook'],
  [binding, '/settings#apple-business-connection'],
  ['Outbound email', '/settings/features#outbound-email'],
]) {
  test(`console fragments: ${href}`, { timeout: 30_000 }, async (t) => {
    const page = await consolePage(t)
    await page.goto(`${origin}/settings/all?q=${encodeURIComponent(label)}`)
    await follow(
      page,
      page.getByRole('link', { name: label, exact: true }),
      href,
    )
    const id = href.split('#')[1]
    const anchor = mainAnchor(page, id)
    // For the Apple Business section, check its heading rather than the much
    // taller form. Neither assertion scrolls the destination into view.
    const heading = label === binding ? anchor.getByRole('heading') : anchor
    await expect(heading).toBeVisible()
    await expect(
      heading,
      `#${id} should enter the console viewport`,
    ).toBeInViewport()
  })
}

test(
  'console fragments: the late findings trend',
  { timeout: 30_000 },
  async (t) => {
    const page = await consolePage(t)
    await page.goto(origin)
    const measure = page.getByRole('combobox', { name: /^Measure\b/u })
    await expect(
      measure,
      'Daily trends should offer a Measure selector',
    ).toBeVisible()
    await measure.selectOption({ label: 'Open vulnerabilities' })
    const link = page.getByRole('link', {
      name: 'See counts reported by each refresh',
      exact: true,
    })
    await expect(link).toBeVisible()

    const assessment = Promise.withResolvers()
    const isOverview = (url) =>
      url.origin === origin && url.pathname === overviewPath
    try {
      // Hold the assessment only after the Dashboard has offered its link.
      await page.route(isOverview, async (route) => {
        await assessment.promise
        const url = new URL(route.request().url())
        await route.fulfill({
          json: {
            ...consoleAnswer(overviewPath, url),
            refresh: {
              provider: 'osv',
              providerState: 'available',
              inventoryAsOf: at,
              providerAsOf: at,
              completedAt: at,
            },
          },
        })
      })
      const id = 'reported-findings-trend'
      await Promise.all([
        page.waitForRequest((request) => isOverview(new URL(request.url()))),
        follow(page, link, `/software/vulnerabilities#${id}`),
      ])
      const anchor = mainAnchor(page, id)
      await expect(
        page.getByRole('heading', { name: 'Vulnerabilities', exact: true }),
      ).toBeVisible()
      await expect(anchor).toHaveCount(0)
      assessment.resolve()
      await expect(anchor).toBeVisible()
      await expect(
        anchor,
        `#${id} should enter the console viewport`,
      ).toBeInViewport()
    } finally {
      assessment.resolve()
    }
  },
)

test(
  'console fragments: scrolling takes over while settings load',
  { timeout: 30_000 },
  async (t) => {
    const page = await consolePage(t)
    await page.goto(`${origin}/settings/all?q=Package+storage`)
    const settings = Promise.withResolvers()
    try {
      await page.route(`**${runtimePath}`, async (route) => {
        await settings.promise
        await route.fulfill({ json: runtime })
      })
      await follow(
        page,
        page.getByRole('link', { name: 'Package storage', exact: true }),
        '/settings/features#package-storage',
      )
      const content = page.getByRole('main').locator('#console-content')
      const anchor = mainAnchor(page, 'package-storage')
      await expect(anchor).toBeVisible()
      await expect(mainAnchor(page, 'setting-fixture.switch')).toHaveCount(0)
      await content.hover({ position: { x: 30, y: 100 } })
      const contentTop = () =>
        content.evaluate((element) => element.getBoundingClientRect().top)
      const before = await contentTop()
      await page.mouse.wheel(0, 100)
      await expect.poll(contentTop).toBeLessThan(before)
      settings.resolve()
      await expect(mainAnchor(page, 'setting-fixture.switch')).toBeVisible()
      await expect(anchor).not.toBeInViewport()
    } finally {
      settings.resolve()
    }
  },
)

test(
  'console fragments: a feature link still reveals a default setting in the changed-only view',
  { timeout: 30_000 },
  async (t) => {
    const page = await consolePage(t)
    await page.goto(`${origin}/settings/features#feature-fixture-policy`)
    await expect(mainAnchor(page, 'feature-fixture-policy')).toBeInViewport()
    await page.getByLabel('Show only settings I have changed').check()
    const row = mainAnchor(page, 'setting-fixture.switch')
    await expect(row).toHaveCount(0)
    await follow(
      page,
      page.getByRole('link', { name: 'Change the setting', exact: true }),
      '/settings/features#setting-fixture.switch',
    )
    await expect(row).toBeInViewport()
  },
)
