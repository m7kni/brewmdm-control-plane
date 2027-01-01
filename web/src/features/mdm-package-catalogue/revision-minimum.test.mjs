import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import catalogue from '../../../../internal/httpapi/testdata/mdm-package-catalogue/catalogue.json' with { type: 'json' }
import detail from '../../../../internal/httpapi/testdata/mdm-package-catalogue/item-detail.json' with { type: 'json' }
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

let server
let browser
let origin
const browserBudget = { timeout: 60_000 }
test.before(async () => {
  server = await preview({
    preview: { host: '127.0.0.1', port: 0, strictPort: true },
  })
  origin = `http://127.0.0.1:${server.httpServer.address().port}`
  browser = await chromium.launch({
    headless: true,
    timeout: 15_000,
    ...browserLaunchOptions(),
  })
}, browserBudget)
test.after(async () => {
  try {
    await browser?.close()
  } finally {
    await server?.close()
  }
}, browserBudget)

const base = '/api/v1/mdm/package-catalogue'
const itemPath = `${base}/items/${detail.item.id}`
const [unrecorded, original] = detail.revisions
const active = {
  ...original,
  minimumMacOS: '13.6.4',
  minimumMacOSSource: 'signed-distribution',
}
// These are different signed packages of the same app version, not title defaults.
const staged = {
  ...unrecorded,
  id: '44444444-4444-4444-8444-444444444443',
  number: 3,
  packageSha256: 'd'.repeat(64),
  minimumMacOS: '14.2',
  minimumMacOSSource: 'signed-distribution',
}
const ref = ({
  id,
  number,
  targetVersion,
  packageSha256,
  minimumMacOS,
  minimumMacOSSource,
}) => ({
  id,
  number,
  targetVersion,
  packageSha256,
  minimumMacOS,
  minimumMacOSSource,
})

async function openItem(t, item, readDetail) {
  const context = await browser.newContext({ serviceWorkers: 'block' })
  t.after(() => context.close())
  await context.route('**/*', async (route) => {
    const request = route.request()
    const url = new URL(request.url())
    if (url.origin !== origin || request.method() !== 'GET')
      return route.abort()
    const path = url.pathname
    if (!path.startsWith('/api/')) return route.continue()
    if (path === '/api/v1/session')
      return route.fulfill({
        // The console API client requires a CSRF cookie even for GETs.
        headers: {
          'Set-Cookie':
            '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
        },
        json: {
          authenticated: true,
          userId: original.admittedByUserId,
          displayName: 'Fixture operator',
          role: 'auditor',
          ownerAuthority: false,
          capabilities: ['fleet.read'],
          scope: 'general',
          idleExpiresAt: '2099-01-01T01:00:00Z',
          absoluteExpiresAt: '2099-01-01T02:00:00Z',
        },
      })
    if (path === base)
      return route.fulfill({
        json: { ...catalogue, items: [item], curatedTitles: [] },
      })
    if (path === itemPath) {
      const response = readDetail(url.searchParams.get('revisionsBefore'))
      return response === null
        ? route.fulfill({ status: 503 })
        : route.fulfill({ json: { ...detail, item, ...response } })
    }
    if (path === `${itemPath}/curated-policy`)
      return route.fulfill({
        json: { policy: 'manual', curatedTitleId: null, policyChangeId: null },
      })
    return route.fulfill({ status: 404 })
  })
  const page = await context.newPage()
  await page.goto(`${origin}/software`)
  await page.locator('#console-content').waitFor({ timeout: 20_000 })
  await page
    .getByRole('button', { name: 'Catalogue pages', exact: true })
    .click()
  await page
    .getByRole('navigation', { name: 'Software navigation', exact: true })
    .getByRole('link', { name: 'Signed packages', exact: true })
    .click()
  await expect(page).toHaveURL(/\/library\/signed-packages$/u)
  await page.getByRole('link', { name: item.displayName, exact: true }).click()
  return page
}

test(
  'signed revision minimum follows the exact package across history pages',
  browserBudget,
  async (t) => {
    let failOlderRead = true
    const item = { ...detail.item, activeRevision: ref(active) }
    const page = await openItem(t, item, (before) => {
      if (before === null)
        return { revisions: [staged], nextRevisionsBefore: 3 }
      if (before === '3' && !failOlderRead)
        return { revisions: [unrecorded, active], nextRevisionsBefore: null }
      return null
    })
    const summary = page.getByText(
      'Active revision macOS minimum: 13.6.4 (signed Distribution)',
      { exact: true },
    )
    const revisions = page.getByRole('region', {
      name: `Revisions of ${item.displayName}`,
      exact: true,
    })
    const cell = (revision, name) =>
      revisions
        .getByRole('row')
        .filter({
          has: page.getByRole('cell', {
            name: new RegExp(`^${revision}( Active)?$`, 'u'),
          }),
        })
        .getByRole('cell', { name, exact: true })
    await expect(
      page.getByText('Active catalogue version: 1.2.3 (revision 1)', {
        exact: true,
      }),
    ).toBeVisible()
    await expect(
      summary,
      'The promoted revision must show its own verified macOS minimum before its history row loads',
    ).toBeVisible()
    await expect(cell(3, '14.2 (signed Distribution)')).toBeVisible()
    await expect(cell(1, '13.6.4 (signed Distribution)')).toHaveCount(0)

    const older = page.getByRole('button', { name: 'Load more revisions' })
    await older.click()
    await expect(
      page.getByText(/The older revisions could not be loaded/u),
    ).toBeVisible()
    await expect(summary).toBeVisible()
    await expect(cell(3, '14.2 (signed Distribution)')).toBeVisible()

    failOlderRead = false
    await older.click()
    await expect(cell(1, '13.6.4 (signed Distribution)')).toBeVisible()
    await expect(cell(2, 'Unknown')).toBeVisible()
    await expect(cell(3, '14.2 (signed Distribution)')).toBeVisible()
    await expect(summary).toBeVisible()
  },
)

test(
  'signed revision minimum distinguishes unknown evidence from no loaded revision',
  browserBudget,
  async (t) => {
    let ready = false
    const item = { ...detail.item, activeRevision: ref(original) }
    const page = await openItem(t, item, () =>
      ready ? { revisions: [original] } : null,
    )
    const summary = page.getByText(/^Active revision macOS minimum:/u)
    const retry = page.getByRole('button', { name: 'Retry the catalogue item' })
    await expect(retry).toBeVisible()
    await expect(summary).toHaveCount(0)
    ready = true
    await retry.click()
    await expect(summary).toHaveText('Active revision macOS minimum: Unknown')

    const empty = await openItem(t, { ...item, activeRevision: null }, () => ({
      revisions: [],
      promotions: [],
    }))
    await expect(
      empty.getByText('Active catalogue version: none promoted', {
        exact: true,
      }),
    ).toBeVisible()
    await expect(empty.getByText(/No revisions yet/u)).toBeVisible()
    await expect(
      empty.getByText(/^Active revision macOS minimum:/u),
    ).toHaveCount(0)
  },
)
