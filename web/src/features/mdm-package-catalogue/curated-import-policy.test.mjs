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
const policyPath = `${itemPath}/curated-policy`
const revisionsPath = `${itemPath}/revisions`
const title = 'example-tool'
const firstChange = '77777777-7777-4777-8777-777777777771'
const secondChange = '77777777-7777-4777-8777-777777777772'
const withdrawal = '77777777-7777-4777-8777-777777777773'
const manual = { policy: 'manual', curatedTitleId: null, policyChangeId: null }
const following = {
  policy: 'follow-latest',
  curatedTitleId: title,
  policyChangeId: firstChange,
}
const imported = {
  ...detail.revisions[0],
  targetVersion: '1.2.4',
  active: true,
  approval: detail.revisions[1].approval,
}

async function fixture(
  t,
  { owner = true, active = true, reviewed = true } = {},
) {
  const context = await browser.newContext({
    serviceWorkers: 'block',
    viewport: { width: 1440, height: 1000 },
    reducedMotion: 'reduce',
  })
  t.after(() => context.close())
  const page = await context.newPage()
  const state = {
    policy: manual,
    fresh: false,
    failRead: false,
    importConflict: false,
    promoted: false,
    reviewed,
  }
  const writes = []
  let nonce = ''
  await page.addInitScript(() => {
    Object.defineProperty(window, 'open', {
      value: () => ({
        closed: false,
        location: {
          set href(_url) {
            document.documentElement.dataset.fixtureStepUp = 'started'
          },
        },
        close() {},
      }),
    })
  })
  await context.route('**/*', async (route) => {
    const request = route.request()
    const url = new URL(request.url())
    if (url.origin !== origin) return route.abort()
    const path = url.pathname
    const method = request.method()
    if (!path.startsWith('/api/'))
      return method === 'GET' ? route.continue() : route.abort()
    if (method === 'GET') {
      if (path === '/api/v1/session')
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId: imported.admittedByUserId,
            displayName: 'Fixture operator',
            // Owner-like role names do not establish Owner authority.
            role: 'owner',
            ownerAuthority: owner,
            capabilities: [
              'fleet.read',
              'operations.create',
              'software.manage',
            ],
            scope: 'general',
            idleExpiresAt: '2099-01-01T01:00:00Z',
            absoluteExpiresAt: '2099-01-01T02:00:00Z',
          },
        })
      if (path === '/api/v1/session/step-up')
        return route.fulfill({
          json: {
            method: 'identity-provider',
            elevatedUntil: state.fresh
              ? new Date(Date.now() + 300_000).toISOString()
              : null,
            windowSeconds: 300,
          },
        })
      const item = {
        ...detail.item,
        activeRevision: !active
          ? null
          : state.promoted
            ? {
                id: imported.id,
                number: imported.number,
                targetVersion: imported.targetVersion,
                packageSha256: imported.packageSha256,
                minimumMacOS: imported.minimumMacOS,
                minimumMacOSSource: imported.minimumMacOSSource,
              }
            : detail.item.activeRevision,
      }
      if (path === base)
        return route.fulfill({
          json: {
            ...catalogue,
            items: [item],
            curatedTitles: state.reviewed ? catalogue.curatedTitles : [],
          },
        })
      if (path === itemPath)
        return route.fulfill({
          json: {
            ...detail,
            item,
            revisions: !active
              ? []
              : state.promoted
                ? [imported, { ...detail.revisions[1], active: false }]
                : detail.revisions,
            promotions: !active
              ? []
              : state.promoted
                ? [
                    {
                      revisionId: imported.id,
                      previousRevisionId: detail.item.activeRevision.id,
                      promotedAt: imported.admittedAt,
                      promotedByUserId: imported.admittedByUserId,
                    },
                    ...detail.promotions,
                  ]
                : detail.promotions,
          },
        })
      if (path === policyPath)
        return state.failRead
          ? route.fulfill({ status: 503 })
          : route.fulfill({ json: state.policy })
      if (path === `${itemPath}/release-source`)
        return route.fulfill({
          json: {
            customHost: reviewed ? null : 'packages.example.test',
            checks: [],
          },
        })
      return route.fulfill({ status: 404 })
    }
    if (method !== 'POST') return route.abort()
    const body = request.postDataJSON()
    if (path === '/api/v1/session/step-up/identity-provider/start') {
      nonce = body.returnNonce
      return route.fulfill({
        json: {
          attemptRef: firstChange,
          authorizationUrl: 'https://idp.example.test/authorize',
        },
      })
    }
    writes.push({ path, body })
    expect(request.headers()['x-csrf-token']).toBe('fixture')
    expect(request.headers()['idempotency-key']).toBeUndefined()
    if (path === policyPath && !owner)
      return route.fulfill({ status: 403, json: { error: 'forbidden' } })
    if (
      !state.fresh &&
      (path === policyPath || state.policy.policy === 'follow-latest')
    )
      return route.fulfill({ status: 403, json: { error: 'step-up-required' } })
    if (path === policyPath) {
      if (body.expectedPolicyChangeId !== state.policy.policyChangeId)
        return route.fulfill({ status: 409, json: { error: 'invalid-state' } })
      state.policy =
        body.policy === 'manual'
          ? { ...manual, policyChangeId: withdrawal }
          : following
      return route.fulfill({ json: state.policy })
    }
    if (path === revisionsPath) {
      if (state.importConflict) {
        state.policy = { ...manual, policyChangeId: withdrawal }
        return route.fulfill({ status: 409, json: { error: 'invalid-state' } })
      }
      if (state.policy.policy === 'manual')
        return route.fulfill({ json: detail.revisions[0] })
      state.promoted = true
      return route.fulfill({ json: imported })
    }
    return route.abort()
  })
  const signInPrompt = page.getByRole('dialog', {
    name: 'Confirm with your identity provider',
  })
  return {
    page,
    state,
    writes,
    signInPrompt,
    async confirmStepUp() {
      nonce = ''
      await page.evaluate(() => {
        delete document.documentElement.dataset.fixtureStepUp
      })
      await signInPrompt
        .getByRole('button', { name: 'Continue to identity provider' })
        .click()
      await expect(page.locator('html')).toHaveAttribute(
        'data-fixture-step-up',
        'started',
      )
      await expect.poll(() => nonce).not.toBe('')
      state.fresh = true
      await page.evaluate((value) => {
        const channel = new BroadcastChannel('brewmdm-step-up')
        channel.postMessage({
          type: 'brewmdm-step-up',
          result: 'confirmed',
          nonce: value,
        })
        channel.close()
      }, nonce)
      await expect(signInPrompt).toBeHidden()
    },
    async open() {
      await page.goto(`${origin}/software`)
      await page
        .locator('#console-content')
        .waitFor({ state: 'visible', timeout: 20_000 })
      const tabs = page.getByRole('navigation', {
        name: 'Software navigation',
        exact: true,
      })
      await page
        .getByRole('button', { name: 'Catalogue pages', exact: true })
        .click()
      await tabs
        .getByRole('link', { name: 'Signed packages', exact: true })
        .click()
      await expect(page).toHaveURL(/\/library\/signed-packages$/u)
      await page
        .getByRole('link', { name: detail.item.displayName, exact: true })
        .click()
      await expect(
        page.getByRole('heading', {
          name: detail.item.displayName,
          exact: true,
        }),
      ).toBeVisible()
    },
  }
}

const controls = (page) => {
  const dialog = page.getByRole('dialog', {
    name: 'Change curated import policy',
  })
  return {
    region: page.getByRole('region', { name: 'Curated import policy' }),
    change: page.getByRole('button', { name: 'Change curated import policy' }),
    dialog,
    picker: dialog.getByLabel('New policy'),
    save: dialog.getByRole('button', { name: 'Save policy' }),
    importLatest: page.getByRole('button', {
      name: 'Check and import latest release',
    }),
  }
}

test(
  'curated policy confirms Owner consent in place and reports the imported revision',
  browserBudget,
  async (t) => {
    const view = await fixture(t)
    const { page } = view
    const choice = controls(page)
    await view.open()
    await expect(
      choice.region,
      'Signed packages must expose the current curated import policy',
    ).toContainText('Current policy: Manual approval')
    await choice.importLatest.click()
    await expect(
      page.getByText(/Approve it before it can be promoted/u),
    ).toBeVisible()
    expect(view.writes).toEqual([
      { path: revisionsPath, body: { curatedTitleId: title } },
    ])
    const itemURL = page.url()
    await choice.change.click()
    await expect(choice.picker).toHaveValue('')
    await expect(choice.save).toBeDisabled()
    await expect(choice.dialog).toContainText(
      /Assignments that follow the active revision/u,
    )
    await expect(choice.dialog).toContainText(
      /Fixed assignments and offers keep their chosen revision/u,
    )
    await expect(choice.dialog).toContainText(
      /Scheduled checks never approve or promote/u,
    )
    await choice.picker.selectOption('follow-latest')
    await choice.save.click()
    await expect(view.signInPrompt).toBeVisible()
    const enable = {
      path: policyPath,
      body: {
        policy: 'follow-latest',
        curatedTitleId: title,
        expectedPolicyChangeId: null,
      },
    }
    expect(view.writes.at(-1)).toEqual(enable)
    expect(view.state.policy).toEqual(manual)
    await view.signInPrompt
      .getByRole('button', { name: 'Cancel', exact: true })
      .click()
    await expect(choice.dialog.getByRole('alert')).toContainText(
      /confirmation/u,
    )
    expect(view.writes.filter(({ path }) => path === policyPath)).toEqual([
      enable,
    ])
    await choice.save.click()
    await view.confirmStepUp()
    await expect(choice.region).toContainText(
      'Current policy: Follow latest verified release',
    )
    expect(view.writes.filter(({ path }) => path === policyPath)).toEqual([
      enable,
      enable,
      enable,
    ])
    expect(view.state.promoted).toBe(false)

    view.state.fresh = false
    await choice.importLatest.click()
    await expect(view.signInPrompt).toBeVisible()
    expect(view.state.promoted).toBe(false)
    await view.confirmStepUp()
    await expect(
      page.getByText(/Revision 2.*approved and is now active/u),
    ).toBeVisible()
    await expect(
      page.getByText('Active catalogue version: 1.2.4 (revision 2)'),
    ).toBeVisible()
    await expect(page).toHaveURL(itemURL)
    expect(view.writes.slice(-2)).toEqual(
      Array.from({ length: 2 }, () => ({
        path: revisionsPath,
        body: { curatedTitleId: title },
      })),
    )
    view.state.importConflict = true
    await choice.importLatest.click()
    await expect(page.getByText(/The import did not advance/u)).toBeVisible()
    await expect(choice.region).toContainText('Current policy: Manual approval')
    await expect(
      page.getByText('Active catalogue version: 1.2.4 (revision 2)'),
    ).toBeVisible()
  },
)

test(
  'curated policy reloads on conflict and withdraws a removed feed with the saved title',
  browserBudget,
  async (t) => {
    const view = await fixture(t)
    const choice = controls(view.page)
    view.state.fresh = true
    await view.open()
    await expect(choice.region).toContainText('Current policy: Manual approval')
    await choice.change.click()
    await choice.picker.selectOption('follow-latest')
    // Another Owner chose follow-latest, but the refreshed catalogue no longer ships the feed.
    view.state.policy = { ...following, policyChangeId: secondChange }
    view.state.reviewed = false
    await choice.save.click()
    await expect(choice.region).toContainText(
      'Current policy: Follow latest verified release',
    )
    await expect(choice.region.getByRole('alert')).toContainText(
      /Review the current policy/u,
    )
    await expect(choice.importLatest).toHaveCount(0)
    await choice.change.click()
    await expect(choice.picker).toHaveValue('')
    await choice.picker.selectOption('manual')
    await choice.save.click()
    await expect(choice.dialog).toBeHidden()
    expect(view.state.policy).toEqual({ ...manual, policyChangeId: withdrawal })
    expect(view.writes.at(-1)).toEqual({
      path: policyPath,
      body: {
        policy: 'manual',
        curatedTitleId: title,
        expectedPolicyChangeId: secondChange,
      },
    })
    expect(view.state.promoted).toBe(false)
  },
)

test(
  'curated policy fails closed on unreadable state and never offers consent to an Admin',
  browserBudget,
  async (t) => {
    const view = await fixture(t, { owner: false })
    const choice = controls(view.page)
    view.state.failRead = true
    await view.open()
    await expect(choice.region).toContainText(
      'Current policy could not be read',
    )
    await expect(choice.importLatest).toBeDisabled()
    await expect(choice.change).toHaveCount(0)
    view.state.failRead = false
    await choice.region.getByRole('button', { name: 'Retry policy' }).click()
    await expect(choice.region).toContainText('Current policy: Manual approval')
    await expect(choice.importLatest).toBeEnabled()
    await expect(choice.change).toHaveCount(0)
    expect(view.writes).toEqual([])
  },
)

test(
  'curated policy does not offer advancement without a promoted baseline',
  browserBudget,
  async (t) => {
    const view = await fixture(t, { active: false })
    const choice = controls(view.page)
    await view.open()
    await expect(choice.region).toContainText('Current policy: Manual approval')
    await expect(choice.change).toHaveCount(0)
    await expect(choice.importLatest).toBeEnabled()
  },
)

test(
  'curated policy does not replace the saved custom source',
  browserBudget,
  async (t) => {
    const view = await fixture(t, { reviewed: false })
    const { page } = view
    const choice = controls(page)
    await view.open()
    await expect(
      page.getByText('packages.example.test', { exact: false }).first(),
    ).toBeVisible()
    await expect(choice.region).toHaveCount(0)
    await expect(choice.change).toHaveCount(0)
    expect(view.writes).toEqual([])
  },
)
