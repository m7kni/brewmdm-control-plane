import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

function setting(key, label, scope, group = 'push-certificate') {
  return {
    key,
    label,
    scope,
    group,
    groupLabel:
      group === 'push-certificate' ? 'Push certificate' : 'Maintenance',
    description: 'A synthetic runtime setting.',
    effect: null,
    kind: 'integer',
    unit: 'seconds',
    minimum: null,
    maximum: null,
    maxItems: null,
    maxLength: null,
    default: 604800,
    value: 86400,
    isDefault: false,
    revision: 1,
    updatedAt: null,
    updatedBy: null,
  }
}

const editable = setting(
  'fixture.interval',
  'Alpha fixture setting',
  'Whole fleet',
)
const restricted = {
  ...setting(
    'mdm.push.signingEndpoint',
    'Zulu fixture setting',
    'Per certificate',
  ),
  kind: 'text',
  unit: null,
  default: '',
  value: '',
  isDefault: true,
  revision: 0,
}
const settings = [
  restricted,
  editable,
  setting('other.excluded', 'Unrelated setting', 'Whole fleet'),
  setting(
    'fixture.second',
    'Second fixture setting',
    'This server',
    'database-maintenance',
  ),
  setting(
    'fixture.first',
    'First fixture setting',
    'This server',
    'database-maintenance',
  ),
]

test(
  'browser: Settings sorts filtered domain tables and keeps the editor and access after refresh',
  { timeout: 60_000 },
  async () => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, hmr: false },
    })
    let browser
    try {
      await server.listen()
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const context = await browser.newContext({ serviceWorkers: 'block' })
      const page = await context.newPage()
      await page.setViewportSize({ width: 1440, height: 900 })
      await page.emulateMedia({ colorScheme: 'light' })
      page.setDefaultTimeout(7_500)
      const repository = {
        ...restricted,
        key: 'fleet.git.repository',
        group: 'configuration-git',
        groupLabel: 'Configuration from Git',
        label: 'Configuration repository',
        value: 'example/config',
        isDefault: false,
        followsDefault: false,
        revision: 1,
      }
      const moreSettings = Array.from({ length: 100 }, (_, index) =>
        setting(
          `sample.numeric${index}`,
          `Example control ${index}`,
          'This server',
          'maintenance-sample',
        ),
      )
      const features = Array.from({ length: 70 }, (_, index) => ({
        id: `sample-${index}`,
        name: `Sample feature ${index}`,
        detail: 'A representative optional feature.',
        state: index % 2 === 0 ? 'on' : 'unavailable',
        issue: null,
        settingKey: index === 0 ? editable.key : null,
      }))
      await context.route('**/*', (route) => {
        const request = route.request()
        const url = new URL(request.url())
        if (url.origin !== origin) return route.abort()
        if (!url.pathname.startsWith('/api/')) return route.continue()
        if (
          request.method() === 'PUT' &&
          url.pathname === `/api/v1/settings/runtime/${repository.key}`
        ) {
          repository.value = request.postDataJSON().value
          repository.revision++
          return route.fulfill({ json: { setting: repository } })
        }
        if (request.method() === 'GET') {
          if (url.pathname === '/api/v1/settings/git-proposal-token')
            return route.fulfill({
              json: {
                revision: 1,
                saved: true,
                needsReplacement: repository.value !== 'example/config',
              },
            })
          if (url.pathname === '/api/v1/session')
            return route.fulfill({
              headers: {
                'Set-Cookie':
                  '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
              },
              json: {
                authenticated: true,
                userId: '11111111-1111-4111-8111-111111111111',
                displayName: 'Fixture operator',
                role: 'custom',
                ownerAuthority: false,
                capabilities: [
                  'governance.read',
                  'governance.mutate',
                  'operations.read',
                ],
                scope: 'general',
                idleExpiresAt: '2099-01-01T12:00:00Z',
                absoluteExpiresAt: '2099-01-01T13:00:00Z',
              },
            })
          if (url.pathname === '/api/v1/settings/runtime')
            return route.fulfill({
              json: {
                settings: [...settings, repository, ...moreSettings],
                features,
                writeAvailable: true,
              },
            })
        }
        return route.fulfill({ status: 404, json: { error: 'not-found' } })
      })

      // Setup also reads runtime settings. Wait for the All settings read.
      const waitForDirectoryRead = () =>
        page.waitForResponse(
          (response) =>
            response.url() === `${origin}/api/v1/settings/runtime` &&
            response.ok() &&
            response.request().headers()['referer']?.split('?')[0] ===
              `${origin}/settings/all`,
        )
      await page.goto(`${origin}/settings`, { waitUntil: 'commit' })
      await Promise.all([
        waitForDirectoryRead(),
        page
          .getByRole('main')
          .getByRole('link', { name: 'All settings', exact: true })
          .click({ timeout: 12_000 }),
      ])
      await expect(
        page.getByRole('heading', { name: 'All settings' }),
      ).toBeVisible()
      const categories = page.getByRole('navigation', {
        name: 'Settings categories',
      })
      await expect(
        categories.getByRole('link', { name: /^Connections/ }),
      ).toBeVisible()
      await expect(
        categories.getByRole('link', { name: /^Governance/ }),
      ).toBeVisible()
      await expect(page.getByRole('table')).toHaveCount(0)
      const content = page.locator('#console-content')
      const height = () => content.evaluate((element) => element.scrollHeight)
      const directoryHeight = await height()
      await expect(
        content.getByRole('searchbox', { name: 'Find a setting' }),
      ).toBeInViewport()
      await expect(page.locator('html')).toHaveCSS('color-scheme', 'light')

      const account = page
        .locator('.session-menu summary')
        .filter({ hasText: 'Fixture operator' })
      await account.click()
      await page
        .getByRole('group', { name: 'Appearance preference' })
        .getByRole('button', { name: 'Dark', exact: true })
        .click()
      await page
        .getByRole('group', { name: 'Display density' })
        .getByRole('button', { name: 'Comfortable', exact: true })
        .click()
      await expect(page.locator('html')).toHaveCSS('color-scheme', 'dark')
      await expect(page.locator('html')).toHaveAttribute(
        'data-density',
        'comfortable',
      )
      await account.click()

      await page.goto(`${origin}/settings/features`)
      const featureRows = content
        .getByRole('table', { name: 'Features on this server' })
        .locator('tbody tr')
      await expect(featureRows).toHaveCount(8)
      const featureHeight = await height()
      // Feature status opens a setting by fragment, without a focus parameter.
      const action = featureRows
        .first()
        .locator('a[href="/settings/features#setting-' + editable.key + '"]')
      await action.click({ timeout: 6000 })
      const field = page.getByLabel(editable.label, { exact: true })
      await field.fill('4')
      await page.goBack()
      const guard = page.getByRole('dialog', {
        name: 'Discard unsaved changes?',
      })
      await expect(guard).toBeVisible()
      await guard.getByRole('button', { name: 'Keep editing' }).click()
      await expect(guard).toBeHidden()
      await expect(page).toHaveURL(
        origin + '/settings/features#setting-' + editable.key,
      )
      await expect(field).toHaveValue('4')
      await page.goBack()
      await expect(guard).toBeVisible()
      await guard.getByRole('button', { name: 'Discard', exact: true }).click()
      await expect(featureRows).toHaveCount(8)
      await content.getByRole('button', { name: 'Next', exact: true }).click()
      await expect(featureRows.first()).toContainText('Sample feature 8')
      await page.goto(`${origin}/settings/features#feature-sample-69`)
      await expect(featureRows).toHaveCount(1)
      await expect(featureRows.first()).toContainText('Sample feature 69')
      await expect(featureRows.first()).toContainText('Unavailable')
      await page.goto(`${origin}/settings/all`)
      await page.setViewportSize({ width: 390, height: 844 })
      await expect(
        categories.getByRole('link', { name: /^Connections/ }),
      ).toBeInViewport()
      await expect(page.locator('html')).toHaveCSS('color-scheme', 'dark')
      await expect(page.locator('html')).toHaveAttribute(
        'data-density',
        'comfortable',
      )
      const overflow = () =>
        content.evaluate((element) => element.scrollWidth > element.clientWidth)
      assert.equal(await overflow(), false)
      await page.setViewportSize({ width: 1440, height: 900 })
      console.log(
        `Settings synthetic heights (1440 × 900) directory ${directoryHeight}px, feature status ${featureHeight}px, ${moreSettings.length + settings.length + 1} settings and ${features.length} features`,
      )
      assert.ok(directoryHeight < 900)
      assert.ok(featureHeight < 1100)

      const search = page.getByRole('searchbox', { name: 'Find a setting' })
      await search.fill('APNs')
      await expect(
        page.getByText('No matching setting', { exact: true }),
      ).toBeVisible()
      await expect(
        page.locator('#console-content a[href="/settings/mdm-onboarding"]'),
      ).toHaveCount(0)
      for (const [term, href] of [
        ['FileVault', '/library/configuration/import'],
        [
          'Platform SSO',
          '/settings/features#setting-mdm.ade.platformSso.tenant',
        ],
      ]) {
        await search.fill(term)
        await expect(
          page.locator(`#console-content a[href="${href}"]`).first(),
        ).toBeVisible()
        await expect(categories).toHaveCount(0)
      }
      for (const term of ['package assignment', 'App Store assignment']) {
        await search.fill(term)
        const proposal = page.getByRole('link', {
          name: 'Configuration proposal token',
          exact: true,
        })
        await expect(proposal).toHaveAttribute(
          'href',
          '/settings/features#git-proposal-token',
        )
        await expect(
          page.getByRole('row').filter({ has: proposal }),
        ).toContainText(
          'pull requests for dynamic groups, package assignments and App Store assignments',
        )
      }
      await search.fill('fixture setting')
      const enrolment = page.getByRole('table', {
        name: 'Enrolment and Apple setup settings',
      })
      const maintenance = page.getByRole('table', {
        name: 'Maintenance and retention settings',
      })
      const enrolmentLinks = enrolment.getByRole('link')
      const maintenanceLinks = maintenance.getByRole('link')
      const sortBy = (table, name) =>
        table
          .getByRole('columnheader', { name, exact: true })
          .getByRole('button')
      await expect(enrolmentLinks).toHaveText([
        restricted.label,
        editable.label,
      ])
      await expect(maintenanceLinks).toHaveText([
        'Second fixture setting',
        'First fixture setting',
      ])

      await search.fill('fixture setti')
      await expect(search).toHaveValue('fixture setti')
      // Deliver both text edits before the router can commit the first change.
      await search.evaluate((input) => {
        input.setSelectionRange(input.value.length, input.value.length)
        document.execCommand('insertText', false, 'n')
        document.execCommand('insertText', false, 'g')
      })
      await expect(page).toHaveURL(
        (url) => url.searchParams.get('q') === 'fixture setting',
      )
      await expect(search).toHaveValue('fixture setting')

      await sortBy(enrolment, 'Setting').click()
      await expect(enrolmentLinks).toHaveText([
        editable.label,
        restricted.label,
      ])
      await sortBy(enrolment, 'Covers').click()
      await expect(enrolmentLinks).toHaveText([
        restricted.label,
        editable.label,
      ])
      await sortBy(enrolment, 'Access').click()
      await expect(enrolmentLinks).toHaveText([
        editable.label,
        restricted.label,
      ])
      await sortBy(enrolment, 'Access').click()
      await expect(enrolmentLinks).toHaveText([
        restricted.label,
        editable.label,
      ])
      await expect(maintenanceLinks).toHaveText([
        'Second fixture setting',
        'First fixture setting',
      ])
      await sortBy(maintenance, 'Setting').click()
      await expect(maintenanceLinks).toHaveText([
        'First fixture setting',
        'Second fixture setting',
      ])
      await expect(enrolmentLinks).toHaveText([
        restricted.label,
        editable.label,
      ])

      await search.fill('no matching control')
      await expect(
        page.getByText('No matching setting', { exact: true }),
      ).toBeVisible()
      await search.fill('fixture setting')
      await expect(maintenanceLinks).toHaveText([
        'First fixture setting',
        'Second fixture setting',
      ])
      await Promise.all([waitForDirectoryRead(), page.reload()])
      await expect(search).toHaveValue('fixture setting')
      await expect(
        enrolment.getByRole('columnheader', { name: 'Access' }),
      ).toHaveAttribute('aria-sort', 'descending')
      await expect(enrolmentLinks).toHaveText([
        restricted.label,
        editable.label,
      ])
      await expect(maintenanceLinks).toHaveText([
        'First fixture setting',
        'Second fixture setting',
      ])
      await expect(
        enrolment.getByRole('row').filter({ hasText: restricted.label }),
      ).toContainText('View only')
      const editableRow = enrolment
        .getByRole('row')
        .filter({ hasText: editable.label })
      await expect(editableRow).toContainText('Can change')
      await expect(editableRow).toContainText('1 day')
      await expect(editableRow).toContainText('Default: 7 days')
      let webhookRevision = 0
      await page.route('**/api/v1/settings/git-webhook', (route) => {
        const request = route.request()
        if (request.method() === 'PUT') {
          if (request.postDataJSON().expectedRevision !== webhookRevision)
            return route.fulfill({ status: 409 })
          webhookRevision++
          return route.fulfill({
            json: {
              revision: webhookRevision,
              saved: true,
              secret: 'synthetic-webhook-placeholder',
            },
          })
        }
        if (webhookRevision === 1) return route.fulfill({ status: 503 })
        return route.fulfill({
          json: { revision: webhookRevision, saved: webhookRevision > 0 },
        })
      })
      await editableRow.getByRole('link', { name: editable.label }).click()
      await expect(page).toHaveURL(
        `${origin}/settings/features#setting-${editable.key}`,
      )
      await expect(
        page.getByLabel(editable.label, { exact: true }),
      ).toBeEditable()
      const editorHeight = await height()
      assert.ok(editorHeight < 1100)
      console.log(
        `Settings synthetic height for focused runtime editor ${editorHeight}px`,
      )
      await page.setViewportSize({ width: 390, height: 844 })
      assert.equal(await overflow(), false)
      await expect(
        page.getByLabel(editable.label, { exact: true }),
      ).toBeVisible()
      await page.setViewportSize({ width: 1440, height: 900 })

      const related = page.getByRole('navigation', { name: 'Related settings' })
      const peer = related.getByRole('link', { name: restricted.label })
      const value = page.getByLabel(editable.label, { exact: true })
      await value.fill('2')
      await peer.click()
      const blocker = page.getByRole('dialog', {
        name: 'Discard unsaved changes?',
      })
      await expect(blocker).toBeVisible()
      await blocker.getByRole('button', { name: 'Keep editing' }).click()
      await expect(value).toHaveValue('2')
      const cancelEdit = page.getByRole('button', { name: 'Cancel edit' })
      await cancelEdit.click()
      await expect(cancelEdit).toHaveCount(0)
      await expect(page.getByTestId('runtime-settings-drafts')).toHaveCount(0)
      await value.fill('3')
      await page.getByRole('link', { name: 'Back to settings results' }).click()
      await expect(blocker).toBeVisible()
      await blocker.getByRole('button', { name: 'Discard and leave' }).click()
      await expect(search).toHaveValue('fixture setting')
      await expect(maintenanceLinks).toHaveText([
        'First fixture setting',
        'Second fixture setting',
      ])
      await page.getByRole('link', { name: restricted.label }).click()
      await expect(
        page.getByLabel(restricted.label, { exact: true }),
      ).toBeDisabled()
      await expect(
        page.getByRole('button', { name: 'Save', exact: true }),
      ).toHaveCount(0)

      await page.goto(`${origin}/settings/features#git-proposal-token`)
      await expect(
        page.getByText('Anyone with this token can', { exact: false }),
      ).toContainText(
        'Anyone with this token can change repository files and open or merge pull requests where repository rules allow.',
      )
      await expect(
        page.getByText('BrewMDM only creates a new branch', { exact: false }),
      ).toContainText(
        'BrewMDM only creates a new branch, commits the edit there and opens a pull request. It never writes to the saved branch or merges.',
      )
      await page.goto(`${origin}/settings/features#git-webhook`)
      const button = (name) => page.getByRole('button', { name, exact: true })
      await button('Create webhook secret').click()
      const partial = page.getByRole('heading', { name: 'Refresh is partial' })
      await expect(partial).toBeVisible()
      await expect(button('Copy secret')).toBeVisible()
      await expect(button('Copy payload URL')).toBeVisible()
      await expect(button('Create webhook secret')).toHaveCount(0)

      // A second administrator replaced it before this read recovered.
      webhookRevision++
      await page
        .getByRole('status')
        .filter({ has: partial })
        .getByRole('button', { name: 'Try again' })
        .click()
      await expect(partial).toHaveCount(0)
      await expect(button('Replace secret')).toBeVisible()
      await expect(button('Copy secret')).toHaveCount(0)

      await page.goto(`${origin}/settings/features#setting-${repository.key}`)
      const tokenSaved = page.getByText(
        'A token is saved. It cannot be shown again.',
      )
      await expect(tokenSaved).toBeVisible()
      const row = page.locator(`[data-setting-key="${repository.key}"]`)
      await row.getByLabel(repository.label).fill('example/another')
      await expect(tokenSaved).toBeVisible()
      await row.getByRole('button', { name: 'Save', exact: true }).click()
      const replace = page.getByText(
        'The repository has changed. Enter the proposal token again for this repository.',
      )
      await expect(replace).toBeVisible()
      await expect(tokenSaved).toHaveCount(0)
      await page.reload()
      await expect(replace).toBeVisible()
      await expect(
        page.getByRole('button', { name: 'Remove proposal token' }),
      ).toBeVisible()
    } finally {
      try {
        await browser?.close()
      } finally {
        await server.close()
      }
    }
  },
)
