import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import catalogue from '../../../../internal/httpapi/testdata/mdm-package-catalogue/catalogue.json' with { type: 'json' }
import detail from '../../../../internal/httpapi/testdata/mdm-package-catalogue/item-detail.json' with { type: 'json' }
import requests from '../../../../internal/httpapi/testdata/mdm-package-catalogue/self-service-requests.json' with { type: 'json' }
import roleCapabilities from '../../../e2e/fixtures/role-capabilities.json' with { type: 'json' }

const base = '/api/v1/mdm/package-catalogue'
const userId = '11111111-1111-4111-8111-111111111111'
const [feed, archive] = catalogue.curatedTitles
const upload = {
  ...archive,
  id: 'example-upload',
  displayName: 'Example Upload',
  installerIdentifier: 'com.example.upload.pkg',
  targetBundleIdentifier: 'com.example.upload',
  nonFeed: {
    ...archive.nonFeed,
    intake: 'customer-upload',
    enterpriseAlternative: 'Deploy the IT installer with managed settings.',
  },
}
const item = {
  ...catalogue.items[0],
  displayName: 'Renamed archive item',
  installerIdentifier: archive.installerIdentifier,
  targetBundleIdentifier: archive.targetBundleIdentifier,
  activeRevision: null,
}
const itemPath = `${base}/items/${item.id}`
const target = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
const legacy = {
  id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
  itemId: item.id,
  targetKind: 'enrolment',
  targetId: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
  versionPolicy: 'follow-approved',
  revisionId: null,
  mode: 'update-only',
  releaseDelayDays: 2,
  deadlineDays: 3,
  createdAt: item.createdAt,
  createdByUserId: userId,
  withdrawnAt: null,
  withdrawnByUserId: null,
}

// Use the real console shell and routes. Only session and API responses are fixtures.
test(
  'Signed packages shows non-feed intake, preserves saved update policy and keeps package changes from an Operator',
  { timeout: 60_000 },
  async () => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, hmr: false, ws: false },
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
      page.setDefaultTimeout(7_500)
      let catalogueState = 'failed'
      let role = 'admin'
      let revisions = []
      const writes = []
      let assignmentRefusal = null
      let uploadRefusal = 413
      await context.route('**/*', (route) => {
        const request = route.request()
        const url = new URL(request.url())
        if (url.origin !== origin) return route.abort()
        if (!url.pathname.startsWith('/api/')) return route.continue()
        if (request.method() === 'POST') {
          if (url.pathname === itemPath + '/revisions')
            return route.fulfill({
              status: uploadRefusal,
              json:
                uploadRefusal === 422
                  ? { error: 'package-refused', reason: 'signature' }
                  : { error: 'invalid-request' },
            })
          writes.push({ path: url.pathname, body: request.postDataJSON() })
          if (
            url.pathname === itemPath + '/assignments' &&
            assignmentRefusal !== null
          )
            return route.fulfill({
              status: assignmentRefusal,
              json: { error: 'invalid-state' },
            })
          if (url.pathname === `${itemPath}/assignments`)
            return route.fulfill({
              status: 409,
              json: {
                error: 'unsupported-update-owner',
                reason: 'vendor-self-update',
              },
            })
        }
        if (request.method() === 'GET') {
          if (url.pathname === '/api/v1/session')
            return route.fulfill({
              headers: {
                'Set-Cookie':
                  '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
              },
              json: {
                authenticated: true,
                userId,
                displayName: 'Fixture person',
                role,
                ownerAuthority: false,
                scope: 'general',
                capabilities: roleCapabilities[role],
                idleExpiresAt: '2099-01-01T01:00:00Z',
                absoluteExpiresAt: '2099-01-01T02:00:00Z',
              },
            })
          if (url.pathname === base) {
            if (catalogueState === 'failed')
              return route.fulfill({ status: 503 })
            return route.fulfill({
              json: {
                ...catalogue,
                items: catalogueState === 'empty' ? [] : [item],
                truncated: catalogueState === 'populated',
                curatedTitles:
                  catalogueState === 'missing-title-review'
                    ? [feed, upload]
                    : [feed, archive, upload],
              },
            })
          }
          if (url.pathname === itemPath)
            return route.fulfill({
              json: {
                item,
                revisions,
                nextRevisionsBefore: null,
                promotions: [],
                promotionsTruncated: false,
              },
            })
          if (url.pathname === `${itemPath}/assignments`)
            return route.fulfill({
              json: { items: [legacy], truncated: false },
            })
          if (url.pathname === `${itemPath}/assignment-status`)
            return route.fulfill({
              json: {
                itemId: item.id,
                delivery: 'available',
                targets: [],
                nextAfter: null,
              },
            })
          if (url.pathname === `${itemPath}/release-source`)
            return route.fulfill({ json: { customHost: null, checks: [] } })
          if (url.pathname === `${itemPath}/curated-policy`)
            return route.fulfill({
              json: {
                policy: 'manual',
                curatedTitleId: null,
                policyChangeId: null,
              },
            })
        }
        return route.fulfill({ status: 404, json: { error: 'not-found' } })
      })

      await page.goto(`${origin}/software`, { waitUntil: 'commit' })
      const navigation = page.getByRole('navigation', {
        name: 'Software navigation',
      })
      await page
        .getByRole('button', { name: 'Catalogue pages', exact: true })
        .click()
      await navigation
        .getByRole('link', { name: 'Signed packages', exact: true })
        .click({ timeout: 15_000 })
      await expect(page).toHaveURL(`${origin}/library/signed-packages`)
      const retry = page.getByRole('button', {
        name: 'Retry the package catalogue',
        exact: true,
      })
      await expect(retry).toBeVisible()
      catalogueState = 'empty'
      await retry.click()
      const add = page.getByRole('button', {
        name: 'Add a catalogue item',
        exact: true,
      })
      await expect(
        add,
        'Signed packages must accept reviewed title metadata',
      ).toBeVisible()
      await add.click()
      const dialog = page.getByRole('dialog', { name: 'Add a catalogue item' })
      const picker = dialog.getByLabel('Reviewed title')
      await picker.selectOption(archive.id)
      await expect(
        dialog.getByText('Public archive (manual import)', { exact: true }),
      ).toBeVisible()
      await expect(dialog.getByText('macOS', { exact: true })).toBeVisible()
      await expect(
        dialog.getByText('Verified installer for each release', {
          exact: true,
        }),
      ).toBeVisible()
      await expect(dialog.getByText('Stable', { exact: true })).toBeVisible()
      await expect(
        dialog.getByText('Vendor updater, where enabled', { exact: true }),
      ).toBeVisible()
      await expect(
        dialog.getByText('Apple silicon (arm64), Intel (x86_64)', {
          exact: true,
        }),
      ).toBeVisible()
      await expect(
        dialog.getByText(archive.nonFeed.updateBehaviour, { exact: true }),
      ).toBeVisible()
      await expect(
        dialog.getByText(archive.nonFeed.enterpriseAlternative, {
          exact: true,
        }),
      ).toBeVisible()
      await picker.selectOption(upload.id)
      await expect(
        dialog.getByText('Customer upload', { exact: true }),
      ).toBeVisible()
      await expect(
        dialog.getByText(upload.nonFeed.enterpriseAlternative, { exact: true }),
      ).toBeVisible()
      const unavailable =
        'Automated release checks and staging are unavailable for this title.'
      await expect(dialog.getByText(unavailable, { exact: true })).toBeVisible()
      await picker.selectOption(feed.id)
      await expect(
        dialog.getByText('Automated release feed', { exact: true }),
      ).toBeVisible()
      await expect(dialog.getByText(unavailable, { exact: true })).toHaveCount(
        0,
      )
      await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
      await expect(picker).toHaveValue(feed.id)
      await page
        .getByRole('dialog', { name: 'Discard unsaved changes?' })
        .getByRole('button', { name: 'Discard', exact: true })
        .click()
      await expect(dialog).toHaveCount(0)

      catalogueState = 'populated'
      const refresh = page.getByRole('button', { name: 'Refresh', exact: true })
      await refresh.click()
      await page
        .getByRole('link', { name: item.displayName, exact: true })
        .click()
      await expect(page.getByText(unavailable, { exact: true })).toBeVisible()
      await expect(
        page.getByRole('form', {
          name: 'Import a package revision from the vendor',
        }),
      ).toBeVisible()
      await expect(
        page.getByRole('form', { name: 'Upload a package revision' }),
      ).toBeVisible()
      await expect(
        page.getByRole('button', { name: 'Check upstream version' }),
      ).toHaveCount(0)
      await expect(
        page.getByRole('button', {
          name: /^Check and (?:stage|import) latest release$/u,
        }),
      ).toHaveCount(0)
      const section = page.getByRole('region', {
        name: `Assignments of ${item.displayName}`,
      })
      const savedPolicy = section.getByRole('cell', {
        name: 'Update only. Follows the promoted revision. Delay: 2 days. Update due after 3 days.',
      })
      await expect(savedPolicy).toBeVisible()
      const form = section.getByRole('form', {
        name: `Assign ${item.displayName}`,
      })
      const assign = form.getByRole('button', { name: 'Assign', exact: true })
      await expect(assign).toBeEnabled()
      await form.getByLabel('Assign to').selectOption('enrolment')
      await form.getByLabel('Enrolment ID').fill(target)
      await form.getByLabel('Assignment mode').selectOption('update-only')
      await expect(assign).toBeDisabled()
      assert.deepEqual(writes, [])

      // The server remains authoritative if a catalogue read no longer shows this review.
      catalogueState = 'missing-title-review'
      await refresh.click()
      await expect(page.getByText(unavailable, { exact: true })).toHaveCount(0)
      await expect(form.getByLabel('Assignment mode')).toHaveValue(
        'update-only',
      )
      await assign.click()
      await expect(
        section.getByText('This app has a vendor updater.', { exact: false }),
      ).toBeVisible()
      await expect(form.getByLabel('Assignment mode')).toHaveValue(
        'update-only',
      )
      await expect(savedPolicy).toBeVisible()
      assert.deepEqual(writes, [
        {
          path: `${itemPath}/assignments`,
          body: {
            targetKind: 'enrolment',
            targetId: target,
            versionPolicy: 'follow-approved',
            mode: 'update-only',
            releaseDelayDays: 0,
            deadlineDays: 0,
          },
        },
      ])

      // A generic conflict can also mean that a pinned revision was retired.
      // Keep the existing assignment in place while the user checks.
      assignmentRefusal = 409
      await assign.click()
      await expect(
        section.getByText(/check the existing assignment/i),
      ).toBeVisible()
      await expect(page.locator('body')).not.toContainText(
        'Withdraw the existing one first',
      )
      await expect(savedPolicy).toBeVisible()
      assignmentRefusal = 400
      await assign.click()
      await expect(
        section.getByText(/check the target and minimum macOS version/i),
      ).toBeVisible()
      await expect(form.getByLabel('Enrolment ID')).toHaveValue(target)

      // An Admin adds and approves software. An Operator only assigns it.
      revisions = [{ ...detail.revisions[0], approval: null, active: false }]
      const approve = page.getByRole('button', { name: /^Approve revision/u })
      const uploadForm = page.getByRole('form', {
        name: 'Upload a package revision',
      })
      const importForm = page.getByRole('form', {
        name: 'Import a package revision from the vendor',
      })
      await page.reload({ waitUntil: 'commit' })
      for (const control of [approve, uploadForm, importForm])
        await expect(control).toBeVisible()
      const back = page.getByRole('link', { name: 'Back to signed packages' })
      const itemLink = page.getByRole('link', {
        name: item.displayName,
        exact: true,
      })
      await back.click()
      await expect(add).toBeVisible()
      await itemLink.click()
      await uploadForm.locator('input[type=file]').setInputFiles({
        name: 'fixture.pkg',
        mimeType: 'application/octet-stream',
        buffer: Buffer.from('synthetic package'),
      })
      const send = uploadForm.getByRole('button', { name: 'Upload and verify' })
      await send.click()
      await expect(page.getByText(/smaller signed package/i)).toBeVisible()
      uploadRefusal = 422
      await send.click()
      await expect(page.getByText(/fresh signed copy/i)).toBeVisible()
      role = 'operator'
      await page.reload({ waitUntil: 'commit' })
      await expect(assign).toBeVisible()
      await expect(
        page.getByRole('button', { name: 'Retire item', exact: true }),
      ).toBeVisible()
      for (const control of [approve, uploadForm, importForm])
        await expect(control).toHaveCount(0)
      await back.click()
      await expect(itemLink).toBeVisible()
      await expect(add).toHaveCount(0)
      await itemLink.click()

      // The decision response precedes the list refresh. A queued install
      // must not offer another decision, even if that refresh fails.
      role = 'admin'
      await page.reload({ waitUntil: 'commit' })
      const path = '/api/v1/mdm/self-service/requests'
      const queued = { ...requests.items[0], state: 'queued' }
      const pending = {
        ...queued,
        state: 'awaiting-approval',
        deliveryId: null,
        decidedByUserId: null,
      }
      const readBack = Promise.withResolvers()
      let decided = false
      await page.route(`${origin}${path}`, async (route) => {
        if (decided) {
          await readBack.promise
          return route.fulfill({ status: 503 })
        }
        return route.fulfill({ json: { items: [pending], nextCursor: null } })
      })
      await page.route(`${origin}${path}/${queued.id}/approval`, (route) => {
        decided = true
        return route.fulfill({ json: queued })
      })
      await page
        .getByRole('link', { name: 'View managed app requests' })
        .click()
      const table = page.getByRole('table', { name: 'Managed app requests' })
      try {
        await table.getByRole('button', { name: 'Approve' }).click()
        await expect(
          page.getByText(/Approved\. The install is queued/u),
        ).toBeVisible()
        await expect(table.getByRole('button', { name: 'Reject' })).toHaveCount(
          0,
        )
        await expect(
          table.getByRole('cell', { name: /^Queued /u }),
        ).toBeVisible()
      } finally {
        readBack.resolve()
      }
      await expect(
        page.getByRole('button', { name: 'Reload managed app requests' }),
      ).toBeVisible()
      await expect(table.getByRole('cell', { name: /^Queued /u })).toBeVisible()
    } finally {
      await browser?.close()
      await server.close()
    }
  },
)
