import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'

// @ts-expect-error TS5097 -- Node's direct TypeScript runner needs the source extension.
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const enrolmentId = '11111111-1111-4111-8111-111111111111'
const secondEnrolmentId = '22222222-2222-4222-8222-222222222222'
const workloadId = '33333333-3333-4333-8333-333333333333'
const viewPath = '/api/v1/mdm/update-latest'
const cohortPreviews = '/api/v1/mdm/cohorts/previews'

const counts = (unknown) => ({
  included: 0,
  excluded: 0,
  unknown,
  conflicting: 2 - unknown,
  add: 0,
  change: 0,
  withdraw: 0,
  unchanged: 2,
})

function decision(enrolment, codes) {
  return {
    deviceId: enrolment,
    enrolmentId: enrolment,
    authenticationGeneration: '55555555-5555-4555-8555-555555555555',
    workloadId,
    kind: 'update-policy',
    class: 'conflicting',
    delta: 'unchanged',
    previousRevision: 'prior',
    desiredRevision: '',
    observation: 'unknown',
    withdrawalMeaning: 'none',
    authorityCurrent: true,
    reasons: codes.map((code) => ({
      code,
      sourceId: workloadId,
      revision: 'prior',
      detail: '',
    })),
    sources: [],
  }
}

test(
  'mobile update status links to DDM and publication requires each device deadline confirmation',
  { timeout: 60_000 },
  async () => {
    const view = JSON.parse(
      readFileSync(new URL('./view-grouped.fixture.json', import.meta.url)),
    )
    const storedGroup = view.roles[1].storedGroups[0]
    view.roles[2] = {
      ...view.roles[1],
      role: 'ios',
      groups: [],
      heldDevices: [],
      storedGroups: [storedGroup],
    }
    const server = view.roles[1]
    const newer = Array.from(
      { length: 26 },
      (_, index) =>
        `77777777-7777-4777-8777-${String(index + 1).padStart(12, '0')}`,
    )
    server.groups[0].aheadDeviceIds = newer
    server.groups[0].deviceIds.push(...newer)
    server.heldDevices = Array.from({ length: 27 }, (_, index) => ({
      ...server.heldDevices[0],
      deviceId: `99999999-9999-4999-8999-${String(index + 1).padStart(12, '0')}`,
      hardware: `Model ${index + 1}`,
    }))
    const reason = 'Maintenance window for this enrolment'
    const secondReason = 'Second device needs a different window'
    const preparePath = `${viewPath}/ios/groups/${storedGroup.key}/publications`
    const accepted = storedGroup.accepted
    const asOf = new Date().toISOString()
    const deadlineExtensions = [
      {
        enrolmentId,
        version: storedGroup.key,
        beforeDeadline: '2026-11-01T03:00:00',
        afterDeadline: accepted.deadline,
      },
      {
        enrolmentId: secondEnrolmentId,
        version: storedGroup.key,
        beforeDeadline: '2026-11-02T03:00:00',
        afterDeadline: accepted.deadline,
      },
    ]
    const web = await preview({
      preview: { host: '127.0.0.1', port: 0, strictPort: true },
    })
    let browser
    try {
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const origin = `http://127.0.0.1:${web.httpServer.address().port}`
      const context = await browser.newContext({
        serviceWorkers: 'block',
        viewport: { width: 1440, height: 1000 },
      })
      let mode = 'accepted'
      let prepared = null
      let previewCount = 0
      const writes = []
      await context.route('**/*', async (route) => {
        const request = route.request()
        const url = new URL(request.url())
        if (url.origin !== origin) return route.abort('blockedbyclient')
        if (!url.pathname.startsWith('/api/')) return route.continue()
        if (request.method() === 'GET') {
          if (url.pathname === '/api/v1/session') {
            const expiresAt = new Date(Date.now() + 300_000).toISOString()
            return route.fulfill({
              headers: {
                'Set-Cookie':
                  '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
              },
              json: {
                authenticated: true,
                userId: '44444444-4444-4444-8444-444444444444',
                displayName: 'Fixture administrator',
                role: 'admin',
                ownerAuthority: false,
                capabilities: [
                  'fleet.read',
                  'operations.read',
                  'operations.create',
                ],
                scope: 'general',
                idleExpiresAt: expiresAt,
                absoluteExpiresAt: expiresAt,
              },
            })
          }
          if (url.pathname === viewPath) return route.fulfill({ json: view })
          if (url.pathname === '/api/v1/mdm/cohorts/update-preview') {
            const mobile = {
              role: 'ios',
              os: { version: '26.1' },
              applicability: { state: 'no-enforcement' },
              targets: [],
            }
            return route.fulfill({
              json: {
                asOf,
                complete: true,
                catalogue: {},
                policies: [],
                roles: ['laptop', 'server'].map((role) => ({
                  role,
                  deviceCount: 0,
                  delayDays: [],
                  delayUnspecified: 0,
                  delayUnknown: 0,
                  delayPerClass: 0,
                  delayNotApplicable: 0,
                  deadlines: [],
                  enforcementConflicts: 0,
                  notificationsEnabled: 0,
                  notificationsSuppressed: 0,
                  notificationsUnspecified: 0,
                  notificationsUnknown: 0,
                  bootstrap: {
                    notRequired: 0,
                    escrowed: 0,
                    missing: 0,
                    unknown: 0,
                  },
                })),
                latest: [],
                devices: [
                  {
                    ...mobile,
                    id: enrolmentId,
                    name: 'Test phone',
                    needsDeclarativeEnablement: true,
                    updateRefusal:
                      'Declarative management is not enabled on this device.',
                  },
                  {
                    ...mobile,
                    id: secondEnrolmentId,
                    name: 'Test tablet',
                    updateRefusal: 'Requires a supervised device enrolment.',
                  },
                  ...Array.from({ length: 4998 }, (_, index) => ({
                    ...mobile,
                    id: `88888888-8888-4888-8888-${String(index + 3).padStart(12, '0')}`,
                    name: `Fleet phone ${index + 3}`,
                  })),
                ],
              },
            })
          }
          if (
            prepared !== null &&
            url.pathname === `${cohortPreviews}/${prepared.id}`
          ) {
            const second = url.searchParams.get('cursor') === 'second'
            const codes =
              second && mode === 'unrelated'
                ? ['update-deadline-extended', 'workload-resource-conflict']
                : ['active-device-enrolment', 'update-deadline-extended']
            return route.fulfill({
              json: {
                items: [
                  decision(second ? secondEnrolmentId : enrolmentId, codes),
                ],
                nextCursor: second ? '' : 'second',
                total: 2,
                asOf,
                complete: second,
              },
            })
          }
        }
        if (request.method() === 'POST' && url.pathname === preparePath) {
          previewCount++
          prepared = {
            id: `66666666-6666-4666-8666-${String(previewCount).padStart(12, '0')}`,
            asOf,
            expiresAt: new Date(Date.now() + 120_000).toISOString(),
            total: 2,
            counts: counts(mode === 'unknown' ? 1 : 0),
            publishable: false,
            deadlineExtensions,
            deadlineMutationFingerprint: previewCount
              .toString(16)
              .padStart(64, '0'),
          }
          return route.fulfill({
            json: {
              schemaVersion: 1,
              role: 'ios',
              groupKey: storedGroup.key,
              target: accepted,
              workloadId,
              preview: prepared,
            },
          })
        }
        if (request.method() === 'POST') {
          writes.push({ path: url.pathname, body: request.postDataJSON() })
          if (mode === 'stale')
            return route.fulfill({
              status: 409,
              json: { error: 'cohort-preview-stale' },
            })
          if (mode === 'forbidden')
            return route.fulfill({
              status: 403,
              json: { error: 'cohort-forbidden' },
            })
          return route.fulfill({
            json: {
              id: '77777777-7777-4777-8777-777777777777',
              previewId: prepared.id,
              acceptedAt: asOf,
              status: 'accepted',
              asOf,
              complete: true,
              total: 2,
              materialised: 0,
              blocked: 0,
              superseded: 0,
              pending: 2,
              unchanged: 0,
              converged: 0,
              observed: 0,
              queued: 0,
              delivered: 0,
              deliveryUnknown: 0,
              deliveryFailed: 0,
              observationUnknown: 2,
            },
          })
        }
        return route.fulfill({ status: 404, json: { error: 'not-found' } })
      })
      const page = await context.newPage()
      page.setDefaultTimeout(10_000)
      await page.goto(`${origin}/compliance/os-updates`)
      const status = page.getByRole('table', {
        name: 'iPhone and iPad update status',
      })
      await expect(status.locator('tbody tr')).toHaveCount(25)
      const search = page.getByRole('searchbox', {
        name: 'Search iPhone and iPad status',
      })
      const next = page.getByRole('button', { name: 'Next page', exact: true })
      const previous = page.getByRole('button', {
        name: 'Previous page',
        exact: true,
      })
      await expect(previous).toBeDisabled()
      await next.click()
      await expect(
        status.getByText('Fleet phone 26', { exact: true }),
      ).toBeVisible()
      await previous.click()
      await expect(status.getByText('Test phone')).toBeVisible()
      await next.click()
      await search.fill('fleet PHONE 5000')
      await expect(status.locator('tbody tr')).toHaveCount(1)
      await expect(
        status.getByRole('link', { name: 'Fleet phone 5000' }),
      ).toHaveAttribute(
        'href',
        '/devices/enrolments/88888888-8888-4888-8888-000000005000',
      )
      await expect(next).toBeDisabled()
      await search.fill('no matching phone')
      await expect(
        page.getByText('No devices match your search.'),
      ).toBeVisible()
      await search.clear()
      await expect(previous).toBeDisabled()
      const enableDeclarative = page.getByRole('link', {
        name: 'Enable declarative management',
        exact: true,
      })
      await expect(enableDeclarative).toHaveCount(1)
      await expect(enableDeclarative).toHaveAttribute(
        'href',
        `/devices/enrolments/${enrolmentId}?tab=configuration#declarative-management`,
      )
      await page.getByRole('button', { name: 'Review Servers' }).click()
      const servers = page.getByRole('dialog', { name: 'Servers', exact: true })
      const held = servers.getByRole('table', {
        name: 'Devices without a target',
      })
      await expect(held.locator('tbody tr')).toHaveCount(25)
      await servers
        .getByRole('searchbox', { name: 'Search devices without a target' })
        .fill('model 27')
      await expect(held.locator('tbody tr')).toHaveCount(1)
      await expect(held.getByText('Model 27')).toBeVisible()
      const ahead = servers.locator('details').filter({ hasText: '26 devices' })
      await ahead.locator('summary').click()
      await expect(ahead.locator('li')).toHaveCount(25)
      await ahead.getByRole('button', { name: 'Next page' }).click()
      await expect(ahead.locator('li')).toHaveCount(1)
      await expect(
        ahead.getByRole('button', { name: 'Next page' }),
      ).toBeDisabled()
      await expect(held.getByText('Model 27')).toBeVisible()
      await servers.getByRole('button', { name: 'Close Servers' }).click()
      await page
        .getByRole('button', { name: 'Review iPhone and iPad', exact: true })
        .click()
      const review = page.getByRole('button', {
        name: 'Review publication',
        exact: true,
      })
      const dialog = page.getByRole('dialog', {
        name: 'Publish iPhone and iPad update?',
      })
      const publish = dialog.getByRole('button', {
        name: 'Publish update',
        exact: true,
      })
      const firstField = dialog.getByRole('textbox', {
        name: 'Deadline extension reason 1',
        exact: true,
      })
      const secondField = dialog.getByRole('textbox', {
        name: 'Deadline extension reason 2',
        exact: true,
      })

      async function reviewWithReasons(expectedWrites) {
        const response = page.waitForResponse(
          (result) =>
            new URL(result.url()).pathname === preparePath &&
            result.status() === 200,
        )
        await review.click()
        await response
        await expect(dialog).toBeVisible()
        await expect(
          dialog.getByText(enrolmentId, { exact: true }),
        ).toBeVisible()
        await expect(
          dialog.getByText(secondEnrolmentId, { exact: true }),
        ).toBeVisible()
        await expect(dialog.getByText(/2026-11-01T03:00:00/)).toBeVisible()
        await expect(dialog.getByText(/2026-11-02T03:00:00/)).toBeVisible()
        await expect(firstField).toHaveValue('')
        await expect(secondField).toHaveValue('')
        await expect(publish).toBeDisabled()
        await firstField.fill(reason)
        await expect(publish).toBeDisabled()
        await secondField.fill(secondReason)
        await expect(publish).toBeEnabled()
        assert.equal(writes.length, expectedWrites)
      }

      async function confirm(expectedWrites) {
        await reviewWithReasons(expectedWrites)
        await publish.click()
        await expect(dialog).toBeHidden()
        assert.equal(writes.length, expectedWrites + 1)
        assert.deepEqual(writes.at(-1), {
          path: `${cohortPreviews}/${prepared.id}/publish`,
          body: {
            overrideReason: '',
            deadlineAcknowledgements: deadlineExtensions.map(
              (extension, index) => ({
                ...extension,
                reason: index === 0 ? reason : secondReason,
                mutationFingerprint: prepared.deadlineMutationFingerprint,
              }),
            ),
          },
        })
      }

      await confirm(0)
      await expect(page.getByText(/Publication accepted/)).toBeVisible()
      for (const blocked of ['unknown', 'unrelated']) {
        mode = blocked
        await review.click()
        await expect(page.getByText(/Publication is held:/)).toBeVisible()
        await expect(dialog).toBeHidden()
        assert.equal(writes.length, 1)
      }
      mode = 'stale'
      await confirm(1)
      await expect(
        page.getByText(/publication preview changed or expired/),
      ).toBeVisible()
      mode = 'forbidden'
      await confirm(2)
      await expect(page.getByText(/session is not permitted/)).toBeVisible()
      assert.equal(writes.length, 3, 'no retry followed either server refusal')
      const fingerprintOf = (write) =>
        write.body.deadlineAcknowledgements[0].mutationFingerprint
      assert.equal(new Set(writes.map(fingerprintOf)).size, 3)
      assert.equal(new Set(writes.map(({ path }) => path)).size, 3)

      await reviewWithReasons(3)
      const rotated = await page.evaluate(() => {
        document.cookie =
          '__Host-brewmdm-csrf=fixture-next; Path=/; Secure; SameSite=Strict'
        return document.cookie.includes('__Host-brewmdm-csrf=fixture-next')
      })
      assert.ok(rotated)
      await publish.click()
      await expect(dialog).toBeHidden()
      await expect(page.getByText(/The session changed/)).toBeVisible()
      assert.equal(
        writes.length,
        3,
        'a new session cannot spend the reviewed challenge',
      )
    } finally {
      try {
        await browser?.close()
      } finally {
        await web.close()
      }
    }
  },
)
