import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import { consoleAnswer } from '../../../test/fixtures/console-walk-api.mjs'

const expiredId = '11111111-1111-4111-8111-111111111111'
const expiringId = '22222222-2222-4222-8222-222222222222'
const seen = '2026-12-01T10:00:00Z'
const certificate = (enrolmentId, deviceName, state, expiresAt) => ({
  enrolmentId,
  deviceName,
  state,
  expiresAt,
  fingerprint: (state === 'expired' ? 'a' : 'b').repeat(64),
  issuer: 'c'.repeat(64),
  profile: 'd'.repeat(64),
  observedAt: seen,
})

test(
  'metadata journeys show real empty states, permitted links and certificate expiry',
  { timeout: 60_000 },
  async (t) => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    t.after(() => server.close())
    await server.listen()
    const browser = await chromium.launch({
      headless: true,
      ...browserLaunchOptions(),
    })
    t.after(() => browser.close())
    const page = await browser.newPage({
      serviceWorkers: 'block',
      viewport: { width: 1280, height: 720 },
    })
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    const reads = []
    let capabilities = []
    let observedValues = []
    await page.route('**/*', (route) => {
      const request = route.request()
      const url = new URL(request.url())
      const path = url.pathname
      if (url.origin !== origin) return route.abort()
      if (
        path === '/api/v1/directory-users/search' &&
        request.method() === 'POST'
      ) {
        reads.push(request.postDataJSON())
        return route.fulfill({ json: { items: [], nextCursor: null } })
      }
      if (request.method() !== 'GET') return route.abort()
      if (!path.startsWith('/api/')) return route.continue()
      if (path === '/api/v1/session')
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId: expiringId,
            displayName: 'Fixture operator',
            role: 'custom',
            ownerAuthority: false,
            capabilities,
            scope: 'general',
            idleExpiresAt: '2099-12-10T12:00:00Z',
            absoluteExpiresAt: '2099-12-10T12:00:00Z',
          },
        })
      if (path === '/api/v1/custom-attributes')
        return route.fulfill({
          json: {
            definitions: { revision: 1, issuedAt: seen, definitions: [] },
            values: observedValues,
          },
        })
      if (path === '/api/v1/mdm/fleet-certificates') {
        const state = url.searchParams.get('state')
        reads.push(state)
        return route.fulfill({
          json: {
            thresholdDays: 14,
            items: [
              certificate(
                expiredId,
                'Expired Mac',
                'expired',
                '2026-11-30T10:00:00Z',
              ),
              certificate(
                expiringId,
                'Expiring Mac',
                'expiring',
                '2026-12-10T10:00:00Z',
              ),
            ].filter((row) => state === null || row.state === state),
            nextCursor: null,
          },
        })
      }
      if (path === '/api/v1/mdm/cohorts/sources') {
        const groupId = '33333333-3333-4333-8333-333333333333'
        const choices = consoleAnswer(path, url)
        return route.fulfill({
          json: {
            ...choices,
            groups: [{ id: groupId, name: 'Pilot Macs', memberCount: 4 }],
            sources: [
              { id: expiredId, name: 'Lab baseline', kind: 'profile' },
              { id: expiringId, name: 'Lab baseline', kind: 'profile' },
            ],
            workloads: [expiredId, expiringId].map((sourceId) => ({
              ...choices.workloads[0],
              id: sourceId,
              sourceId,
              kind: 'profile',
              includeGroups: [groupId],
            })),
          },
        })
      }
      const json = consoleAnswer(path, url)
      return json === undefined
        ? route.fulfill({ status: 404 })
        : route.fulfill({ json })
    })

    await t.test(
      'no assigned users with and without permission to open devices',
      async () => {
        capabilities = ['fleet.metadata.read']
        await page.goto(`${origin}/devices/users`)
        await expect(
          page.getByText('No assigned users', { exact: true }),
        ).toBeVisible()
        await expect(
          page.getByRole('link', { name: 'Open All devices' }),
        ).toHaveCount(0)
        await page.getByLabel('Search users').fill('Nobody')
        await expect(page.getByText('No matching assigned users')).toBeVisible()
        assert.deepEqual(reads.slice(-2), [{}, { search: 'Nobody' }])
        await page.getByRole('button', { name: 'Clear search' }).click()
        await expect(
          page.getByText('No assigned users', { exact: true }),
        ).toBeVisible()
        capabilities = [...capabilities, 'fleet.read', 'fleet.metadata.manage']
        await page.reload()
        await expect(
          page.getByRole('link', { name: 'Open All devices' }),
        ).toHaveAttribute('href', '/devices')
        await expect(
          page.getByText(
            'Assign a device to a directory user from its device record.',
          ),
        ).toBeVisible()
      },
    )

    await t.test(
      'missing definitions and observed values are separate',
      async () => {
        capabilities = ['custom-attributes.read']
        await page.goto(`${origin}/devices/attributes`)
        await expect(
          page.getByText('No custom attribute definitions'),
        ).toBeVisible()
        await expect(
          page.getByRole('button', {
            name: 'Publish a definition',
            exact: true,
          }),
        ).toHaveCount(0)
        await expect(
          page.getByText('No custom attribute values reported'),
        ).toBeVisible()
        capabilities = [...capabilities, 'custom-attributes.manage']
        await page.reload()
        await expect(
          page.getByRole('button', {
            name: 'Publish a definition',
            exact: true,
          }),
        ).toBeEnabled()
        await expect(
          page.getByRole('link', { name: 'Reported values' }),
        ).toHaveAttribute('href', '#attribute-observations')
        await page
          .getByRole('button', { name: 'Publish a definition', exact: true })
          .click()
        await expect(
          page.getByRole('dialog', { name: 'Publish a definition' }),
        ).toBeVisible()
        observedValues = [
          {
            deviceId: 'fixture-device',
            definitionId: 'uptime',
            value: 82,
            valueType: 'integer',
            source: 'script',
            scriptRevision: 3,
            collectedAt: seen,
            lastAttemptAt: seen,
            lastError: 'timed-out',
            stale: true,
          },
        ]
        await page.reload()
        await expect(
          page.getByText('No custom attribute definitions'),
        ).toBeVisible()
        const values = page.getByRole('table', {
          name: 'Reported custom attribute values',
        })
        await expect(
          values.getByRole('row').filter({ hasText: 'fixture-device' }),
        ).toContainText('Last good: 82')
      },
    )

    await t.test(
      'expiry filters keep the correct device and hide restricted settings',
      async () => {
        capabilities = ['fleet.read']
        await page.goto(`${origin}/devices/certificates`)
        const table = page.getByRole('table', { name: /certificates/iu })
        await expect(
          table.getByRole('link', { name: 'Expired Mac' }),
        ).toBeVisible()
        await expect(
          table.getByRole('link', { name: 'Expiring Mac' }),
        ).toBeVisible()
        await expect(page.getByText('Expiry warning: 14 days.')).toBeVisible()
        await expect(
          page.getByRole('link', { name: 'Expiry warning setting' }),
        ).toHaveCount(0)
        await page.getByLabel('Expiry state').selectOption('expiring')
        await page.getByRole('button', { name: 'Apply filters' }).click()
        await expect(page).toHaveURL(/certificates\?state=expiring$/u)
        await expect(
          table.getByRole('link', { name: 'Expired Mac' }),
        ).toHaveCount(0)
        await expect(
          table.getByRole('link', { name: 'Expiring Mac' }),
        ).toHaveAttribute('href', `/devices/enrolments/${expiringId}`)
        assert.equal(reads.at(-1), 'expiring')
        await page.getByRole('button', { name: 'Clear filters' }).click()
        await expect(
          table.getByRole('link', { name: 'Expired Mac' }),
        ).toBeVisible()
        await expect(page).toHaveURL(`${origin}/devices/certificates`)
      },
    )
    await t.test(
      'same-named workload choices identify the actual assignment and protect group names',
      async () => {
        capabilities = [
          'fleet.read',
          'operations.read',
          'operations.create',
          'device-groups.read',
        ]
        await page.goto(`${origin}/devices/groups/assignments`)
        await page
          .getByRole('button', { name: 'Add workload', exact: true })
          .click()
        const dialog = page.getByRole('dialog', { name: 'Add workload' })
        const assignment = dialog.getByLabel('Existing assignment')
        const workload = dialog.getByLabel('Add workload')
        await expect(assignment.getByRole('option')).toHaveText([
          'Choose an assignment to revise',
          'Profile: Lab baseline · Includes Pilot Macs · Ref 11111111',
          'Profile: Lab baseline · Includes Pilot Macs · Ref 22222222',
        ])
        await expect(workload.getByRole('option')).toHaveText([
          'Choose a configured workload',
          'Profile: Lab baseline · Ref 11111111',
          'Profile: Lab baseline · Ref 22222222',
        ])
        await assignment.selectOption({
          label: 'Profile: Lab baseline · Includes Pilot Macs · Ref 22222222',
        })
        await expect(assignment).toHaveValue(expiringId)
        await dialog.getByRole('button', { name: 'Add to proposal' }).click()
        await expect(dialog).toHaveCount(0)

        capabilities = capabilities.filter(
          (capability) => capability !== 'device-groups.read',
        )
        await page.reload()
        await page
          .getByRole('button', { name: 'Add workload', exact: true })
          .click()
        await expect(assignment.getByRole('option')).toHaveText([
          'Choose an assignment to revise',
          'Profile: Lab baseline · Ref 11111111',
          'Profile: Lab baseline · Ref 22222222',
        ])
      },
    )

    await t.test(
      'managed administrator links to the profile prerequisite',
      async () => {
        capabilities = ['fleet.read']
        await page.goto(`${origin}/devices/enrolment/local-admin`)
        await expect(
          page.getByText(
            'No macOS ADE profile is defined on this server yet.',
            {
              exact: true,
            },
          ),
        ).toBeVisible()
        await expect(
          page.getByRole('link', { name: 'Open automated enrolment profiles' }),
        ).toHaveAttribute('href', '/devices/enrolment/automated/profiles')
      },
    )
  },
)
