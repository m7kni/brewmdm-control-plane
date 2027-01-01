import { Buffer } from 'node:buffer'
import type { Page } from '@playwright/test'
import { expect, test } from './fixtures/console-test'
import { localOrigin } from './fixtures/local-origin'
import catalogue from '../../internal/httpapi/testdata/apps-catalogue/partial.json' with { type: 'json' }
import roles from './fixtures/role-capabilities.json' with { type: 'json' }
import { consoleAnswer } from '../test/fixtures/console-walk-api.mjs'

const observedAt = '2026-10-15T10:00:00Z'
const expiresAt = '2026-10-20T10:00:00Z'
const sessionId = '11111111-1111-4111-8111-111111111111'
const version = '22222222-2222-4222-8222-222222222222'
const candidateId = '33333333-3333-4333-8333-333333333333'
const sampleUpload = {
  name: 'fixture.p7m',
  mimeType: 'application/octet-stream',
  buffer: Buffer.from([0, 1, 2, 3]),
}

async function installConsole(page: Page) {
  await page.route('**/*', (route) => {
    const request = route.request()
    const url = new URL(request.url())
    if (url.origin !== localOrigin) return route.abort()
    if (!url.pathname.startsWith('/api/')) return route.continue()
    if (request.method() !== 'GET') return route.fulfill({ status: 503 })
    if (url.pathname === '/api/v1/session') {
      return route.fulfill({
        headers: {
          'Set-Cookie':
            '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
        },
        json: {
          authenticated: true,
          userId: sessionId,
          displayName: 'Fixture operator',
          role: 'owner',
          ownerAuthority: true,
          capabilities: roles.owner,
          scope: 'general',
          idleExpiresAt: '2099-12-10T12:00:00Z',
          absoluteExpiresAt: '2099-12-10T13:00:00Z',
        },
      })
    }
    const value = consoleAnswer(url.pathname, url)
    return value === undefined
      ? route.fulfill({ status: 503 })
      : route.fulfill({ json: value })
  })
}

test('push renewal keeps the topic visible after a refused certificate and failed status read', async ({
  page,
}) => {
  await installConsole(page)
  const topic = 'com.apple.mgmt.External.fixture'
  const path = '/api/v1/mdm/onboarding'
  let pending = false
  let readStatus = 200
  let rejected = 0
  await page.route(`**${path}/**`, (route) => {
    const request = route.request()
    const endpoint = new URL(request.url()).pathname
    if (endpoint === `${path}/status` && request.method() === 'GET') {
      if (readStatus !== 200) return route.fulfill({ status: readStatus })
      return route.fulfill({
        json: {
          readAt: observedAt,
          pending,
          certificate: {
            status: 'active',
            topic,
            expiresAt,
            accountHint: 'Fixture account',
          },
        },
      })
    }
    if (endpoint === `${path}/start` && request.method() === 'POST') {
      pending = true
      return route.fulfill({
        json: { id: sessionId, signedRequest: 'Synthetic signed request' },
      })
    }
    if (
      endpoint === `${path}/${sessionId}/certificate` &&
      request.method() === 'POST'
    ) {
      rejected++
      return route.fulfill({
        status: 409,
        json: { error: 'mdm-push-topic-changed' },
      })
    }
    return route.fulfill({ status: 503 })
  })
  await page.goto('/settings/mdm-onboarding')
  const status = page.locator('dl[aria-label="Push certificate status"]')
  await expect(status).toContainText(topic)
  await expect(status).toContainText(expiresAt)
  await page.getByRole('button', { name: 'Create signing request' }).click()
  await page.getByLabel('Apple Account hint').fill('Fixture account')
  await page
    .getByLabel('Returned certificate')
    .setInputFiles({ ...sampleUpload, name: 'fixture.cer' })
  await page.getByRole('button', { name: 'Save push certificate' }).click()
  await expect(
    page
      .getByRole('alert')
      .filter({ hasText: 'topic differs from the recorded topic' }),
  ).toBeVisible()
  await expect(status).toContainText(topic)
  expect(rejected).toBe(1)
  await page.getByRole('button', { name: 'Cancel upload' }).click()
  await expect(page.getByLabel('Returned certificate')).toHaveCount(0)
  await expect(
    page.getByRole('button', { name: 'Recover pending request' }),
  ).toBeVisible()
  readStatus = 503
  await page.getByRole('button', { name: 'Refresh certificate status' }).click()
  await expect(
    page
      .getByRole('alert')
      .filter({ hasText: 'Showing the last recorded status.' }),
  ).toBeVisible()
  await expect(status).toContainText(topic)
  readStatus = 403
  await page.getByRole('button', { name: 'Refresh certificate status' }).click()
  await expect(
    page
      .getByRole('alert')
      .filter({ hasText: 'No current metadata can be shown.' }),
  ).toBeVisible()
  await expect(status).toHaveCount(0)
})

test('Automated enrolment separates stale sync, a mismatched renewal and a cancelled identity check', async ({
  page,
}) => {
  await installConsole(page)
  const path = '/api/v1/mdm/ade/onboarding'
  let serverId = 'different-fixture-service'
  let available = true
  let activationRequests = 0
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/ade-devices',
    (route) => {
      const url = new URL(route.request().url())
      const fixture = consoleAnswer(url.pathname, url)
      if (fixture === null || typeof fixture !== 'object')
        throw new Error('Expected an Automated enrolment fixture')
      return route.fulfill({
        json: {
          ...fixture,
          sync: {
            status: 'stale',
            startedAt: '2026-10-15T09:00:00Z',
            completedAt: observedAt,
          },
        },
      })
    },
  )
  await page.route(
    (url) => url.pathname === path || url.pathname.startsWith(`${path}/`),
    (route) => {
      const request = route.request()
      const endpoint = new URL(request.url()).pathname
      if (request.method() === 'GET' && endpoint === path) {
        if (!available) return route.fulfill({ status: 503 })
        return route.fulfill({
          json: {
            state: 'pending',
            activeVersion: version,
            serverUUID: 'fixture-service',
            serverName: 'Fixture Apple Business service',
            expiresAt,
            accountHint: 'Fixture Managed Apple Account',
            pending: {
              sessionId,
              mode: 'renew',
              certificatePem: 'Synthetic public certificate',
              baseVersion: version,
              inventoryStale: true,
              priorKeyIncident: null,
            },
            candidate: null,
            renewalRequired: true,
            keyRotationRequired: false,
            inventoryStale: true,
          },
        })
      }
      if (
        request.method() === 'POST' &&
        endpoint === `${path}/${sessionId}/validate`
      )
        return route.fulfill({
          json: {
            candidateId,
            deadline: '2099-01-01T00:00:00Z',
            serverUUID: serverId,
            serverName: 'Fixture replacement service',
            expiresAt: '2099-02-01T00:00:00Z',
            accountHint: 'Fixture Managed Apple Account',
            accountHintChanged: false,
          },
        })
      if (
        request.method() === 'POST' &&
        endpoint === `${path}/${sessionId}/activate`
      ) {
        activationRequests++
        expect(request.postDataJSON()).toEqual({
          candidateId,
          expectedServerUUID: 'fixture-service',
          acknowledgeAccountHintChange: false,
        })
        return route.fulfill({
          status: 403,
          json: { error: 'step-up-required' },
        })
      }
      return route.fulfill({ status: 503 })
    },
  )
  await page.goto('/devices/enrolment/automated')
  await page.getByRole('button', { name: 'Manage ADE token' }).click()
  const connection = page.getByRole('region', {
    name: 'Automated enrolment connection',
  })
  const status = connection.locator('dl[aria-label="Connection status"]')
  await expect(status).toContainText('Fixture Apple Business service')
  await expect(status).toContainText('stale')
  await expect(status.getByText('Last successful sync')).toBeVisible()
  await expect(
    connection.getByText('The current token is due for renewal.'),
  ).toBeVisible()
  const checkToken = async () => {
    await connection
      .getByLabel('Server token (.p7m)')
      .setInputFiles(sampleUpload)
    await connection.getByRole('button', { name: 'Check token' }).click()
  }
  await checkToken()
  await expect(
    connection.getByText('This token belongs to a different service.'),
  ).toBeVisible()
  const activate = connection.getByRole('button', { name: 'Activate token' })
  await expect(activate).toHaveCount(0)
  expect(activationRequests).toBe(0)
  serverId = 'fixture-service'
  await checkToken()
  await activate.click()
  const prompt = page.getByRole('dialog', {
    name: 'Confirm with your identity provider',
  })
  await expect(prompt).toBeVisible()
  await expect(status).toBeVisible()
  await prompt.getByRole('button', { name: 'Cancel', exact: true }).click()
  await expect(prompt).toHaveCount(0)
  await expect(connection.getByRole('alert')).toContainText(
    'Could not confirm the result',
  )
  await expect(status).toContainText('Fixture Apple Business service')
  await expect(activate).toBeEnabled()
  expect(activationRequests).toBe(1)
  available = false
  await connection.getByRole('button', { name: 'Refresh token status' }).click()
  await expect(
    connection.getByText('Showing the last recorded token status.'),
  ).toBeVisible()
  await expect(status).toContainText('Fixture Apple Business service')
  await expect(activate).toHaveCount(0)
})

test('Apps and Books cancellation keeps the same location and clears the token when discarded', async ({
  page,
}) => {
  await installConsole(page)
  await page.emulateMedia({ colorScheme: 'dark' })
  await page.setViewportSize({ width: 390, height: 844 })
  const path = '/api/v1/mdm/apps-catalogue/locations'
  const location = {
    unitId: sessionId,
    libraryUid: 'fixture-library',
    displayName: 'Fixture library',
    state: 'registered',
    expiresAt,
  }
  await page.route(`**${path}`, (route) =>
    route.fulfill({ json: { asOf: observedAt, locations: [location] } }),
  )
  const catalogueLibrary = catalogue.libraries[0]!
  await page.route('**/api/v1/mdm/apps-catalogue', (route) =>
    route.fulfill({
      json: {
        ...catalogue,
        libraries: [
          {
            ...catalogueLibrary,
            unitId: location.unitId,
            asset: {
              ...catalogueLibrary.asset,
              latestAttempt: { outcome: 'unavailable', at: catalogue.asOf },
            },
          },
        ],
      },
    }),
  )
  let renewalRequests = 0
  await page.route(`**${path}/${sessionId}/renew`, (route) => {
    renewalRequests++
    return route.fulfill({ status: 403, json: { error: 'step-up-required' } })
  })
  await page.goto('/settings/apps-and-books')
  const details = page.getByText('Connection details', { exact: true })
  await details.click()
  const evidence = page
    .getByText('Last successful catalogue read', { exact: true })
    .locator('xpath=following-sibling::dd[1]')
  await expect(evidence.locator('time')).toHaveAttribute(
    'datetime',
    new Date(catalogueLibrary.asset.snapshot.recordedAt).toISOString(),
  )
  await expect(evidence).toContainText('last known')
  await details.click()
  const renew = page.getByRole('button', { name: 'Renew token', exact: true })
  await renew.click()
  const editor = page.getByRole('dialog', {
    name: 'Renew Apps and Books token',
  })
  const facts = editor.locator('dl[aria-label="Location being renewed"]')
  await expect(facts).toContainText('Fixture library')
  await expect(facts).toContainText('fixture-library')
  await expect(facts.locator('time').first()).toHaveAttribute(
    'datetime',
    new Date(expiresAt).toISOString(),
  )
  const token = editor.getByLabel('Replacement content token', { exact: true })
  await token.fill('synthetic-location-token')
  await expect(token).toHaveAttribute('type', 'password')
  await editor.getByRole('button', { name: 'Renew token', exact: true }).click()
  const prompt = page.getByRole('dialog', {
    name: 'Confirm with your identity provider',
  })
  await expect(prompt).toBeVisible()
  await expect(facts).toBeVisible()
  await prompt.getByRole('button', { name: 'Cancel', exact: true }).click()
  await expect(editor).toBeVisible()
  await expect(facts).toContainText('Fixture library')
  await expect(editor.getByRole('alert')).toContainText(
    'needs recent confirmation',
  )
  await editor
    .getByRole('button', { name: 'Close Renew Apps and Books token' })
    .click()
  await page
    .getByRole('dialog', { name: 'Discard unsaved changes?' })
    .getByRole('button', { name: 'Discard', exact: true })
    .click()
  await renew.click()
  await expect(token).toBeEmpty()
  expect(renewalRequests).toBe(1)
})

for (const [route, caption, name, status, optional] of [
  [
    '/library/apps',
    'Recorded assets for Unnamed Apps and Books location',
    'opaque-id',
    '0 deployed, 0 pending, 0 failed',
    'Device assignable',
  ],
  [
    '/library/signed-packages',
    'Catalogue items',
    'Example Tool',
    'Revision 1, version 1.2.3',
    null,
  ],
  [
    '/devices/enrolment/mdm',
    'MDM-only device enrolments',
    'iPhone · SYNTHETIC-SERIAL',
    'Active',
    'Bootstrap token',
  ],
] as const) {
  test(`compact catalogue and enrolment lists keep ${caption} in view`, async ({
    page,
  }) => {
    await installConsole(page)
    await page.addInitScript(
      (key) => localStorage.setItem(key, 'compact'),
      'brewmdm.console.density.v1:' + sessionId,
    )
    await page.goto(route)
    const table = page.getByRole('table', { name: caption, exact: true })
    const row = table.locator('tbody tr').first()
    await expect(row).toContainText(name)
    await expect(row).toContainText(status)
    await page.evaluate(() => document.fonts.ready)
    for (const [width, height, limit] of [
      [1440, 900, 200],
      [1280, 800, 220],
    ] as const) {
      await page.setViewportSize({ width, height })
      await page.evaluate(
        () =>
          new Promise<void>((done) =>
            requestAnimationFrame(() => requestAnimationFrame(() => done())),
          ),
      )
      const metrics = await row.evaluate((node) => {
        const box = node.getBoundingClientRect()
        const frame = node.closest('[data-slot="table-container"]')!
        return {
          first: box.top,
          height: box.height,
          overflow: frame.scrollWidth - frame.clientWidth,
          page: document.documentElement.scrollWidth - innerWidth,
        }
      })
      expect.soft(metrics.first, caption).toBeLessThanOrEqual(limit)
      expect.soft(metrics.height, caption).toBe(36)
      expect.soft(metrics.overflow, caption).toBe(0)
      expect.soft(metrics.page, caption).toBe(0)
      await expect
        .soft(row.getByRole('cell').filter({ hasText: name }).first())
        .toBeInViewport({ ratio: 0.99 })
      await expect
        .soft(row.getByRole('cell').filter({ hasText: status }).first())
        .toBeInViewport({ ratio: 0.99 })
    }
    if (optional) {
      const column = table.getByRole('columnheader', { name: optional })
      await expect(column).toHaveCount(0)
      await page.getByRole('button', { name: 'Columns', exact: true }).click()
      await page.getByRole('menuitemcheckbox', { name: optional }).click()
      await expect(column).toBeVisible()
      await page.reload()
      await expect(column).toBeVisible()
    }
  })
}
