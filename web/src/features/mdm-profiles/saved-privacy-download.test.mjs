import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import descriptor from '../../../e2e/fixtures/pppc-editor-descriptor.json' with { type: 'json' }

const id = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`
const earlier = {
  id: id(1),
  profileId: id(2),
  displayName: 'Earlier privacy policy',
  createdAt: '2026-09-21T00:00:00Z',
}
const current = {
  id: id(3),
  profileId: id(4),
  displayName: 'Current privacy policy',
  createdAt: '2026-09-22T00:00:00Z',
}
const deviceName = 'Fixture Mac'
const documentId = id(5)
const enrolmentId = id(6)
const profileUuid = id(7)
const profileIdentifier = 'com.example.fixture-privacy'
const addressBookEntry = {
  Identifier: 'com.example.app',
  IdentifierType: 'bundleID',
  CodeRequirement: 'identifier com.example.app',
  Authorization: 'Allow',
}
const editor = '/api/v1/mdm/profile-editors/pppc'
const attachment = `${editor}/${documentId}/revisions/${earlier.id}/mobileconfig`
const filename = 'profile-Earlier-Privacy.mobileconfig'
const bytes = Buffer.from('<plist><dict/>\r\n</plist>\n')
const emptyPage = { items: [], nextCursor: null }
const reads = new Map([
  [
    '/api/v1/mdm/builder/library',
    { status: 'empty', readAt: current.createdAt, items: [] },
  ],
  ['/api/v1/device-groups', emptyPage],
  ['/api/v1/mdm/layer-assignments', emptyPage],
  [
    '/api/v1/devices',
    {
      ...emptyPage,
      livenessEvaluation: {
        policyRevision: 1,
        evaluatedAt: current.createdAt,
        staleCutoff: earlier.createdAt,
      },
    },
  ],
  [
    '/api/v1/mdm/enrolments',
    {
      nextCursor: null,
      enrolments: [
        {
          enrolmentId,
          deviceName,
          platform: 'macos',
          modelFamily: 'Mac',
          osVersion: '15.0',
          state: 'active',
          correlation: 'uncorrelated',
          lastSeenAt: current.createdAt,
          createdAt: earlier.createdAt,
          apns: {
            lastOutcome: null,
            lastOutcomeAt: null,
            contactAfterAcceptance: null,
          },
          enrolmentType: 'device',
          supervised: true,
          ade: false,
          bootstrapEscrow: 'absent',
          serialNumber: null,
        },
      ],
    },
  ],
  [
    `/api/v1/mdm/profiles/enrolments/${enrolmentId}`,
    {
      // This row opens the saved document but has no dispatched bytes to offer.
      deliveries: [
        {
          id: null,
          commandUuid: null,
          documentId,
          profileId: current.profileId,
          profileIdentifier,
          profileUuid,
          displayName: current.displayName,
          payloadTypes: [descriptor.payloadType],
          source: 'editor_pppc',
          state: 'evaluation_pending',
          requestedAt: current.createdAt,
        },
      ],
    },
  ],
  [
    `${editor}/schema?enrolmentId=${enrolmentId}`,
    {
      ...descriptor,
      target: {
        OS: 'macOS',
        OSVersion: '15.0',
        Channel: 'device',
        Enrollment: 'supervised',
        Scope: 'system',
      },
      fields: descriptor.fields.map((field) => ({ ...field, available: true })),
    },
  ],
  [
    `${editor}/${documentId}`,
    {
      document: {
        id: documentId,
        revisionId: current.id,
        profileId: current.profileId,
        enrolmentId,
        profileIdentifier,
        profileUuid,
        payloadUuid: id(8),
        displayName: current.displayName,
        payload: { Services: { AddressBook: [addressBookEntry] } },
        revisions: [current, earlier],
      },
    },
  ],
])

test(
  'downloads the older saved privacy profile from the console',
  { timeout: 60_000 },
  async (t) => {
    const server = await preview({
      preview: { host: '127.0.0.1', port: 0, strictPort: true },
    })
    t.after(() => server.close())
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    const browser = await chromium.launch({
      headless: true,
      ...browserLaunchOptions(),
      timeout: 15_000,
    })
    t.after(() => browser.close())
    const context = await browser.newContext({ serviceWorkers: 'block' })
    const attachments = []
    const writes = []
    // The preview serves the built SPA only. Every API read is synthetic;
    // writes, unrecognised API routes and other origins never pass through.
    await context.route('**/*', (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin) return route.abort()
      if (request.method() !== 'GET') {
        writes.push(request.method())
        return route.abort()
      }
      if (!/^\/api(?:\/|$)/u.test(url.pathname)) return route.continue()
      const path = url.pathname + url.search
      if (url.pathname.endsWith('/mobileconfig')) attachments.push(path)
      if (path === attachment)
        return route.fulfill({
          body: bytes,
          headers: {
            'Content-Type': 'application/x-apple-aspen-config',
            'Content-Disposition': `attachment; filename="${filename}"`,
          },
        })
      if (path === '/api/v1/session')
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId: id(9),
            displayName: 'Fixture operator',
            role: 'operator',
            scope: 'general',
            ownerAuthority: false,
            capabilities: [
              'fleet.read',
              'operations.read',
              'operations.create',
            ],
            idleExpiresAt: '2099-01-01T01:00:00Z',
            absoluteExpiresAt: '2099-01-01T02:00:00Z',
          },
        })
      if (reads.has(path)) return route.fulfill({ json: reads.get(path) })
      return route.abort()
    })

    const page = await context.newPage()
    await page.goto(`${origin}/library`)
    await page
      .getByRole('link', { name: 'Profile history and policy tools' })
      .click()
    await expect(page).toHaveURL(`${origin}/library/configuration/import`)
    await page.getByLabel('Device or group').selectOption({ label: deviceName })
    const deliveries = page.getByRole('table', { name: 'Delivery history' })
    await deliveries
      .getByRole('row')
      .filter({ hasText: current.displayName })
      .getByRole('button', { name: 'Edit privacy policy' })
      .click()

    const editorDrawer = page.getByRole('dialog', { name: 'New policy' })
    await expect(
      editorDrawer.getByRole('heading', { name: 'Privacy preferences policy' }),
    ).toBeVisible()
    const history = editorDrawer.getByRole('list', { name: 'Revision history' })
    await expect(
      history.getByRole('listitem').filter({ hasText: current.displayName }),
    ).toContainText(current.id)
    const previous = history
      .getByRole('listitem')
      .filter({ hasText: earlier.displayName })
    await expect(previous).toContainText(earlier.id)
    const download = previous.getByRole('button', {
      name: 'Download saved .mobileconfig',
    })
    await expect(download).toBeVisible()
    assert.equal(attachments.length, 0, 'opening history must not fetch a file')
    const [file] = await Promise.all([
      page.waitForEvent('download', { timeout: 10_000 }),
      download.click(),
    ])
    assert.equal(attachments.length, 1, 'expected one attachment request')
    assert.ok(
      attachments[0] === attachment,
      'expected the exact older editor revision path',
    )
    assert.equal(file.suggestedFilename(), filename)
    assert.ok(
      bytes.equals(await readFile(await file.path())),
      'downloaded file must match the intercepted saved revision byte for byte',
    )
    assert.deepEqual(
      writes,
      [],
      'downloading must not write, assign or dispatch a profile',
    )
  },
)
