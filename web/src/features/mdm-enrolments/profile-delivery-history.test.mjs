import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import enrolments from '../../../../internal/httpapi/testdata/mdm-enrolment-read/list.json' with { type: 'json' }
import detail from '../../../../internal/httpapi/testdata/mdm-enrolment-read/detail.json' with { type: 'json' }
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const { enrolmentId } = detail.enrolment
const enrolmentPath = `/api/v1/mdm/enrolments/${enrolmentId}`
const deliveriesPath = `/api/v1/mdm/profiles/enrolments/${enrolmentId}`
const id = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`
const attachmentPath = `${deliveriesPath}/deliveries/${id(1)}/mobileconfig`
const filename = 'profile-機密-設定.mobileconfig'
const disposition = `attachment; filename="profile.mobileconfig"; filename*=UTF-8''${encodeURIComponent(filename)}`
const bytes = Buffer.from('<plist version="1.0">\n  <dict/>\n</plist>\n\n')
const csrf = 'profile-history-fixture'
const dispatch = {
  id: id(1),
  profileId: id(2),
  profileIdentifier: 'com.example.fixture.wifi',
  profileUuid: id(3),
  displayName: '機密 設定',
  commandUuid: id(4),
  source: 'raw_upload',
  requestedAt: '2026-10-13T07:00:00Z',
  payloadTypes: ['com.apple.wifi.managed'],
  state: 'acknowledged',
  sentAt: '2026-10-13T08:00:00Z',
}
const template = {
  ...dispatch,
  id: id(5),
  profileId: id(6),
  profileIdentifier: 'com.example.fixture.template',
  profileUuid: id(7),
  displayName: 'Fixture expanded template',
  commandUuid: id(8),
}
const declaration = {
  id: id(9),
  profileId: id(10),
  profileIdentifier: 'com.example.fixture.declarative',
  profileUuid: id(11),
  displayName: 'Fixture declaration reference',
  commandUuid: null,
  source: 'raw_upload',
  requestedAt: dispatch.requestedAt,
  payloadTypes: dispatch.payloadTypes,
  selectedRoute: 'declarative',
}

const fetched = {
  ...declaration,
  id: id(15),
  profileId: id(16),
  profileUuid: id(17),
  commandUuid: id(18),
  displayName: 'Fixture fetched declaration',
  // The assignment has since switched routes. The download evidence is historical.
  selectedRoute: 'imperative',
}
const fetchedPath = `${deliveriesPath}/deliveries/${fetched.id}/mobileconfig`
const fetchedFilename = 'profile-Fixture-fetched-declaration.mobileconfig'
const fetchedBytes = Buffer.from('<plist version="1.0">\n<dict />\n</plist>\n')

const assignment = {
  assignmentId: id(13),
  revision: 3,
  profileId: id(14),
  displayName: 'Fixture Wi-Fi assignment retry',
}
const assignmentPath = `${deliveriesPath}/assignments/${assignment.assignmentId}/revisions/3/profiles/${assignment.profileId}/mobileconfig`
const assignmentFilename = 'profile-Fixture-Wi-Fi-Retry.mobileconfig'
const assignmentBytes = Buffer.from('<plist version="1.0"><dict/></plist>')
// The fetched revision has no corresponding delivery row or InstallProfile send.
const fetchedAssignment = {
  assignmentId: id(19),
  revision: 2,
  profileId: id(20),
  displayName: 'Fixture fetched assignment revision',
}
const fetchedAssignmentPath = `${deliveriesPath}/assignments/${fetchedAssignment.assignmentId}/revisions/2/profiles/${fetchedAssignment.profileId}/mobileconfig`
const fetchedAssignmentFilename =
  'profile-Fixture-fetched-assignment.mobileconfig'
const fetchedAssignmentBytes = Buffer.from(
  '<plist version="1.0">\n  <dict />\n</plist>\n\n',
)
const attachments = new Map([
  [attachmentPath, { body: bytes, disposition }],
  ...[
    [assignmentPath, assignmentBytes, assignmentFilename],
    [fetchedPath, fetchedBytes, fetchedFilename],
    [fetchedAssignmentPath, fetchedAssignmentBytes, fetchedAssignmentFilename],
  ].map(([path, body, name]) => [
    path,
    { body, disposition: `attachment; filename="${name}"` },
  ]),
])

test(
  'device Configuration downloads fetched and dispatched profiles offered by delivery history',
  { timeout: 60_000 },
  async () => {
    const server = await preview({
      preview: { host: '127.0.0.1', port: 0, strictPort: true },
    })
    let browser
    try {
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })

      async function openHistory(role, invalidDelivery) {
        const admin = role === 'admin'
        const page = await browser.newPage({ serviceWorkers: 'block' })
        page.setDefaultTimeout(10_000)
        const attachmentRequests = []
        await page.route('**/*', async (route) => {
          const request = route.request()
          const url = new URL(request.url())
          if (url.origin !== origin) return route.abort('blockedbyclient')
          const path = url.pathname
          if (!path.startsWith('/api/')) return route.continue()
          if (path.endsWith('/mobileconfig')) {
            attachmentRequests.push(`${request.method()} ${path}`)
            const attachment = attachments.get(path)
            if (
              admin &&
              attachment &&
              url.search === '' &&
              request.method() === 'GET' &&
              request.postData() === null &&
              request.headers()['x-csrf-token'] === csrf
            )
              return route.fulfill({
                body: attachment.body,
                headers: {
                  'Content-Type': 'application/x-apple-aspen-config',
                  'Content-Disposition': attachment.disposition,
                },
              })
            return route.fulfill({ status: 403 })
          }
          if (request.method() === 'GET') {
            if (path === '/api/v1/session') {
              const expiresAt = new Date(Date.now() + 5 * 60_000).toISOString()
              return route.fulfill({
                headers: {
                  'Set-Cookie': `__Host-brewmdm-csrf=${csrf}; Path=/; Secure; SameSite=Strict`,
                },
                json: {
                  authenticated: true,
                  userId: id(12),
                  displayName: 'Fixture operator',
                  role,
                  ownerAuthority: false,
                  capabilities: [
                    'fleet.read',
                    'operations.read',
                    ...(admin ? ['device-secrets.reveal'] : []),
                  ],
                  scope: 'general',
                  idleExpiresAt: expiresAt,
                  absoluteExpiresAt: expiresAt,
                },
              })
            }
            if (path === enrolmentPath) return route.fulfill({ json: detail })
            if (path === deliveriesPath)
              return route.fulfill({
                json: {
                  deliveries: invalidDelivery
                    ? [invalidDelivery]
                    : [
                        admin
                          ? { ...dispatch, downloadAvailable: true }
                          : dispatch,
                        template,
                        declaration,
                        admin
                          ? {
                              ...fetched,
                              downloadAvailable: true,
                              downloadEvidence: 'declarative-fetch',
                            }
                          : fetched,
                      ],
                  ...(admin
                    ? { assignmentDownloads: [assignment, fetchedAssignment] }
                    : {}),
                },
              })
          }
          return route.fulfill({ status: 404, json: { error: 'not-found' } })
        })
        await page.goto(
          `${origin}/devices/enrolments/${enrolmentId}?tab=overview`,
        )
        await page
          .getByRole('navigation', { name: 'Device record tabs' })
          .getByRole('link', { name: 'Configuration', exact: true })
          .click()
        const history = page.getByRole('table', {
          name: 'Profile deliveries for this enrolment',
        })
        if (invalidDelivery) {
          await expect(
            page.getByText('Profile deliveries could not be loaded.'),
          ).toBeVisible()
          await expect(history).toHaveCount(0)
          return { page, history, attachmentRequests }
        }
        await expect(
          history,
          'delivery history renders a fetched profile without a send timestamp',
        ).toBeVisible()
        for (const row of [dispatch, template, declaration, fetched])
          await expect(
            history.getByRole('cell', { name: row.displayName, exact: true }),
          ).toBeVisible()
        return { page, history, attachmentRequests }
      }

      const admin = await openHistory('admin')
      const downloadButton = { name: 'Download .mobileconfig', exact: true }
      await expect(
        admin.history.getByRole('button', downloadButton),
      ).toHaveCount(2)
      assert.deepEqual(admin.attachmentRequests, [])
      const action = admin.history
        .getByRole('row')
        .filter({ hasText: dispatch.displayName })
        .getByRole('button', downloadButton)
      const [file] = await Promise.all([
        admin.page.waitForEvent('download'),
        action.click(),
      ])
      assert.equal(file.suggestedFilename(), filename)
      assert.ok(
        (await readFile(await file.path())).equals(bytes),
        'downloaded profile bytes match the fixture attachment',
      )
      assert.deepEqual(admin.attachmentRequests, [`GET ${attachmentPath}`])

      const fetchedRow = admin.history.getByRole('row').filter({
        has: admin.page.getByRole('cell', {
          name: fetched.displayName,
          exact: true,
        }),
      })
      await expect(
        fetchedRow.getByRole('cell', { name: 'Not recorded', exact: true }),
      ).toBeVisible()
      await expect(
        fetchedRow.getByText('Fetched by device', { exact: true }),
      ).toBeVisible()
      await expect(fetchedRow.getByText(/installed/iu)).toHaveCount(0)
      const [fetchedFile] = await Promise.all([
        admin.page.waitForEvent('download'),
        fetchedRow.getByRole('button', downloadButton).click(),
      ])
      assert.equal(fetchedFile.suggestedFilename(), fetchedFilename)
      assert.ok((await readFile(await fetchedFile.path())).equals(fetchedBytes))

      const assignmentHistory = admin.page.getByRole('table', {
        name: /^Additional .*profile files$/u,
      })
      await expect(
        assignmentHistory,
        'assignment history labels fetched and sent files without claiming either was installed or dispatched',
      ).toHaveAccessibleName('Additional profile files')
      await expect(
        assignmentHistory.getByRole('columnheader', {
          name: 'Profile file',
          exact: true,
        }),
      ).toBeVisible()
      const revisionRow = assignmentHistory
        .getByRole('row')
        .filter({ hasText: assignment.displayName })
      await expect(
        revisionRow.getByRole('cell', { name: '3', exact: true }),
      ).toBeVisible()
      await expect(
        assignmentHistory.getByRole('button', downloadButton),
      ).toHaveCount(2)
      const [assignmentFile] = await Promise.all([
        admin.page.waitForEvent('download'),
        revisionRow.getByRole('button', downloadButton).click(),
      ])
      assert.equal(assignmentFile.suggestedFilename(), assignmentFilename)
      assert.ok(
        (await readFile(await assignmentFile.path())).equals(assignmentBytes),
      )
      await expect(
        admin.history.getByText(fetchedAssignment.displayName, { exact: true }),
      ).toHaveCount(0)
      const fetchedRevisionRow = assignmentHistory.getByRole('row').filter({
        has: admin.page.getByRole('cell', {
          name: fetchedAssignment.displayName,
          exact: true,
        }),
      })
      await expect(
        fetchedRevisionRow.getByRole('cell', { name: '2', exact: true }),
      ).toBeVisible()
      const [fetchedAssignmentFile] = await Promise.all([
        admin.page.waitForEvent('download'),
        fetchedRevisionRow.getByRole('button', downloadButton).click(),
      ])
      assert.equal(
        fetchedAssignmentFile.suggestedFilename(),
        fetchedAssignmentFilename,
      )
      assert.ok(
        (await readFile(await fetchedAssignmentFile.path())).equals(
          fetchedAssignmentBytes,
        ),
      )
      assert.deepEqual(admin.attachmentRequests, [
        `GET ${attachmentPath}`,
        `GET ${fetchedPath}`,
        `GET ${assignmentPath}`,
        `GET ${fetchedAssignmentPath}`,
      ])

      const library = admin.page
      await library.route('**/api/v1/mdm/enrolments', (route) =>
        route.fulfill({ json: enrolments }),
      )
      let available = false
      await library.route(`**${deliveriesPath}`, (route) =>
        available
          ? route.fulfill({ json: { deliveries: [] } })
          : route.fulfill({ status: 503 }),
      )
      await library.goto(`${origin}/library/configuration/import`)
      await library
        .getByLabel('Device or group')
        .selectOption(`enrolment:${enrolmentId}`)
      await expect(
        library.getByText(/The delivery history could not be loaded/),
      ).toBeVisible()
      const empty = library.getByText(/No profile deliveries are recorded/)
      await expect(empty).toHaveCount(0)
      available = true
      await library
        .getByRole('button', { name: 'Refresh delivery history' })
        .click()
      await expect(empty).toBeVisible()
      available = false
      await library
        .getByRole('button', { name: 'Refresh delivery history' })
        .click()
      await expect(
        library.getByText(/The delivery history could not be loaded/),
      ).toBeVisible()
      await expect(empty).toHaveCount(0)

      const reader = await openHistory('auditor')
      await expect(
        reader.history.getByRole('button', downloadButton),
      ).toHaveCount(0)
      await expect(
        reader.page.getByRole('table', {
          name: /^Additional .*profile files$/u,
        }),
      ).toHaveCount(0)
      assert.deepEqual(reader.attachmentRequests, [])
      for (const invalid of [
        { ...fetched, downloadAvailable: true }, // No fetch or send evidence.
        { ...fetched, downloadEvidence: 'declarative-fetch' }, // No eligibility.
        {
          ...fetched,
          id: null,
          downloadAvailable: true,
          downloadEvidence: 'declarative-fetch',
        },
      ]) {
        const rejected = await openHistory('admin', invalid)
        assert.deepEqual(rejected.attachmentRequests, [])
        await rejected.page.close()
      }
    } finally {
      try {
        await browser?.close()
      } finally {
        await server.close()
      }
    }
  },
)
