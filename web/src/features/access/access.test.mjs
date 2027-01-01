import assert from 'node:assert/strict'
import test from 'node:test'
import { isDeepStrictEqual } from 'node:util'
import { chromium, expect } from '@playwright/test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer, preview } from 'vite'

// @ts-expect-error TS5097 -- Node's direct TypeScript runner needs the source extension.
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import listFixture from '../../../../internal/httpapi/testdata/preauthorized-enrollment/list-mixed-states-multi-page.json' with { type: 'json' }
import mintFixture from '../../../../internal/httpapi/testdata/preauthorized-enrollment/mint-201.json' with { type: 'json' }
import revokeFixture from '../../../../internal/httpapi/testdata/preauthorized-enrollment/revoke-200.json' with { type: 'json' }

const version = 'a'.repeat(64)
const assignedUserId = '33333333-3333-4333-8333-333333333333'
const assignedCustomRoleId = '44444444-4444-4444-8444-444444444444'
const fleet = { kind: 'fleet' }
const limited = (...deviceGroupIds) => ({ kind: 'groups', deviceGroupIds })
function assignment(role = 'auditor', scope = fleet, source = 'local') {
  return { id: '55555555-5555-4555-8555-555555555555', role, scope, source }
}

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const {
  accessQueriesFromSearchParams,
  accessQueriesToSearchParams,
  editAssignments,
  createAccessApiClient,
} = await server.ssrLoadModule('/src/features/access/access-api.ts')
const {
  RolesPanel,
  UsersPanel,
  accessTabFromSearchParams,
  accessReadsFor,
  accessTabs,
  accessDataQueryKey,
  createAccessListRequestGuard,
  offersCustomRoles,
  reloadCurrentAccessQuery,
} = await server.ssrLoadModule('/src/features/access/AccessPage.tsx')
const {
  preauthorisationListPath,
  preauthorisationCSRF,
  preauthorisationExpiryInstant,
  parseMintResponse,
  parsePreauthorisationPage,
  parseRevokeResponse,
  PreauthorisationsPanel,
} = await server.ssrLoadModule(
  '/src/features/access/PreauthorisationsPanel.tsx',
)
const { consoleRouteVisible } = await server.ssrLoadModule(
  '/src/app/route-manifest.ts',
)
const { CapabilityProvider, useCapabilities } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const {
  DeviceGroupScopeDialog,
  deviceGroupScopeChanged,
  deviceGroupScopeLabel,
} = await server.ssrLoadModule(
  '/src/features/access/DeviceGroupScopeDialog.tsx',
)

const { AdmissionForm, admissionErrorMessage } = await server.ssrLoadModule(
  '/src/features/access/AdmissionPanel.tsx',
)
const { AssignUserPanel, assignmentErrorMessage, noAssignableRoleNote } =
  await server.ssrLoadModule('/src/features/access/AssignUserPanel.tsx')
const { ConsoleAPIError: AccessConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)

const { createSCIMClient } = await server.ssrLoadModule(
  '/src/features/access/scim-api.ts',
)

test('directory adoption previews use source and role choices, never assignment IDs or mixed authority', async () => {
  const mapping = {
    externalGroupId: 'lab',
    customRoleId: assignedCustomRoleId,
    scope: limited(),
  }
  const next = {
    customRoleId: assignedCustomRoleId,
    source: 'scim',
    scope: limited(),
  }
  const change = {
    userId: assignedUserId,
    userName: 'fixture',
    displayName: null,
    active: false,
    currentAssignments: [{ role: 'operator', scope: fleet, source: null }],
    nextAssignments: [next],
  }
  const preview = async (overrides) =>
    createSCIMClient(
      async () =>
        Response.json({
          version,
          observedAt: '2026-12-25T22:00:00Z',
          changes: [{ ...change, ...overrides }],
        }),
      () => '__Host-brewmdm-csrf=csrf-token',
    ).preview(mapping)
  assert.deepEqual((await preview({})).changes, [change])
  for (const bad of [
    { currentAssignments: undefined },
    { currentAssignments: [assignment()] },
    { nextAssignments: [{ ...next, source: 'local' }] },
    { nextAssignments: [next, next] },
    { nextAssignments: [{ role: 'admin', source: 'scim', scope: limited() }] },
  ])
    await assert.rejects(preview(bad), AccessConsoleAPIError)
})

test(
  'Settings Authentication requires identity management to review SCIM access and reveal a bearer once',
  { timeout: 60_000 },
  async () => {
    const bundle = await preview({
      preview: { host: '127.0.0.1', port: 0, strictPort: true },
    })
    let browser
    try {
      const origin = `http://127.0.0.1:${bundle.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const now = new Date().toISOString()
      const fixtureBearer = ['synthetic', 'one-time', 'bearer'].join('-')
      const baseUrl = 'https://console.example.test/scim/v2'
      const group = {
        externalGroupId: 'fixture/group',
        displayName: 'Directory operators',
        memberCount: 1,
        role: 'admin',
        scope: fleet,
        lastPushedAt: now,
      }
      let groups = []
      let unavailable = true
      let connectionConfigured = false
      let created = null
      let changes = 0
      let previewVersion = version
      let rotates = 0
      let rejected = false
      let reads = 0
      const visit = async (owner, managesIdentity = owner) => {
        const context = await browser.newContext({ serviceWorkers: 'block' })
        await context.route('**/*', async (route) => {
          const request = route.request()
          const { origin: target, pathname } = new URL(request.url())
          const method = request.method()
          if (target !== origin) return route.abort('blockedbyclient')
          if (method === 'GET' && !pathname.startsWith('/api/'))
            return route.continue()
          if (method === 'GET' && pathname === '/api/v1/session') {
            const expiresAt = new Date(Date.now() + 60 * 60_000).toISOString()
            return route.fulfill({
              headers: {
                'Set-Cookie':
                  '__Host-brewmdm-csrf=scim-console-fixture; Path=/; Secure; SameSite=Strict',
              },
              json: {
                authenticated: true,
                userId: '11111111-1111-4111-8111-111111111111',
                displayName: 'Fixture person',
                role: owner ? 'owner' : 'admin',
                ownerAuthority: owner,
                capabilities: managesIdentity
                  ? ['access.read', 'access.mutate', 'identity.manage']
                  : ['access.read', 'access.mutate'],
                scope: 'general',
                idleExpiresAt: expiresAt,
                absoluteExpiresAt: expiresAt,
              },
            })
          }
          if (method === 'GET' && pathname === '/api/v1/session/step-up')
            return route.fulfill({
              json: {
                method: 'identity-provider',
                elevatedUntil: null,
                windowSeconds: 300,
              },
            })
          if (
            managesIdentity &&
            method === 'GET' &&
            pathname === '/api/v1/access/custom-roles'
          )
            return route.fulfill({
              json: {
                grantable: ['fleet.read'],
                prerequisites: {},
                items: [
                  {
                    id: assignedCustomRoleId,
                    inUse: true,
                    name: 'Lab reader',
                    capabilities: ['fleet.read'],
                    revision: 1,
                  },
                ],
              },
            })
          if (pathname.startsWith('/api/v1/scim/')) {
            if (
              !managesIdentity ||
              request.headers()['x-csrf-token'] !== 'scim-console-fixture' ||
              request.headers().authorization !== undefined
            )
              return route.fulfill({
                status: 401,
                json: { error: 'unauthorized' },
              })
            if (method === 'GET' && pathname.endsWith('/status')) {
              reads++
              if (unavailable)
                return route.fulfill({
                  status: 503,
                  json: { error: 'unavailable' },
                })
              return route.fulfill({
                json: {
                  baseUrl,
                  connectionConfigured,
                  bearerCreatedAt: created,
                  lastRequestAt: groups.length ? now : null,
                  lastUnverifiedAt: groups.length ? now : null,
                  observedAt: now,
                  groups,
                  requests: groups.length
                    ? [
                        {
                          at: now,
                          method: 'POST',
                          resource: '/Groups',
                          status: 404,
                        },
                      ]
                    : [],
                },
              })
            }
            if (method === 'POST' && pathname.endsWith('/preview')) {
              assert.deepEqual(request.postDataJSON(), {
                externalGroupId: group.externalGroupId,
                ...(changes
                  ? { customRoleId: assignedCustomRoleId }
                  : { role: 'auditor' }),
                scope: limited(),
              })
              return route.fulfill({
                json: {
                  observedAt: now,
                  version: previewVersion,
                  changes: [
                    {
                      userId: assignedUserId,
                      userName: 'directory-user',
                      displayName: 'Fixture member',
                      active: true,
                      currentAssignments:
                        changes === 0
                          ? [
                              { role: 'admin', scope: fleet, source: 'local' },
                              {
                                role: 'auditor',
                                scope: limited(),
                                source: null,
                              },
                            ]
                          : changes === 1
                            ? [
                                {
                                  role: 'auditor',
                                  scope: limited(),
                                  source: 'scim',
                                },
                                {
                                  role: 'operator',
                                  scope: fleet,
                                  source: 'scim',
                                },
                              ]
                            : [
                                {
                                  role: 'operator',
                                  scope: fleet,
                                  source: 'local',
                                },
                              ],
                      nextAssignments:
                        changes === 2
                          ? [
                              {
                                customRoleId: assignedCustomRoleId,
                                scope: limited(),
                                source: 'scim',
                              },
                            ]
                          : [
                              changes
                                ? {
                                    customRoleId: assignedCustomRoleId,
                                    scope: limited(),
                                    source: 'scim',
                                  }
                                : {
                                    role: 'auditor',
                                    scope: limited(),
                                    source: 'scim',
                                  },
                              {
                                role: 'operator',
                                scope: fleet,
                                source: 'scim',
                              },
                            ],
                    },
                  ],
                },
              })
            }
            if (method === 'PUT' && pathname.endsWith('/fixture%2Fgroup')) {
              assert.deepEqual(request.postDataJSON(), {
                ...(changes
                  ? { customRoleId: assignedCustomRoleId }
                  : { role: 'auditor' }),
                scope: limited(),
                expectedVersion: 'b'.repeat(64),
              })
              changes++
              groups = [
                {
                  ...group,
                  role: changes === 1 ? 'auditor' : undefined,
                  ...(changes >= 2
                    ? { customRoleId: assignedCustomRoleId }
                    : {}),
                  scope: limited(),
                },
              ]
              return route.fulfill({ status: 204 })
            }
            if (method === 'POST' && pathname.endsWith('/credentials/rotate')) {
              rotates++
              if (!rejected) {
                rejected = true
                return route.fulfill({
                  status: 403,
                  json: { error: 'step-up-required' },
                })
              }
              created = now
              return route.fulfill({
                status: 201,
                json: { token: fixtureBearer },
              })
            }
          }
          return route.fulfill({ status: 404, json: { error: 'not-found' } })
        })
        const page = await context.newPage()
        page.setDefaultTimeout(8_000)
        await page.goto(origin)
        await page.getByRole('link', { name: 'Settings', exact: true }).click()
        await page
          .getByRole('button', { name: 'People and roles pages', exact: true })
          .click()
        await page
          .getByRole('navigation', { name: 'Settings navigation' })
          .getByRole('link', { name: 'Authentication', exact: true })
          .click()
        await expect(page).toHaveURL(`${origin}/settings/authentication`)
        return page
      }
      const nonOwner = await visit(false)
      await expect(nonOwner.getByRole('heading', { level: 1 })).toHaveText([
        'Authentication',
      ])
      await expect(
        nonOwner.getByRole('region', { name: 'SCIM provisioning' }),
      ).toHaveCount(0)
      assert.equal(reads, 0)

      const page = await visit(true)
      await page
        .getByRole('navigation', { name: 'Authentication tasks' })
        .getByRole('link', { name: 'Directory provisioning' })
        .click()
      await expect(page).toHaveURL(
        `${origin}/settings/authentication#identity-provisioning`,
      )
      const panel = page.getByRole('region', { name: 'SCIM provisioning' })
      await expect(
        panel.getByText(/SCIM status could not be read/),
      ).toBeVisible()
      unavailable = false
      await panel.getByRole('button', { name: 'Refresh SCIM' }).click()
      await expect(panel.getByText(baseUrl, { exact: true })).toBeVisible()
      const admin = await visit(false, true)
      await expect(
        admin
          .getByRole('region', { name: 'SCIM provisioning' })
          .getByText(baseUrl, { exact: true }),
      ).toBeVisible()
      await admin.close()
      await expect(
        panel.getByRole('link', {
          name: 'Identity-provider setup instructions',
        }),
      ).toHaveAttribute('href', /\/guide\/self-hosting\/identity-provider\/$/u)
      const guide = panel.getByRole('link', {
        name: 'Directory provisioning guide',
      })
      await expect(guide).toHaveAttribute(
        'href',
        /\/guide\/identity\/console-access\/#scim-provisions-people-and-groups$/u,
      )
      connectionConfigured = true
      await panel.getByRole('button', { name: 'Refresh SCIM' }).click()
      await expect(
        panel.getByRole('link', {
          name: 'Identity-provider setup instructions',
        }),
      ).toHaveCount(0)
      await expect(guide).toBeVisible()
      await expect(
        panel.getByText('No directory groups or mappings yet.'),
      ).toBeVisible()
      await expect(
        panel.getByRole('button', { name: 'Generate bearer' }),
      ).toBeEnabled()
      groups = [group]
      await panel.getByRole('button', { name: 'Refresh SCIM' }).click()
      const row = panel.getByRole('row').filter({ hasText: group.displayName })
      await expect(
        row.getByRole('cell', { name: '1', exact: true }),
      ).toBeVisible()
      await expect(panel.getByText('Refused (404)')).toBeVisible()
      await expect(
        panel.getByText(/missing or invalid bearer \(401\)/),
      ).toBeVisible()
      const select = row.getByRole('combobox')
      await expect(
        select.getByRole('option', { name: 'Owner', exact: true }),
      ).toHaveCount(0)
      await expect(row.getByRole('radio')).toHaveCount(0)
      await select.selectOption('auditor')
      await row.getByRole('radio', { name: 'Selected device groups' }).check()
      await row.getByRole('button', { name: 'Review mapping' }).click()
      const impact = panel.getByRole('region', { name: 'Mapping impact' })
      const person = impact
        .getByRole('row')
        .filter({ hasText: 'Fixture member' })
      await expect(
        person.getByRole('cell', {
          name: 'Admin (manual): All devices; Auditor (source unknown): No devices',
          exact: true,
        }),
      ).toBeVisible()
      await expect(
        person.getByRole('cell', {
          name: 'Auditor (directory): No devices; Operator (directory): All devices',
          exact: true,
        }),
      ).toBeVisible()
      await row.getByRole('radio', { name: /All devices/ }).check()
      await expect(impact).toHaveCount(0)
      previewVersion = 'b'.repeat(64)
      await row.getByRole('radio', { name: 'Selected device groups' }).check()
      await row.getByRole('button', { name: 'Review mapping' }).click()
      await expect(impact).toContainText('Scope: No devices')
      assert.equal(changes, 0)
      await impact.getByRole('button', { name: 'Save mapping' }).click()
      await expect(panel.getByText('Group mapping saved.')).toBeVisible()
      await expect(select).toHaveValue('auditor')
      assert.equal(changes, 1)
      await select.selectOption(assignedCustomRoleId)
      await row.getByRole('button', { name: 'Review mapping' }).click()
      await expect(
        person.getByRole('cell', {
          name: 'Lab reader (directory): No devices; Operator (directory): All devices',
          exact: true,
        }),
      ).toBeVisible()
      assert.equal(changes, 1)
      await impact.getByRole('button', { name: 'Save mapping' }).click()
      await expect(panel.getByText('Group mapping saved.')).toBeVisible()
      await expect(select).toHaveValue(assignedCustomRoleId)
      assert.equal(changes, 2)
      // Re-review an unchanged standing mapping so newly linked manual members
      // can be previewed and adopted without editing role or scope.
      await row.getByRole('button', { name: 'Review mapping' }).click()
      await expect(
        person.getByRole('cell', {
          name: 'Operator (manual): All devices',
          exact: true,
        }),
      ).toBeVisible()
      await expect(
        person.getByRole('cell', {
          name: 'Lab reader (directory): No devices',
          exact: true,
        }),
      ).toBeVisible()
      await impact.getByRole('button', { name: 'Save mapping' }).click()
      await expect(panel.getByText('Group mapping saved.')).toBeVisible()
      assert.equal(changes, 3)

      await panel.getByRole('button', { name: 'Generate bearer' }).click()
      await expect(panel.getByText(/It has no scheduled expiry/u)).toBeVisible()
      const confirm = panel.getByRole('button', {
        name: 'Confirm bearer change',
      })
      await confirm.click()
      const stepUp = page.getByRole('dialog', {
        name: 'Confirm with your identity provider',
      })
      await expect(stepUp).toBeVisible()
      await stepUp.getByRole('button', { name: 'Cancel', exact: true }).click()
      await expect(
        panel.getByText(/The bearer rotation was not confirmed/),
      ).toBeVisible()
      assert.equal(rotates, 1)
      await confirm.click()
      const oneTime = panel.getByRole('region', { name: 'New SCIM bearer' })
      await expect(
        oneTime.getByText(fixtureBearer, { exact: true }),
      ).toBeVisible()
      await oneTime.getByRole('button', { name: 'Hide bearer' }).click()
      await expect(panel.getByText(fixtureBearer, { exact: true })).toHaveCount(
        0,
      )
      await expect(
        panel.getByRole('button', { name: 'Rotate bearer' }),
      ).toBeEnabled()
      unavailable = true
      await panel.getByRole('button', { name: 'Refresh SCIM' }).click()
      await expect(panel.getByText(/Showing the last read/)).toBeVisible()
      await expect(
        panel.getByRole('button', { name: 'Rotate bearer' }),
      ).toBeDisabled()
      await expect(select).toBeDisabled()
    } finally {
      try {
        await browser?.close()
      } finally {
        await bundle.close()
      }
    }
  },
)

test('pre-authorisation expiry is sent as a whole-second UTC instant', async () => {
  const input = '2026-12-01T09:00'
  const expiry = preauthorisationExpiryInstant(input)
  assert.match(expiry, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/)
  assert.equal(Date.parse(expiry), new Date(input).getTime())
  assert.equal(preauthorisationExpiryInstant(''), null)
  const { readFile } = await import('node:fs/promises')
  const source = await readFile(
    'src/features/access/PreauthorisationsPanel.tsx',
    'utf8',
  )
  assert.match(
    source,
    /const expiry = preauthorisationExpiryInstant\(expiresAt\)/,
  )
  assert.match(source, /expiresAt: expiry,/)
})

test('mint rejects missing or invalid handoff instance IDs', async (t) => {
  const [{ instanceId, ...authorization }] = mintFixture.authorizations
  await t.test('accepts the valid handoff', () => {
    const parsed = parseMintResponse(mintFixture, 1)
    assert.equal(parsed.authorizations[0].instanceId, instanceId)
  })
  const nilId = '00000000-0000-0000-0000-000000000000'
  for (const [name, item] of [
    ['missing', authorization],
    ['malformed', { ...authorization, instanceId: 'not-a-uuid' }],
    ['nil', { ...authorization, instanceId: nilId }],
  ]) {
    await t.test(name, () => {
      assert.throws(() => parseMintResponse({ authorizations: [item] }, 1))
    })
  }
})

test(
  'the mint drawer finds a target group by name and submits its ID',
  { timeout: 60_000 },
  async (t) => {
    const bundle = await preview({
      preview: { host: '127.0.0.1', port: 0, strictPort: true },
    })
    let browser
    try {
      const origin = `http://127.0.0.1:${bundle.httpServer.address().port}`
      const [{ instanceId, targetGroupId }] = mintFixture.authorizations
      const group = {
        ownership: null,
        description: null,
        kind: 'static',
        currentRevision: 1,
        memberCount: 0,
        endpointCount: 0,
        createdAt: '2026-08-20T08:00:00Z',
        updatedAt: '2026-08-20T08:00:00Z',
      }
      const groupQueries = []
      const listQueries = []
      const writes = []
      const path = '/api/v1/device-enrollment/preauthorizations'
      const listed = {
        ...listFixture.items[0],
        targetGroupId: '22222222-2222-4222-8222-222222222222',
        targetGroupName: 'Existing laptops',
      }
      const matching = {
        ...listed,
        id: '88888888-8888-4888-8888-888888888888',
        targetGroupId,
        targetGroupName: 'Workshop Macs',
      }
      const second = {
        ...matching,
        id: '77777777-7777-4777-8777-777777777777',
      }
      const groupQuery = `?targetGroupId=${targetGroupId}`
      const nextQuery = `${groupQuery}&afterAuthorizationId=${matching.id}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const context = await browser.newContext({ serviceWorkers: 'block' })
      await context.route('**/*', async (route) => {
        const request = route.request()
        const { origin: target, pathname, search } = new URL(request.url())
        if (target !== origin) return route.abort('blockedbyclient')
        const method = request.method()
        if (method === 'GET' && !pathname.startsWith('/api/'))
          return route.continue()
        if (method === 'GET' && pathname === '/api/v1/session') {
          const expiresAt = new Date(Date.now() + 60 * 60_000).toISOString()
          return route.fulfill({
            headers: {
              'Set-Cookie':
                '__Host-brewmdm-csrf=mint-drawer-fixture; Path=/; Secure; SameSite=Strict',
            },
            json: {
              authenticated: true,
              userId: '11111111-1111-4111-8111-111111111111',
              displayName: 'Fixture operator',
              role: 'owner',
              ownerAuthority: true,
              capabilities: [
                'fleet.read',
                'device.approve',
                'device-groups.read',
              ],
              scope: 'general',
              idleExpiresAt: expiresAt,
              absoluteExpiresAt: expiresAt,
            },
          })
        }
        if (method === 'GET' && pathname === '/api/v1/device-groups') {
          groupQueries.push(search)
          return route.fulfill({
            json:
              search === '?cursor=next-fixture-group'
                ? {
                    items: [
                      { ...group, id: targetGroupId, name: 'Workshop Macs' },
                    ],
                    nextCursor: null,
                  }
                : {
                    items: [
                      {
                        ...group,
                        id: '22222222-2222-4222-8222-222222222222',
                        name: 'Existing laptops',
                      },
                    ],
                    nextCursor: 'next-fixture-group',
                  },
          })
        }
        if (pathname === path) {
          if (method === 'POST') {
            writes.push(request.postDataJSON())
            return route.fulfill({ status: 201, json: mintFixture })
          }
          if (method === 'GET') {
            listQueries.push(search)
            return route.fulfill({
              json: {
                schemaVersion: 1,
                items:
                  search === nextQuery
                    ? [second]
                    : search === groupQuery
                      ? [matching]
                      : [listed, matching],
                total: 2,
                nextAuthorizationId: search === groupQuery ? matching.id : null,
              },
            })
          }
        }
        return route.fulfill({ status: 404, json: { error: 'not-found' } })
      })

      const page = await context.newPage()
      page.setDefaultTimeout(10_000)
      await page.goto(`${origin}/devices/enrolment/pre-authorisations`)
      const open = page.getByRole('button', { name: 'New authorisations' })
      await expect(open).toBeVisible()
      assert.deepEqual(groupQueries, [])
      await open.click()
      const drawer = page.getByRole('dialog', { name: 'New authorisations' })
      const searchGroup = drawer.getByRole('searchbox', {
        name: 'Search groups',
      })
      await expect(searchGroup).toBeVisible()
      const firstGroup = drawer.getByRole('checkbox', {
        name: 'Select Existing laptops',
      })
      await expect(firstGroup).toBeVisible()
      assert.deepEqual(groupQueries, [''])
      await searchGroup.fill('workshop')
      await expect(firstGroup).toHaveCount(0)
      await drawer.getByRole('button', { name: 'Load more groups' }).click()
      await drawer
        .getByRole('checkbox', { name: 'Select Workshop Macs' })
        .check()
      await drawer.getByLabel('Expires at').fill('2030-01-01T12:00')
      await searchGroup.press('Enter')
      assert.deepEqual(writes, [])
      await drawer.getByRole('button', { name: 'Issue authorisations' }).click()
      assert.deepEqual(groupQueries, ['', '?cursor=next-fixture-group'])
      const minted = drawer.getByRole('region', { name: 'Minted capabilities' })
      await expect(
        minted.getByText(`Instance ID: ${instanceId}`, { exact: true }),
      ).toBeVisible()
      assert.deepEqual(
        writes.map(({ targetGroupId }) => targetGroupId),
        [targetGroupId],
      )

      await t.test(
        'the pre-authorisations filter finds and clears a named group',
        async () => {
          await page.reload()
          const table = page.getByRole('table', {
            name: 'Authorisations, newest first',
          })
          await expect(table.getByText(listed.targetGroupName)).toBeVisible()
          const filters = page.getByRole('form', {
            name: 'Authorisation filters',
          })
          const listStart = listQueries.length
          assert.deepEqual(groupQueries, ['', '?cursor=next-fixture-group'])
          await filters
            .getByRole('button', { name: 'Find target group' })
            .click()
          const search = filters.getByRole('searchbox', {
            name: 'Search groups',
          })
          await expect(
            filters.getByRole('checkbox', {
              name: 'Select Existing laptops',
            }),
          ).toBeVisible()
          await search.fill('workshop')
          await expect(filters.getByText('Existing laptops')).toHaveCount(0)
          await filters
            .getByRole('button', { name: 'Load more groups' })
            .click()
          await filters
            .getByRole('checkbox', { name: 'Select Workshop Macs' })
            .check()
          await search.press('Enter')
          assert.deepEqual(listQueries.slice(listStart), [])
          const apply = filters.getByRole('button', { name: 'Apply filters' })
          await apply.click()
          await expect(
            filters.getByText('Target group: Workshop Macs', {
              exact: true,
            }),
          ).toBeVisible()
          await expect(table.getByText(listed.targetGroupName)).toHaveCount(0)
          await expect(
            table.getByText(matching.id, { exact: true }),
          ).toBeVisible()
          await page
            .getByRole('button', { name: 'Load more', exact: true })
            .click()
          await expect(
            table.getByText(second.id, { exact: true }),
          ).toBeVisible()
          await filters
            .getByRole('button', { name: 'Remove Workshop Macs' })
            .click()
          await apply.click()
          await expect(table.getByText(listed.targetGroupName)).toBeVisible()
          await expect(
            filters.getByText('Target group: Workshop Macs', {
              exact: true,
            }),
          ).toHaveCount(0)
          assert.deepEqual(listQueries.slice(listStart), [
            groupQuery,
            nextQuery,
            '',
          ])
          assert.deepEqual(groupQueries, [
            '',
            '?cursor=next-fixture-group',
            '',
            '?cursor=next-fixture-group',
          ])
          assert.equal(writes.length, 1)
        },
      )
    } finally {
      try {
        await browser?.close()
      } finally {
        await bundle.close()
      }
    }
  },
)

test(
  'the pre-authorisations route lists retained rows and keeps read refusals distinct from retry',
  { timeout: 60_000 },
  async () => {
    const bundle = await preview({
      preview: { host: '127.0.0.1', port: 0, strictPort: true },
    })
    let browser
    try {
      const origin = `http://127.0.0.1:${bundle.httpServer.address().port}`
      const [active, revoked] = listFixture.items
      const path = '/api/v1/device-enrollment/preauthorizations'
      const csrf = 'authorisation-list-fixture'
      let status = 403
      let expectedSearch = ''
      let groupRequests = 0
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const context = await browser.newContext({ serviceWorkers: 'block' })
      await context.route('**/*', async (route) => {
        const request = route.request()
        const url = new URL(request.url())
        if (url.origin !== origin) return route.abort('blockedbyclient')
        if (request.method() !== 'GET') return route.abort('blockedbyclient')
        if (!url.pathname.startsWith('/api/')) return route.continue()
        if (url.pathname === '/api/v1/session') {
          const expiresAt = new Date(Date.now() + 60 * 60_000).toISOString()
          return route.fulfill({
            headers: {
              'Set-Cookie': `__Host-brewmdm-csrf=${csrf}; Path=/; Secure; SameSite=Strict`,
            },
            json: {
              authenticated: true,
              userId: '11111111-1111-4111-8111-111111111111',
              displayName: 'Fixture operator',
              role: 'owner',
              ownerAuthority: true,
              capabilities: ['fleet.read', 'device.approve'],
              scope: 'general',
              idleExpiresAt: expiresAt,
              absoluteExpiresAt: expiresAt,
            },
          })
        }
        if (url.pathname === '/api/v1/device-groups') groupRequests++
        if (url.pathname !== path)
          return route.fulfill({ status: 404, json: { error: 'not-found' } })
        const headers = request.headers()
        if (
          url.search !== expectedSearch ||
          headers['x-csrf-token'] !== csrf ||
          headers['content-type'] !== undefined ||
          headers['idempotency-key'] !== undefined
        )
          return route.fulfill({
            status: 400,
            json: { error: 'invalid-request' },
          })
        if (status === 403)
          return route.fulfill({ status, json: { error: 'forbidden' } })
        if (status === 503)
          return route.fulfill({
            status,
            json: { error: 'unavailable', retryable: true },
          })
        if (status === 'invalid-response')
          return route.fulfill({ json: { ...listFixture, schemaVersion: 0 } })
        return route.fulfill({
          json: {
            ...listFixture,
            total: 2,
            nextAuthorizationId: null,
            // The group write and list contracts require a non-empty name,
            // not a name that remains non-empty after trimming.
            items: [
              { ...active, batchSize: 1, createdAt: '2026-09-14T12:01:00Z' },
              {
                ...revoked,
                batchSize: 1,
                mintBatchId: '88888888-8888-4888-8888-888888888888',
                targetGroupId: '77777777-7777-4777-8777-777777777777',
                targetGroupName: ' ',
              },
            ],
          },
        })
      })

      const page = await context.newPage()
      await page.goto(`${origin}/devices/enrolment/pre-authorisations`)
      const table = page.getByRole('table', {
        name: 'Authorisations, newest first',
      })
      const retry = page.getByRole('button', { name: 'Try again' })
      await expect(page.getByRole('alert')).toContainText(
        'Retrying cannot succeed',
      )
      await expect(table).toHaveCount(0)
      await expect(retry).toHaveCount(0)

      status = 503
      await page.reload()
      const alert = page.getByRole('alert')
      await expect(alert).toContainText('server is temporarily unavailable')
      await expect(retry).toBeVisible()
      await expect(table).toHaveCount(0)

      status = 'invalid-response'
      await retry.click()
      await expect(alert).toContainText('Server returned invalid response')
      await expect(retry).toBeVisible()
      await expect(table).toHaveCount(0)

      status = 200
      await retry.click()
      const retained = table.getByRole('row').filter({ hasText: revoked.id })
      await expect(retained.getByText('revoked', { exact: true })).toBeVisible()
      const current = table.getByRole('row').filter({ hasText: active.id })
      await expect(current.getByText('active', { exact: true })).toBeVisible()
      await expect(retry).toHaveCount(0)
      await expect(page.getByRole('alert')).toHaveCount(0)

      const filters = page.getByRole('form', { name: 'Authorisation filters' })
      await expect(
        filters.getByRole('button', { name: 'Find target group' }),
      ).toHaveCount(0)
      await filters
        .getByRole('textbox', { name: 'Target group ID' })
        .fill(active.targetGroupId)
      expectedSearch = `?targetGroupId=${active.targetGroupId}`
      const filtered = page.waitForResponse(
        (response) => response.url() === `${origin}${path}${expectedSearch}`,
      )
      await filters.getByRole('button', { name: 'Apply filters' }).click()
      assert.equal((await filtered).status(), 200)
      await expect(
        filters.getByText(`Target group ID: ${active.targetGroupId}`, {
          exact: true,
        }),
      ).toBeVisible()
      assert.equal(groupRequests, 0)
    } finally {
      try {
        await browser?.close()
      } finally {
        await bundle.close()
      }
    }
  },
)

test('the pre-authorisations toolbar leads, with create beside the filters and no section header', () => {
  const markup = renderToStaticMarkup(
    createElement(
      CapabilityProvider,
      {
        role: 'owner',
        ownerAuthority: true,
        sessionIdentity: {},
        capabilities: ['fleet.read', 'device.approve'],
      },
      createElement(PreauthorisationsPanel, { active: false }),
    ),
  )
  const filters = markup.indexOf('aria-label="Authorisation filters"')
  const create = markup.indexOf('New authorisations')
  const collection = markup.indexOf('Loading authorisations')
  assert.ok(filters !== -1 && create !== -1 && collection !== -1)
  assert.ok(
    filters < create && create < collection,
    'filters and create share the toolbar above the collection',
  )
  assert.equal(markup.includes('Device enrolment'), false)
  assert.equal(markup.includes('>Authorisations</h2>'), false)
  const withoutApproval = renderToStaticMarkup(
    createElement(
      CapabilityProvider,
      {
        role: 'auditor',
        ownerAuthority: false,
        sessionIdentity: {},
        capabilities: ['fleet.read'],
      },
      createElement(PreauthorisationsPanel, { active: false }),
    ),
  )
  // The closed drawer keeps its title in the markup; the toolbar action is what goes.
  assert.equal(withoutApproval.includes('console-list-page__actions'), false)
  assert.equal(markup.includes('console-list-page__actions'), true)
})

test('mint rejects short, empty, duplicate and unusable capability handoffs', () => {
  const [one] = mintFixture.authorizations
  const two = { ...one, id: '44444444-4444-4444-8444-444444444444' }
  for (const authorizations of [
    [],
    [one],
    [one, { ...two, capability: '' }],
    [one, one],
  ]) {
    assert.throws(() => parseMintResponse({ authorizations }, 2))
  }
  assert.deepEqual(
    parseMintResponse({ authorizations: [one, two] }, 2).authorizations,
    [one, two],
  )
})

test('mint rejects malformed successful responses before showing capabilities', () => {
  const [minted] = parseMintResponse(mintFixture, 1).authorizations
  assert.equal(minted.id, '33333333-3333-4333-8333-333333333333')
  assert.equal(minted.instanceId, '88888888-8888-4888-8888-888888888888')
  assert.equal(minted.capability, mintFixture.authorizations[0].capability)
  for (const value of [
    {},
    { authorizations: null },
    { authorizations: [{}] },
  ]) {
    assert.throws(() => parseMintResponse(value, 1))
  }
})

test('list and revoke reject malformed or unrelated success', () => {
  assert.equal(typeof parsePreauthorisationPage, 'function')
  assert.equal(typeof parseRevokeResponse, 'function')
  assert.throws(() => parsePreauthorisationPage({}))
  assert.equal(parsePreauthorisationPage(listFixture).items.length, 2)
  const reusablePage = {
    ...listFixture,
    items: [{ ...listFixture.items[0], maximumUses: 25, useCount: 3 }],
  }
  assert.equal(parsePreauthorisationPage(reusablePage).items[0].maximumUses, 25)
  for (const [maximumUses, useCount] of [
    [0, 0],
    [10001, 0],
    [25, 26],
  ]) {
    assert.throws(() =>
      parsePreauthorisationPage({
        ...listFixture,
        items: [{ ...listFixture.items[0], maximumUses, useCount }],
      }),
    )
  }
  assert.throws(() =>
    parseRevokeResponse(
      {
        authorization: {
          id: '44444444-4444-4444-8444-444444444444',
          state: 'revoked',
          alreadyRevoked: true,
        },
      },
      '33333333-3333-4333-8333-333333333333',
    ),
  )
  assert.equal(
    parseRevokeResponse(revokeFixture, revokeFixture.authorization.id),
    false,
  )
})

test.after(async () => {
  await server.close()
})

test('access list controls round-trip as shareable query state without cursors', () => {
  const queries = accessQueriesFromSearchParams(
    new URLSearchParams(
      'usersSearch=owner&usersRole=owner&usersSort=role&usersDirection=asc',
    ),
  )
  assert.deepEqual(queries.users, {
    search: 'owner',
    role: 'owner',
    sort: 'createdAt',
    direction: 'asc',
  })
  assert.equal(accessQueriesToSearchParams(queries).has('cursor'), false)
})

test('access has no invitations, passkeys or recovery to read', () => {
  assert.deepEqual(
    accessTabs('people-and-roles').map((tab) => tab.id),
    ['people', 'roles'],
  )
  assert.equal(
    accessTabFromSearchParams(
      new URLSearchParams('tab=invitations'),
      'people-and-roles',
    ),
    'people',
  )
  assert.deepEqual([...accessReadsFor('people-and-roles')], ['users'])
  assert.deepEqual([...accessReadsFor('authentication')], ['oidc'])
  assert.deepEqual([...accessReadsFor('api-tokens')], [])
  const client = createAccessApiClient({ cookies: () => '' })
  for (const retired of [
    'listInvitations',
    'getRecoveryAddress',
    'registerRecoveryAddress',
  ]) {
    assert.equal(retired in client, false, retired)
  }
})

test('access tabs retain the route query and no longer host authorisations or invitations', () => {
  assert.deepEqual(
    accessTabs().map((tab) => tab.id),
    ['people', 'roles'],
  )
  assert.deepEqual(
    accessTabs('authentication').map((tab) => tab.id),
    ['authentication'],
  )
  assert.deepEqual(
    accessTabs('api-tokens').map((tab) => tab.id),
    ['api-tokens'],
  )
  assert.equal(
    accessTabFromSearchParams(new URLSearchParams('tab=people'), 'api-tokens'),
    'api-tokens',
  )
  const matrix = renderToStaticMarkup(
    createElement(RolesPanel, {
      roleCapabilities: [
        {
          role: 'owner',
          capabilities: [
            'access.read',
            'fleet.metadata.redact',
            'future-feature.inspect',
          ],
        },
        { role: 'auditor', capabilities: ['access.read'] },
      ],
    }),
  )
  assert.match(matrix, /Role capabilities/)
  assert.match(matrix, /View access/)
  assert.match(matrix, /Redact fleet metadata/)
  assert.match(matrix, /Future feature: Inspect/)
  assert.match(matrix, /Not granted/)
  assert.doesNotMatch(matrix, /fleet\.metadata\.redact/)
  assert.equal(
    accessTabFromSearchParams(new URLSearchParams('tab=roles')),
    'roles',
  )
  // Pre-authorisations moved to Devices > Enrolment; the router redirects the
  // old tab link before the Access page renders.
  assert.equal(
    accessTabFromSearchParams(new URLSearchParams('tab=authorisations')),
    'people',
  )
})

test('switching Access tabs keeps the read-query identity stable', () => {
  const people = new URLSearchParams('usersSearch=owner&tab=people')
  const authorisations = new URLSearchParams(
    'usersSearch=owner&tab=authorisations',
  )
  assert.equal(accessDataQueryKey(people), accessDataQueryKey(authorisations))
  assert.equal(
    accessDataQueryKey(new URLSearchParams('view=activity')),
    accessDataQueryKey(new URLSearchParams()),
  )
  assert.notEqual(
    accessDataQueryKey(people),
    accessDataQueryKey(new URLSearchParams('usersSearch=admin&tab=people')),
  )
})

test('preauthorisation list sends only documented filter and cursor keys', () => {
  assert.equal(
    preauthorisationListPath({
      state: 'consumed',
      targetGroupId: '55555555-5555-4555-8555-555555555555',
      afterAuthorizationId: '33333333-3333-4333-8333-333333333333',
    }),
    '/api/v1/device-enrollment/preauthorizations?state=consumed&targetGroupId=55555555-5555-4555-8555-555555555555&afterAuthorizationId=33333333-3333-4333-8333-333333333333',
  )
})

test('authorisation CSRF rejects absent and duplicate cookie names', () => {
  assert.equal(preauthorisationCSRF('other=value'), null)
  assert.equal(preauthorisationCSRF('__Host-brewmdm-csrf=one'), 'one')
  assert.equal(
    preauthorisationCSRF('__Host-brewmdm-csrf=one; __Host-brewmdm-csrf=two'),
    null,
  )
})

test('a whitespace-only access search is not sent', async () => {
  const calls = []
  const client = createAccessApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (input) => {
      calls.push(input)
      return Response.json({
        items: [],
        nextCursor: null,
        roleCapabilities: ['owner', 'admin', 'operator', 'auditor'].map(
          (role) => ({ role, capabilities: [] }),
        ),
      })
    },
  })
  await client.listUsers({ search: '   ' })
  await client.listUsers({ search: ' owner ' })
  for (const [index, path] of calls.entries()) {
    const query = new URL(path, 'http://localhost').searchParams
    assert.equal(query.get('search'), index === 0 ? null : 'owner')
  }
})

test('people projection exposes identity, sign-in and server role capabilities', async () => {
  const profile = {
    name: 'Example Provider Profile',
    email: 'provider-profile@example.test',
    recordedAt: '2026-08-25T08:00:00Z',
  }
  let ssoProfile = profile
  const client = createAccessApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      Response.json({
        items: [
          {
            id: '11111111-1111-4111-8111-111111111111',
            displayName: null,
            email: 'person@example.test',
            ssoProfile,
            signInMethods: ['passkey', 'email'],
            lastSignInMethod: 'sso',
            protectedOwner: false,
            ownerProtectionReasons: [],
            lifecycle: {
              changeRoleOptions: ['operator', 'auditor'],
              disable: { allowed: true, reasons: [] },
              remove: { allowed: true, reasons: [] },
              reinstate: { allowed: false, reasons: ['invalid-state'] },
            },
            lastSignInAt: '2026-08-25T08:00:00Z',
            version,
            role: 'admin',
            roleSource: null,
            customRoleId: null,
            customRoleName: null,
            assignments: [assignment('admin', fleet, null)],
            directoryManaged: false,
            removedAt: null,
            state: 'active',
            createdAt: '2026-08-20T08:00:00Z',
            disabledAt: null,
          },
        ],
        nextCursor: null,
        roleCapabilities: [
          {
            role: 'owner',
            capabilities: [
              'access.read',
              'access.mutate',
              'future-feature.inspect',
            ],
          },
          { role: 'admin', capabilities: ['access.read', 'access.mutate'] },
          { role: 'operator', capabilities: [] },
          { role: 'auditor', capabilities: ['access.read'] },
        ],
      }),
  })
  const page = await client.listUsers()
  assert.equal(page.items[0].email, 'person@example.test')
  assert.deepEqual(page.items[0].ssoProfile, profile)
  ssoProfile = { ...profile, unexpected: true }
  await assert.rejects(client.listUsers())
  assert.deepEqual(page.items[0].signInMethods, ['passkey', 'email'])
  assert.equal(page.roleCapabilities[1].role, 'admin')
  assert.ok(
    page.roleCapabilities[0].capabilities.includes('future-feature.inspect'),
  )
})

test('people projection accepts a person with no console role', async () => {
  const person = (role) => ({
    id: '22222222-2222-4222-8222-222222222222',
    displayName: null,
    email: null,
    ssoProfile: null,
    signInMethods: ['sso'],
    lastSignInMethod: null,
    protectedOwner: false,
    ownerProtectionReasons: [],
    lifecycle: {
      changeRoleOptions: ['admin', 'operator', 'auditor'],
      disable: { allowed: true, reasons: [] },
      remove: { allowed: true, reasons: [] },
      reinstate: { allowed: false, reasons: ['invalid-state'] },
    },
    lastSignInAt: null,
    version,
    role,
    roleSource: null,
    customRoleId: null,
    customRoleName: null,
    assignments: role === null ? [] : [assignment(role, fleet, null)],
    directoryManaged: false,
    removedAt: null,
    state: 'active',
    createdAt: '2026-08-20T08:00:00Z',
    disabledAt: null,
  })
  const respond = (role) =>
    createAccessApiClient({
      cookies: () => '__Host-brewmdm-csrf=csrf-token',
      fetch: async () =>
        Response.json({
          items: [person(role)],
          nextCursor: null,
          roleCapabilities: ['owner', 'admin', 'operator', 'auditor'].map(
            (entry) => ({ role: entry, capabilities: [] }),
          ),
        }),
    }).listUsers()
  const page = await respond(null)
  assert.deepEqual(page.items[0].assignments, [])
  await assert.rejects(respond('superuser'))
})

test('people projection requires the closed directory management flag', async () => {
  const respond = (extra) =>
    createAccessApiClient({
      cookies: () => '__Host-brewmdm-csrf=csrf-token',
      fetch: async () =>
        Response.json({
          items: [{ ...listedPerson(), ...extra }],
          nextCursor: null,
          roleCapabilities: ['owner', 'admin', 'operator', 'auditor'].map(
            (entry) => ({ role: entry, capabilities: [] }),
          ),
        }),
    }).listUsers()
  assert.equal(
    (await respond({ directoryManaged: true })).items[0].directoryManaged,
    true,
  )
  await assert.rejects(respond({ directoryManaged: null }))
  await assert.rejects(respond({ directoryManaged: undefined }))
  const denied = { allowed: false, reasons: ['directory-managed'] }
  const managed = await respond({
    directoryManaged: true,
    lifecycle: {
      changeRoleOptions: [],
      disable: denied,
      remove: denied,
      reinstate: {
        allowed: false,
        reasons: ['directory-managed', 'invalid-state'],
      },
    },
  })
  assert.deepEqual(managed.items[0].lifecycle.disable, denied)
})

test('Access advises how to suspend a directory-managed person for good', () => {
  const markup = (person, canMutate = true) =>
    renderToStaticMarkup(
      createElement(UsersPanel, {
        users: { items: [person], nextCursor: null, roleCapabilities: [] },
        paginationEnabled: true,
        query: {},
        onQueryChange: () => undefined,
        onLoadMore: () => undefined,
        canMutate,
        api: { changeLifecycle: async () => undefined },
        onChanged: async () => true,
      }),
    )
  const advice = /directory can reinstate this person[\s\S]*identity provider/i
  assert.match(markup({ ...listedPerson(), directoryManaged: true }), advice)
  assert.match(
    markup({
      ...listedPerson(),
      directoryManaged: true,
      state: 'disabled',
      disabledAt: '2026-08-21T08:00:00Z',
    }),
    advice,
  )
  assert.doesNotMatch(markup(listedPerson()), advice)
  // The directory can never change a person promoted locally to Owner.
  assert.doesNotMatch(
    markup({
      ...listedPerson(),
      directoryManaged: true,
      assignments: [assignment('owner')],
    }),
    advice,
  )
  // A removed person is a terminal tombstone: the directory cannot bring it back.
  assert.doesNotMatch(
    markup({
      ...listedPerson(),
      directoryManaged: true,
      state: 'disabled',
      disabledAt: '2026-08-21T08:00:00Z',
      removedAt: '2026-08-21T08:00:00Z',
    }),
    advice,
  )
})

test('People shows labelled SSO values alongside account identity', () => {
  const person = {
    ...listedPerson(),
    email: 'account@example.test',
    ssoProfile: {
      name: 'Example Provider Profile',
      email: 'provider-profile@example.test',
      recordedAt: '2026-08-25T08:00:00Z',
    },
  }
  const markup = renderToStaticMarkup(
    createElement(UsersPanel, {
      users: { items: [person], nextCursor: null, roleCapabilities: [] },
      paginationEnabled: true,
      query: {},
      onQueryChange: () => undefined,
      onLoadMore: () => undefined,
      canMutate: false,
      api: { changeLifecycle: async () => undefined },
      onChanged: async () => true,
    }),
  )
  assert.match(markup, /Directory person/)
  assert.match(markup, /account@example\.test/)
  assert.match(markup, />Example Provider Profile</)
  assert.match(markup, />provider-profile@example\.test</)
  assert.doesNotMatch(markup, /SSO:/)
  assert.doesNotMatch(markup, />Success</)
  assert.match(markup, />Active</)
})

function listedPerson() {
  return {
    id: '33333333-3333-4333-8333-333333333333',
    displayName: 'Directory person',
    ssoProfile: null,
    email: null,
    signInMethods: ['sso'],
    lastSignInMethod: null,
    protectedOwner: false,
    ownerProtectionReasons: [],
    lifecycle: {
      changeRoleOptions: ['admin', 'operator'],
      disable: { allowed: true, reasons: [] },
      remove: { allowed: true, reasons: [] },
      reinstate: { allowed: false, reasons: ['invalid-state'] },
    },
    lastSignInAt: null,
    version,
    role: 'auditor',
    roleSource: 'scim',
    customRoleId: null,
    customRoleName: null,
    assignments: [assignment('auditor', fleet, 'scim')],
    directoryManaged: false,
    removedAt: null,
    state: 'active',
    createdAt: '2026-08-20T08:00:00Z',
    disabledAt: null,
  }
}

test('user lifecycle changes send only the action and paired CSRF proof', async () => {
  const calls = []
  const client = createAccessApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (input, init) => {
      calls.push([input, init])
      return new Response(null, { status: 204 })
    },
  })
  for (const action of ['disable', 'reinstate', 'remove']) {
    await client.changeLifecycle(listedPerson().id, { action })
    const [path, init] = calls.shift()
    assert.equal(path, `/api/v1/access/users/${listedPerson().id}/lifecycle`)
    assert.equal(init.method, 'POST')
    assert.deepEqual(JSON.parse(init.body), { action })
    assert.equal(new Headers(init.headers).get('X-CSRF-Token'), 'csrf-token')
  }
})

test('access lists ignore a response that started before a newer list request', () => {
  const guard = createAccessListRequestGuard()
  const older = guard.begin()
  const current = guard.begin()

  assert.equal(guard.isCurrent(older), false)
  assert.equal(guard.isCurrent(current), true)
})

test('access mutations reload the current query and retain a failed reload result', async () => {
  let query = 'Q1'
  const calls = []
  let latestLoad = async () => {
    calls.push(query)
    return true
  }
  query = 'Q2'
  latestLoad = async () => {
    calls.push(query)
    return false
  }

  assert.equal(await reloadCurrentAccessQuery(latestLoad), false)
  assert.deepEqual(calls, ['Q2'])
})

// BMC-0177.13: the Access route renders on published design system v2
// primitives and F0 compositions. The v1 console surface (panel, badge, field,
// legacy button and the route's own v1 stylesheet) must not come back.
const accessSources = [
  'src/features/access/AccessPage.tsx',
  'src/features/access/PreauthorisationsPanel.tsx',
  'src/features/api-tokens/APITokensPanel.tsx',
]
const v1ConsoleClass =
  /\b(?:ui-panel|ui-badge|ui-field|ui-button|ui-empty-state|ui-callout|ui-action-row|ui-text-secondary|access-page__)/

test('Access surfaces import no v1 console component, class or stylesheet', async () => {
  const { readFile, access } = await import('node:fs/promises')
  for (const source of accessSources) {
    const text = await readFile(
      new URL(`../../../${source}`, import.meta.url),
      'utf8',
    )
    const consoleImports = [
      ...text.matchAll(
        /import\s*\{([^}]*)\}\s*from\s*'(?:\.\.\/\.\.\/|\.\/)components'/g,
      ),
    ].flatMap((match) => match[1].split(',').map((name) => name.trim()))
    for (const v1 of ['Badge', 'Button', 'EmptyState', 'Field', 'Panel'])
      assert.ok(
        !consoleImports.includes(v1),
        `${source} still imports the v1 console ${v1}`,
      )
    assert.doesNotMatch(text, v1ConsoleClass, `${source} uses a v1 class`)
    assert.doesNotMatch(text, /access\.css/, `${source} imports access.css`)
  }
  await assert.rejects(
    access(new URL('./access.css', import.meta.url)),
    'the v1 Access stylesheet is retired',
  )
})

test('Access surfaces use the published NativeSelect and no Tabs shim', async () => {
  const { readFile } = await import('node:fs/promises')
  for (const source of accessSources) {
    const text = await readFile(
      new URL(`../../../${source}`, import.meta.url),
      'utf8',
    )
    assert.doesNotMatch(text, /<select\b/, `${source} renders a raw select`)
    assert.doesNotMatch(
      text,
      /data-horizontal/,
      `${source} carries the Tabs data-horizontal shim`,
    )
  }
})

test('Access sections render published Label, Input and Button with closed status words', async () => {
  const markup = renderToStaticMarkup(
    createElement(AssignUserPanel, {
      canAssign: true,
      ownerAuthority: true,
      api: { assignUser: async () => assert.fail('not submitted') },
      onAssigned: async () => true,
    }),
  )
  assert.doesNotMatch(markup, v1ConsoleClass)
  assert.match(
    markup,
    /<label(?=[^>]*data-slot="label")(?=[^>]*for="access-assign-identifier")/,
  )
  assert.match(
    markup,
    /<input(?=[^>]*data-slot="input")(?=[^>]*id="access-assign-identifier")/,
  )
  assert.match(
    markup,
    /<button(?=[^>]*data-slot="button")(?=[^>]*type="submit")/,
  )
  const roles = renderToStaticMarkup(
    createElement(RolesPanel, {
      roleCapabilities: [
        { role: 'owner', capabilities: ['access.read'] },
        { role: 'admin', capabilities: ['access.read'] },
        { role: 'operator', capabilities: [] },
        { role: 'auditor', capabilities: [] },
      ],
    }),
  )
  assert.doesNotMatch(roles, v1ConsoleClass)
  assert.match(roles, /<h2[^>]*>Roles<\/h2>/)

  const { userStatus, authorisationStatus } = await server.ssrLoadModule(
    '/src/features/access/access-presentation.tsx',
  )
  assert.deepEqual(userStatus('active'), { status: 'ok', note: 'Active' })
  assert.deepEqual(userStatus('disabled'), {
    status: 'retired',
    note: 'Disabled',
  })
  assert.deepEqual(
    ['active', 'reserved', 'consumed', 'revoked', 'expired'].map((state) =>
      authorisationStatus(state),
    ),
    [
      { status: 'ok', note: 'active' },
      { status: 'queued', note: 'reserved' },
      { status: 'retired', note: 'consumed' },
      { status: 'retired', note: 'revoked' },
      { status: 'retired', note: 'expired' },
    ],
  )
})

function recordingAccessClient(status, body) {
  const calls = []
  const client = createAccessApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (input, init = {}) => {
      calls.push({
        path: input,
        method: init.method ?? 'GET',
        headers: init.headers ?? {},
        body: init.body ?? null,
      })
      return Response.json(body, { status })
    },
  })
  return { client, calls }
}

test('preassignment posts the exact subject and one role with the paired CSRF proof', async () => {
  for (const [status, created] of [
    [201, true],
    [200, false],
  ]) {
    const { client, calls } = recordingAccessClient(status, {
      userId: assignedUserId,
      role: 'operator',
      customRoleId: null,
      roleSource: 'local',
    })
    const result = await client.assignUser({
      subject: 'subject-0001',
      scope: fleet,
      role: 'operator',
    })
    assert.deepEqual(result, {
      created,
      userId: assignedUserId,
      role: 'operator',
      customRoleId: null,
    })
    assert.equal(calls.length, 1)
    assert.equal(calls[0].path, '/api/v1/access/users')
    assert.equal(calls[0].method, 'POST')
    assert.equal(calls[0].headers['X-CSRF-Token'], 'csrf-token')
    assert.deepEqual(JSON.parse(calls[0].body), {
      subject: 'subject-0001',
      scope: fleet,
      role: 'operator',
    })
  }
  const { client, calls } = recordingAccessClient(201, {
    userId: assignedUserId,
    role: null,
    customRoleId: assignedCustomRoleId,
    roleSource: 'local',
  })
  const custom = await client.assignUser({
    subject: 'subject-0002',
    scope: limited(),
    customRoleId: assignedCustomRoleId,
  })
  assert.deepEqual(custom, {
    created: true,
    userId: assignedUserId,
    role: null,
    customRoleId: assignedCustomRoleId,
  })
  assert.deepEqual(JSON.parse(calls[0].body), {
    subject: 'subject-0002',
    scope: limited(),
    customRoleId: assignedCustomRoleId,
  })
})

test('the directory picker searches active provisioned people and identifies the selected account', async () => {
  const directoryUsername = 'directory.person@fixture.example.test'
  const person = {
    ...listedPerson(),
    directoryManaged: true,
    directoryUsername,
  }
  const { client, calls } = recordingAccessClient(200, {
    items: [person],
    nextCursor: 'next-page',
    roleCapabilities: ['owner', 'admin', 'operator', 'auditor'].map((role) => ({
      role,
      capabilities: [],
    })),
  })
  const result = await client.listUsers({
    directory: 'active',
    state: 'active',
    search: 'directory.person',
  })
  const query = new URL(calls[0].path, 'https://console.example.test')
    .searchParams
  assert.deepEqual(Object.fromEntries(query), {
    directory: 'active',
    state: 'active',
    search: 'directory.person',
  })
  assert.equal(result.items[0].id, person.id)
  assert.equal(result.items[0].directoryUsername, directoryUsername)
  assert.equal(result.nextCursor, 'next-page')
})

test('a preassignment answer that grants Owner, mixes roles or claims another source fails closed', async () => {
  const valid = {
    userId: assignedUserId,
    role: 'auditor',
    customRoleId: null,
    roleSource: 'local',
  }
  for (const body of [
    { ...valid, role: 'owner' },
    { ...valid, customRoleId: assignedCustomRoleId },
    { ...valid, role: null },
    { ...valid, roleSource: 'scim' },
    { ...valid, userId: 'not-a-uuid' },
    { ...valid, sessionToken: 'must not escape' },
  ]) {
    const { client } = recordingAccessClient(201, body)
    await assert.rejects(
      client.assignUser({
        subject: 'subject-0001',
        scope: fleet,
        role: 'auditor',
      }),
      (error) =>
        error instanceof AccessConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
  const refused = recordingAccessClient(409, { error: 'conflict' })
  await assert.rejects(
    refused.client.assignUser({
      subject: 'subject-0001',
      scope: fleet,
      role: 'auditor',
    }),
    (error) =>
      error instanceof AccessConsoleAPIError &&
      error.cause.kind === 'http-status' &&
      error.cause.status === 409,
  )
})

test('the admission policy is read and written under its revision precondition', async () => {
  const read = recordingAccessClient(200, { jitEnabled: false, revision: 1 })
  assert.deepEqual(await read.client.getAdmission(), {
    jitEnabled: false,
    revision: 1,
  })
  assert.equal(read.calls[0].path, '/api/v1/oidc/admission')
  assert.equal(read.calls[0].method, 'GET')
  assert.equal(read.calls[0].headers['X-CSRF-Token'], 'csrf-token')

  const write = recordingAccessClient(200, { jitEnabled: true, revision: 2 })
  assert.deepEqual(
    await write.client.setAdmission({
      jitEnabled: true,
      expectedRevision: 1,
      providerAssignmentRestricted: true,
    }),
    { jitEnabled: true, revision: 2 },
  )
  assert.equal(write.calls[0].method, 'PUT')
  assert.equal(write.calls[0].headers['X-CSRF-Token'], 'csrf-token')
  assert.deepEqual(JSON.parse(write.calls[0].body), {
    jitEnabled: true,
    expectedRevision: 1,
    providerAssignmentRestricted: true,
  })

  for (const body of [
    { jitEnabled: true, revision: 0 },
    { jitEnabled: 'true', revision: 2 },
    { jitEnabled: true, revision: 2, providerAssignmentRestricted: true },
    { jitEnabled: true },
  ]) {
    const { client } = recordingAccessClient(200, body)
    await assert.rejects(client.getAdmission())
  }
})

test('just-in-time access is shown off by default and enabling it needs the provider confirmation', () => {
  const off = renderToStaticMarkup(
    createElement(AdmissionForm, {
      policy: { jitEnabled: false, revision: 1 },
      canMutate: true,
      state: 'idle',
      message: null,
      onSubmit: () => {},
    }),
  )
  assert.match(off, /Just-in-time access/)
  assert.match(off, />Off</)
  assert.match(off, /Allow just-in-time access as Auditor/)
  // The confirmation appears only once the draft enables just-in-time access.
  assert.doesNotMatch(off, /restricts which people/)

  const on = renderToStaticMarkup(
    createElement(AdmissionForm, {
      policy: { jitEnabled: true, revision: 3 },
      canMutate: true,
      state: 'idle',
      message: null,
      onSubmit: () => {},
    }),
  )
  assert.match(on, /On \(Auditor\)/)
  assert.match(on, /restricts which people/)

  const readOnly = renderToStaticMarkup(
    createElement(AdmissionForm, {
      policy: { jitEnabled: false, revision: 1 },
      canMutate: false,
      state: 'idle',
      message: null,
      onSubmit: () => {},
    }),
  )
  assert.doesNotMatch(readOnly, /<form/)
  assert.match(readOnly, /Only an Owner or Admin can change this setting/)

  const stale = AccessConsoleAPIError.fromHTTPStatus(409)
  assert.match(admissionErrorMessage(stale), /changed since this page was read/)
})

test('an Owner can move an existing local person to a custom role', async () => {
  const role = {
    id: assignedCustomRoleId,
    name: 'Fixture fleet reader',
    revision: 1,
    capabilities: ['fleet.read'],
  }
  const local = {
    ...listedPerson(),
    roleSource: 'local',
    assignments: [assignment()],
  }
  const directory = { ...local, directoryManaged: true }
  assert.equal(offersCustomRoles(local, [role]), true)
  assert.equal(offersCustomRoles(local, []), false)
  assert.equal(offersCustomRoles(directory, [role]), false)
  assert.equal(
    offersCustomRoles(
      { ...local, lifecycle: { ...local.lifecycle, changeRoleOptions: [] } },
      [role],
    ),
    false,
  )
  const markup = (person, customRoles) =>
    renderToStaticMarkup(
      createElement(UsersPanel, {
        users: { items: [person], nextCursor: null, roleCapabilities: [] },
        paginationEnabled: true,
        query: {},
        onQueryChange: () => undefined,
        onLoadMore: () => undefined,
        canMutate: true,
        customRoles,
        api: { setAssignments: async () => assert.fail('not submitted') },
        onChanged: async () => true,
      }),
    )
  const option = new RegExp(`value="custom:${role.id}"`, 'u')
  assert.match(markup(local, [role]), option)
  assert.doesNotMatch(markup(local, []), option)
  assert.doesNotMatch(markup(directory, [role]), option)
  // A person who already holds the role keeps it as the current choice.
  const holder = {
    ...local,
    role: 'custom',
    customRoleId: role.id,
    customRoleName: role.name,
    assignments: [
      {
        id: assignment().id,
        customRoleId: role.id,
        scope: fleet,
        source: 'local',
      },
    ],
  }
  assert.match(markup(holder, [role]), /Fixture fleet reader/)
  assert.doesNotMatch(markup(holder, [role]), /Fixture fleet reader \(custom\)/)

  const { client, calls } = recordingAccessClient(200, {
    version: 'b'.repeat(64),
    assignments: holder.assignments,
  })
  await client.setAssignments(local.id, version, [
    {
      customRoleId: role.id,
      scope: fleet,
    },
  ])
  assert.deepEqual(JSON.parse(calls[0].body), {
    expectedVersion: version,
    assignments: [{ customRoleId: role.id, scope: fleet }],
  })
  await assert.rejects(
    client.setAssignments(local.id, version, [
      {
        customRoleId: 'not-a-role',
        scope: fleet,
      },
    ]),
    AccessConsoleAPIError,
  )
  assert.equal(calls.length, 1)
})

test('custom-role catalogue refuses role capabilities outside its grantable set', async () => {
  let items = []
  const grantable = ['fleet.read']
  let prerequisites = {}
  const client = createAccessApiClient({
    cookies: () => '__Host-brewmdm-csrf=fixture',
    fetch: async (path, init) => {
      assert.equal(path, '/api/v1/access/custom-roles')
      assert.equal(init.headers['X-CSRF-Token'], 'fixture')
      return Response.json({ items, grantable, prerequisites })
    },
  })
  assert.deepEqual(await client.listCustomRoleCatalogue(), {
    items,
    grantable,
    prerequisites,
  })
  items = [
    {
      id: assignedCustomRoleId,
      name: 'Fixture reader',
      inUse: false,
      revision: 2,
      capabilities: ['fleet.read'],
    },
  ]
  assert.deepEqual(await client.listCustomRoleCatalogue(), {
    items,
    grantable,
    prerequisites,
  })
  prerequisites = { 'fleet.read': ['access.mutate'] }
  await assert.rejects(client.listCustomRoleCatalogue(), AccessConsoleAPIError)
  prerequisites = {}
  items = [{ ...items[0], capabilities: ['access.mutate'] }]
  await assert.rejects(client.listCustomRoleCatalogue(), AccessConsoleAPIError)
})

test('an Owner gets the preassignment form, and it never offers Owner', () => {
  const owner = renderToStaticMarkup(
    createElement(AssignUserPanel, {
      canAssign: true,
      ownerAuthority: true,
      api: { assignUser: async () => assert.fail('not submitted') },
      onAssigned: async () => true,
    }),
  )
  assert.match(owner, /<form/)
  assert.match(owner, /<input[^>]*type="email"/)
  assert.match(owner, /<option[^>]*value="directory"/)
  assert.match(owner, /Identity-provider subject/)
  for (const role of ['admin', 'operator', 'auditor'])
    assert.match(owner, new RegExp(`value="${role}"`))
  assert.doesNotMatch(owner, /value="owner"/)

  const other = renderToStaticMarkup(
    createElement(AssignUserPanel, {
      canAssign: false,
      ownerAuthority: false,
      api: { assignUser: async () => assert.fail('not submitted') },
      onAssigned: async () => true,
    }),
  )
  assert.doesNotMatch(other, /<form/)
  const conflict = AccessConsoleAPIError.fromHTTPStatus(409)
  assert.match(assignmentErrorMessage(conflict), /Nothing was changed/)
})

test('an Admin can preassign Admin and lower roles but never Owner', () => {
  const admin = renderToStaticMarkup(
    createElement(AssignUserPanel, {
      canAssign: true,
      ownerAuthority: false,
      api: {
        assignUser: async () => assert.fail('not submitted'),
        listUsers: async () => assert.fail('not searched'),
        setAssignments: async () => assert.fail('not mutated'),
        listCustomRoles: async () => [],
      },
      onAssigned: async () => true,
    }),
  )
  assert.match(admin, /<form/)
  assert.match(admin, /Choose a role/)
  for (const role of ['admin', 'operator', 'auditor', 'directory'])
    assert.match(admin, new RegExp(`value="${role}"`))
  assert.doesNotMatch(admin, /value="owner"/)
})

test('assignment distinguishes in-session confirmation from a role refusal', () => {
  const stale = AccessConsoleAPIError.fromHTTPStatus(403, {
    code: 'step-up-required',
  })
  const refused = AccessConsoleAPIError.fromHTTPStatus(403, {
    code: 'forbidden',
  })
  for (const owner of [true, false]) {
    const confirmation = assignmentErrorMessage(stale, owner)
    assert.match(confirmation, /confirm with your identity provider/)
    assert.match(confirmation, /Nothing was changed/)
    const denied = assignmentErrorMessage(refused, owner)
    assert.doesNotMatch(denied, /confirm|identity check/)
    assert.match(denied, /Nothing was changed/)
    if (owner) assert.doesNotMatch(denied, /Admin/)
    else assert.match(denied, /custom role whose capabilities they all hold/)
  }
  const conflict = AccessConsoleAPIError.fromHTTPStatus(409)
  assert.equal(
    assignmentErrorMessage(conflict, true),
    assignmentErrorMessage(conflict, false),
  )
})

test('an Admin with no available custom role is told which presets they can still choose', () => {
  // Nothing is said before the list has loaded, or for an Owner.
  assert.equal(noAssignableRoleNote(false, false, 0), null)
  assert.equal(noAssignableRoleNote(true, true, 0), null)
  assert.equal(noAssignableRoleNote(false, true, 1), null)
  assert.match(
    noAssignableRoleNote(false, true, 0),
    /You can still choose Admin, Operator or Auditor/,
  )
  const form = renderToStaticMarkup(
    createElement(AssignUserPanel, {
      canAssign: true,
      ownerAuthority: false,
      api: { assignUser: async () => assert.fail('not submitted') },
      onAssigned: async () => true,
    }),
  )
  assert.doesNotMatch(form, /No custom role is available/)
})

test('the custom role list is read exactly and refuses a malformed entry', async () => {
  const role = {
    id: assignedCustomRoleId,
    name: 'Fleet viewer',
    revision: 2,
    capabilities: ['fleet.read'],
    assignableByMe: true,
  }
  const { client, calls } = recordingAccessClient(200, { items: [role] })
  assert.deepEqual(await client.listCustomRoles(), [role])
  assert.equal(calls[0].path, '/api/v1/access/roles')
  assert.equal(calls[0].method, 'GET')
  for (const bad of [
    { ...role, assignableByMe: 'yes' },
    { ...role, id: 'not-a-uuid' },
    { ...role, extra: true },
    { ...role, revision: 0 },
  ]) {
    const { client: broken } = recordingAccessClient(200, { items: [bad] })
    await assert.rejects(broken.listCustomRoles())
  }
})

// #1669: the server offers no passkey credential, invitation or recovery panel,
// so the Access route has none of them and no console file manages one.
test('the console has no passkey, invitation or recovery panel', async () => {
  const { readFile, access } = await import('node:fs/promises')
  await assert.rejects(
    access(new URL('../../credential-management.tsx', import.meta.url)),
  )
  await assert.rejects(
    access(new URL('./invitation-create.ts', import.meta.url)),
  )
  for (const source of [
    'features/access/AccessPage.tsx',
    'features/custom-attributes/CustomAttributesPage.tsx',
  ]) {
    const text = await readFile(
      new URL(`../../${source}`, import.meta.url),
      'utf8',
    )
    assert.doesNotMatch(
      text,
      /CredentialManagement|CredentialPanel|InvitationsPanel|RecoveryPanel|title="Passkeys"|with your passkey/,
    )
  }
})

// #3336: invitation creation and listing panels are retired under OIDC-only.
test('the console has no invitations panel or invitation-create helper', async () => {
  const { readFile, access } = await import('node:fs/promises')
  await assert.rejects(
    access(new URL('./invitation-create.ts', import.meta.url)),
  )
  const text = await readFile(
    new URL('./AccessPage.tsx', import.meta.url),
    'utf8',
  )
  assert.doesNotMatch(
    text,
    /InvitationsPanel|invitation-create|createInvitation|resendInvitation/,
  )
})

// Compare the closed JSON body without printing request data on failure.
function matchesRequestJSON(request, expected) {
  try {
    return isDeepStrictEqual(request.postDataJSON(), expected)
  } catch {
    return false
  }
}

test(
  'Settings People opens assignment from the toolbar and keeps the current list on cancel',
  { timeout: 60_000 },
  async (t) => {
    const bundle = await preview({
      preview: { host: '127.0.0.1', port: 0, strictPort: true },
    })
    let browser
    try {
      const origin = `http://127.0.0.1:${bundle.httpServer.address().port}`
      const csrf = 'admin-preassign-fixture'
      const csrfCookie = '__Host-brewmdm-csrf'
      const firstPersonName = 'Fixture person, first page'
      const scopePath = `/api/v1/access/users/${listedPerson().id}/assignments`
      const scopeGroup = {
        id: '66666666-6666-4666-8666-666666666666',
        name: 'Fixture workstations',
      }
      const otherGroup = {
        id: '88888888-8888-4888-8888-888888888888',
        name: 'Fixture tablets',
      }
      // Only the refetched People response uses this name, not the picker.
      const scopeReadback = {
        ...scopeGroup,
        name: 'Renamed fixture workstations',
      }
      const scopeWrites = []
      const assignableRole = {
        id: assignedCustomRoleId,
        name: 'Fleet viewer',
        revision: 2,
        capabilities: ['fleet.read'],
        assignableByMe: true,
      }
      const unassignableRole = {
        id: '55555555-5555-4555-8555-555555555555',
        name: 'Access steward',
        revision: 1,
        capabilities: ['access.read'],
        assignableByMe: false,
      }
      let rolesResponse = [assignableRole, unassignableRole]
      let rolesAvailable = true
      let rolesLoadGate
      let roleReads = 0
      const authoringRequests = []
      const reviseWrites = []
      let assignRefusal
      let canAssign = true
      let canReadAccess = true
      let ownerAuthority = false
      let deviceGroupScoped = false
      let directorySearchAttempts = 0
      let directoryWrites = 0
      let scopedPeopleReads = 0
      let peopleAvailable = true
      let peopleEmpty = false
      let peopleLoadGate
      const assignPosts = []
      const assertSingleAssignPost = (from, expected, phase) => {
        assert.equal(
          assignPosts.length - from,
          1,
          `${phase}: expected exactly one assignment POST`,
        )
        const post = assignPosts[from]
        const headers = post.headers()
        assert.ok(
          post.url() === `${origin}/api/v1/access/users` &&
            headers['x-csrf-token'] === csrf &&
            headers['content-type'] === 'application/json' &&
            matchesRequestJSON(post, expected),
          `${phase}: assignment POST did not match the route, headers and JSON body`,
        )
      }

      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const context = await browser.newContext({ serviceWorkers: 'block' })
      await context.route('**/*', async (route) => {
        const request = route.request()
        const url = new URL(request.url())
        if (url.origin !== origin) return route.abort('blockedbyclient')
        if (!url.pathname.startsWith('/api/')) return route.continue()

        if (request.method() === 'GET' && url.pathname === '/api/v1/session') {
          const expiresAt = new Date(Date.now() + 60 * 60_000).toISOString()
          return route.fulfill({
            headers: {
              'Set-Cookie': `${csrfCookie}=${csrf}; Path=/; Secure; SameSite=Strict`,
            },
            json: {
              authenticated: true,
              userId: '11111111-1111-4111-8111-111111111111',
              displayName: ownerAuthority ? 'Fixture Owner' : 'Fixture Admin',
              role: ownerAuthority ? 'owner' : canAssign ? 'admin' : 'auditor',
              ownerAuthority,
              capabilities: ownerAuthority
                ? ['access.read', 'access.mutate', 'device-groups.read']
                : canReadAccess
                  ? canAssign
                    ? ['access.read', 'access.mutate']
                    : ['access.read']
                  : ['fleet.read'],
              ...(deviceGroupScoped ? { deviceGroupScoped: true } : {}),
              scope: 'general',
              idleExpiresAt: expiresAt,
              absoluteExpiresAt: expiresAt,
            },
          })
        }
        if (
          request.method() === 'GET' &&
          url.pathname === '/api/v1/session/step-up'
        )
          return route.fulfill({
            json: {
              method: 'identity-provider',
              elevatedUntil: null,
              windowSeconds: 300,
            },
          })
        if (
          ownerAuthority &&
          request.method() === 'GET' &&
          url.pathname === '/api/v1/device-groups'
        )
          return route.fulfill({
            json: {
              items: [otherGroup, scopeGroup].map((group) => ({
                ...group,
                ownership: null,
                description: null,
                kind: 'static',
                currentRevision: 1,
                memberCount: 1,
                endpointCount: 1,
                createdAt: '2026-08-20T08:00:00Z',
                updatedAt: '2026-08-20T08:00:00Z',
              })),
              nextCursor: null,
            },
          })
        if (
          ownerAuthority &&
          request.method() === 'PUT' &&
          url.pathname === scopePath
        ) {
          scopeWrites.push(request)
          return route.fulfill({
            json: {
              version: 'b'.repeat(64),
              assignments: [assignment('auditor', limited(scopeGroup.id))],
            },
          })
        }
        if (
          request.method() === 'GET' &&
          url.pathname === '/api/v1/access/users'
        ) {
          if (deviceGroupScoped) {
            scopedPeopleReads++
            return route.fulfill({ status: 403, json: { error: 'forbidden' } })
          }
          const directory = url.searchParams.get('directory') === 'active'
          const search = url.searchParams.get('search')
          if (!directory) await peopleLoadGate
          if (
            directory
              ? search === 'Directory fixture' &&
                ++directorySearchAttempts === 1
              : !peopleAvailable
          )
            return route.fulfill({
              status: 503,
              json: { error: 'unavailable' },
            })
          const empty = directory
            ? search !== 'Directory fixture'
            : peopleEmpty || search === 'No such person'
          const next = url.searchParams.get('cursor') === 'people-next'
          const person = {
            ...listedPerson(),
            roleSource: 'local',
            assignments: [assignment()],
          }
          return route.fulfill({
            json: {
              items: empty
                ? []
                : [
                    directory
                      ? {
                          ...person,
                          directoryManaged: true,
                          lifecycle: {
                            changeRoleOptions: [],
                            disable: {
                              allowed: false,
                              reasons: ['directory-managed'],
                            },
                            remove: {
                              allowed: false,
                              reasons: ['directory-managed'],
                            },
                            reinstate: {
                              allowed: false,
                              reasons: ['directory-managed', 'invalid-state'],
                            },
                          },
                        }
                      : next
                        ? {
                            ...person,
                            id: '77777777-7777-4777-8777-777777777777',
                            displayName: 'Fixture person, second page',
                          }
                        : {
                            ...person,
                            displayName: firstPersonName,
                            ...(ownerAuthority
                              ? {
                                  deviceGroupScopeEditable: true,
                                  ...(scopeWrites.length > 0
                                    ? {
                                        version: 'b'.repeat(64),
                                        deviceGroupScope: [scopeReadback],
                                        assignments: [
                                          assignment(
                                            'auditor',
                                            limited(scopeGroup.id),
                                          ),
                                        ],
                                      }
                                    : {}),
                                }
                              : {}),
                          },
                  ],
              nextCursor: directory || empty || next ? null : 'people-next',
              roleCapabilities: ['owner', 'admin', 'operator', 'auditor'].map(
                (role) => ({ role, capabilities: ['access.read'] }),
              ),
            },
          })
        }
        if (
          request.method() === 'GET' &&
          url.pathname === '/api/v1/access/roles'
        ) {
          roleReads++
          await rolesLoadGate
          return rolesAvailable
            ? route.fulfill({ json: { items: rolesResponse } })
            : route.fulfill({ status: 503, json: { error: 'unavailable' } })
        }
        if (url.pathname.startsWith('/api/v1/access/custom-roles')) {
          authoringRequests.push(request.method())
          if (
            canAssign &&
            ownerAuthority &&
            request.method() === 'POST' &&
            url.pathname ===
              `/api/v1/access/custom-roles/${assignableRole.id}/revise`
          ) {
            const payload = request.postDataJSON()
            reviseWrites.push(payload)
            assignableRole.name = payload.name
            assignableRole.revision++
            return route.fulfill({
              json: {
                id: assignableRole.id,
                revision: assignableRole.revision,
              },
            })
          }
          if (canAssign && request.method() === 'GET') {
            const definitions = ownerAuthority
              ? [assignableRole]
              : [assignableRole, unassignableRole]
            return route.fulfill({
              json: {
                items: definitions.map(
                  ({ id, name, revision, capabilities }) => ({
                    id,
                    name,
                    revision,
                    capabilities,
                    inUse: id === assignedCustomRoleId,
                  }),
                ),
                grantable: [
                  'fleet.read',
                  'access.read',
                  'scripts.run',
                  'scripts.manage',
                ],
                prerequisites: {
                  'scripts.run': ['fleet.read'],
                  'scripts.manage': ['scripts.run', 'fleet.read'],
                },
              },
            })
          }
          return route.fulfill({ status: 403, json: { error: 'forbidden' } })
        }
        if (
          request.method() === 'POST' &&
          url.pathname === '/api/v1/access/users'
        ) {
          assignPosts.push(request)
          if (request.headers()['x-csrf-token'] !== csrf) {
            return route.fulfill({
              status: 403,
              json: { error: 'csrf-invalid' },
            })
          }
          if (assignRefusal !== undefined) {
            return route.fulfill({
              status: 403,
              json: { error: assignRefusal },
            })
          }
          return route.fulfill({
            status: 201,
            json: {
              userId: assignedUserId,
              role: null,
              customRoleId: assignedCustomRoleId,
              roleSource: 'local',
            },
          })
        }
        if (request.method() === 'GET') {
          return route.fulfill({ status: 404, json: { error: 'not-found' } })
        }
        if (
          request.method() === 'PUT' &&
          url.pathname.startsWith('/api/v1/access/users/')
        )
          directoryWrites++
        return route.abort('blockedbyclient')
      })

      const page = await context.newPage()
      await page.goto(origin)
      await page.getByRole('link', { name: 'Settings', exact: true }).click()
      await page
        .getByRole('navigation', { name: 'Settings navigation' })
        .getByRole('link', { name: 'People and roles', exact: true })
        .click()
      await expect(page).toHaveURL(`${origin}/settings/people`)
      await expect(page.getByRole('tab', { name: 'Invitations' })).toHaveCount(
        0,
      )
      await page.getByRole('tab', { name: 'Roles', exact: true }).click()
      const builtInRoles = page.getByRole('table', {
        name: 'Role capabilities',
      })
      const customRoles = page.getByRole('table', { name: 'Custom roles' })
      await expect(builtInRoles).toBeVisible()
      const roleToolbar = page.getByRole('region', {
        name: 'Custom role list controls',
      })
      const roleSearch = roleToolbar.getByRole('searchbox', {
        name: 'Search roles',
      })
      const permissionFilter = roleToolbar.getByLabel('Filter by permission')
      const roleHeading = customRoles.getByRole('columnheader', {
        name: 'Role',
      })
      const roleNames = customRoles.getByRole('row').getByRole('button', {
        name: /^(Access steward|Fleet viewer)$/u,
      })
      await expect(roleNames).toHaveText(['Access steward', 'Fleet viewer'])
      await roleHeading.getByRole('button').click()
      await expect(roleNames).toHaveText(['Fleet viewer', 'Access steward'])

      const fleetViewer = customRoles.getByRole('button', {
        name: 'Fleet viewer',
      })
      const accessSteward = customRoles.getByRole('button', {
        name: 'Access steward',
      })
      await accessSteward.click()
      const accessDetail = page.getByRole('dialog', { name: 'Access steward' })
      await expect(
        accessDetail.getByText('View access', { exact: true }),
      ).toBeVisible()
      await page.keyboard.press('Escape')
      await expect(accessDetail).toBeHidden()

      await roleSearch.fill('FLEET')
      await permissionFilter.selectOption('access.read')
      await expect(
        page.getByText('No custom roles match these filters'),
      ).toBeVisible()
      await permissionFilter.selectOption('fleet.read')
      await expect(roleNames).toHaveText(['Fleet viewer'])
      await expect(page).toHaveURL(/tab=roles/u)
      const rolesURL = page.url()
      await fleetViewer.click()
      const fleetDetail = page.getByRole('dialog', { name: 'Fleet viewer' })
      await expect(
        fleetDetail.getByText('View fleet', { exact: true }),
      ).toBeVisible()
      await expect(
        fleetDetail.getByRole('button', { name: 'Copy role ID' }),
      ).toBeVisible()
      await expect(fleetDetail.getByText(assignableRole.id)).toBeVisible()
      await page.keyboard.press('Escape')
      await expect(fleetDetail).toBeHidden()
      await expect(fleetViewer).toBeFocused()
      await expect(page).toHaveURL(rolesURL)
      await expect(roleSearch).toHaveValue('FLEET')
      await expect(permissionFilter).toHaveValue('fleet.read')
      await expect(roleHeading).toHaveAttribute('aria-sort', 'descending')
      for (const name of ['New role', 'Edit', 'Retire'])
        await expect(
          page.getByRole('button', { name, exact: true }),
        ).toBeVisible()
      await expect(
        customRoles.getByText('In use', { exact: true }),
      ).toBeVisible()
      await expect(
        customRoles.getByRole('button', { name: 'Retire' }),
      ).toBeDisabled()
      await customRoles.getByRole('button', { name: 'Edit' }).click()
      const editRole = page.getByRole('dialog', { name: 'Edit role' })
      await expect(
        editRole.getByRole('textbox', { name: 'Role name' }),
      ).toBeEditable()
      await expect(
        editRole.getByRole('checkbox', { name: 'View fleet' }),
      ).toBeDisabled()
      await editRole
        .getByRole('searchbox', { name: 'Find a permission' })
        .fill('scripts.manage')
      await expect(
        editRole.getByRole('checkbox', { name: 'Manage scripts' }),
      ).toBeDisabled()
      await editRole.getByRole('button', { name: 'Cancel' }).click()
      assert.ok(authoringRequests.length > 0)
      assert.ok(authoringRequests.every((method) => method === 'GET'))
      await page.getByRole('tab', { name: 'People', exact: true }).click()

      const table = page.getByRole('table', {
        name: 'People with console access',
      })
      await expect(table.getByText('Fixture person, first page')).toBeVisible()
      const toolbar = page.getByRole('region', { name: 'People list controls' })
      const open = toolbar.getByRole('button', {
        name: 'Assign person',
        exact: true,
      })
      await expect(open).toBeVisible()
      await expect(page.getByLabel('Find person by')).toBeHidden()
      const search = toolbar.getByLabel('Search people')
      const roleFilter = toolbar.getByLabel('Role', { exact: true })
      const stateFilter = toolbar.getByLabel('State', { exact: true })
      await search.fill('Fixture person')
      await roleFilter.selectOption('auditor')
      await stateFilter.selectOption('active')
      await table.getByRole('button', { name: 'Created' }).click()
      await expect
        .poll(() => Object.fromEntries(new URL(page.url()).searchParams))
        .toEqual({
          usersSearch: 'Fixture person',
          usersRole: 'auditor',
          usersState: 'active',
          usersSort: 'createdAt',
          usersDirection: 'asc',
          tab: 'people',
        })
      const queryURL = page.url()
      await page.getByRole('button', { name: 'Load more' }).click()
      const secondPage = table.getByText('Fixture person, second page')
      await expect(secondPage).toBeVisible()

      await open.click()
      const drawer = page.getByRole('dialog', { name: 'Assign a person' })
      const mode = drawer.getByLabel('Find person by')
      await mode.selectOption('subject')
      await drawer
        .getByLabel('Identity-provider subject', { exact: true })
        .fill('fixture-subject')
      await mode.selectOption('directory')
      await drawer.getByLabel('Search directory').fill('Directory fixture')
      await expect(
        drawer.getByText('Could not read directory people.'),
      ).toBeVisible()
      await drawer.getByRole('button', { name: 'Retry' }).click()
      await drawer
        .getByLabel('Directory person', { exact: true })
        .selectOption(listedPerson().id)
      await expect(
        drawer.getByText('Current access: auditor (All devices).'),
      ).toBeVisible()
      await expect(drawer.getByLabel('Assigned role')).toHaveCount(0)
      await expect(
        drawer.getByRole('button', { name: 'Assign person', exact: true }),
      ).toBeDisabled()
      await drawer.getByRole('button', { name: 'Cancel', exact: true }).click()

      await expect(drawer).toBeHidden()
      await expect(open).toBeFocused()
      await expect(page).toHaveURL(queryURL)
      await expect(search).toHaveValue('Fixture person')
      await expect(roleFilter).toHaveValue('auditor')
      await expect(stateFilter).toHaveValue('active')
      await expect(
        table.getByRole('columnheader', { name: 'Created' }),
      ).toHaveAttribute('aria-sort', 'ascending')
      await expect(secondPage).toBeVisible()
      assert.equal(assignPosts.length, 0, 'Cancelled Admin draft sent a POST')
      assert.equal(directoryWrites, 0)

      peopleAvailable = false
      await search.fill('No such person')
      await expect(
        page.getByText(/Access information is partial/),
      ).toBeVisible()
      await expect(
        page.getByText(/Previously loaded people: search “Fixture person”/),
      ).toBeVisible()
      await expect(secondPage).toBeVisible()
      const retainedRole = table.getByRole('combobox', {
        name: 'Role for Fixture person, second page',
      })
      await expect(retainedRole).toBeDisabled()
      await expect(
        table
          .getByRole('row')
          .filter({ hasText: 'Fixture person, second page' })
          .getByRole('button', { name: 'Disable', exact: true }),
      ).toBeDisabled()
      peopleAvailable = true
      await page.getByRole('button', { name: 'Try again' }).click()
      await expect(
        page.getByText('No people match these filters'),
      ).toBeVisible()
      await page.getByRole('button', { name: 'Clear filters' }).click()
      await expect(table.getByText('Fixture person, first page')).toBeVisible()

      await expect(
        table.getByRole('combobox', {
          name: 'Role for Fixture person, first page',
        }),
      ).toBeEnabled()
      await open.click()
      await expect(mode).toHaveValue('email')
      const roleSelect = drawer.getByLabel('Assigned role')
      await expect(roleSelect).toHaveValue('')
      await expect(
        roleSelect.locator(`option[value="custom:${assignableRole.id}"]`),
      ).toHaveText(assignableRole.name)
      await expect(
        roleSelect.locator(`option[value="custom:${unassignableRole.id}"]`),
      ).toHaveCount(0)
      await expect(roleSelect.locator('option[value="owner"]')).toHaveCount(0)
      await roleSelect.selectOption('admin')
      await expect(
        drawer.getByText('Admin applies to all devices.'),
      ).toBeVisible()
      await roleSelect.selectOption('')
      await expect(roleSelect.locator('option[value="operator"]')).toHaveCount(
        1,
      )
      await expect(roleSelect.locator('option[value="auditor"]')).toHaveCount(1)

      const submit = drawer.getByRole('button', {
        name: 'Assign person',
        exact: true,
      })
      await expect(submit).toBeDisabled()

      await page.getByLabel('Email address').fill('new-person@example.test')
      await roleSelect.selectOption(`custom:${assignableRole.id}`)
      await expect(submit).toBeEnabled()
      await submit.click()

      await expect(page.getByText('Assignment pending.')).toBeVisible()
      assertSingleAssignPost(
        0,
        {
          email: 'new-person@example.test',
          customRoleId: assignableRole.id,
          scope: fleet,
        },
        'Admin assignment',
      )

      assignRefusal = 'forbidden'
      await page.getByLabel('Email address').fill('blocked-person@example.test')
      await roleSelect.selectOption(`custom:${assignableRole.id}`)
      await submit.click()
      await expect(
        page.getByText(
          'An Admin can assign Admin, Operator, Auditor, or a custom role whose capabilities they all hold. Nothing was changed.',
        ),
      ).toBeVisible()

      rolesResponse = [unassignableRole]
      await page.reload()
      await open.click()
      await expect(
        drawer.getByText('No custom role is available to you to assign.'),
      ).toBeVisible()

      canAssign = false
      authoringRequests.length = 0
      await page.reload()
      await expect(table.getByText('Fixture person, first page')).toBeVisible()
      await expect(open).toHaveCount(0)
      await expect(drawer).toHaveCount(0)

      peopleAvailable = false
      let finishLoading
      peopleLoadGate = new Promise((resolve) => {
        finishLoading = resolve
      })
      await page.reload()
      await expect(
        page.getByRole('status', { name: 'Loading access information' }),
      ).toBeVisible()
      finishLoading()
      await expect(page.getByText(/Unable to load this view/)).toBeVisible()
      await expect(table).toHaveCount(0)
      peopleAvailable = true
      peopleEmpty = true
      await page.getByRole('button', { name: 'Try again' }).click()
      await expect(
        page.getByText('No people yet', { exact: true }),
      ).toBeVisible()

      // A fleet-wide reader can inspect definitions without assignment or
      // authoring authority. A failed refresh is not an empty catalogue.
      await page.getByRole('tab', { name: 'Roles', exact: true }).click()
      await expect(customRoles.getByText('Access steward')).toBeVisible()
      rolesAvailable = false
      const reloadRoles = page.getByRole('button', { name: 'Reload roles' })
      const roleRead = Promise.withResolvers()
      rolesLoadGate = roleRead.promise
      try {
        await reloadRoles.click()
        await expect(
          page.getByRole('status', { name: 'Loading custom roles' }),
        ).toBeVisible()
        await expect(customRoles).toHaveCount(0)
      } finally {
        roleRead.resolve()
        rolesLoadGate = undefined
      }
      await expect(
        page.getByText('Custom roles could not be loaded.'),
      ).toBeVisible()
      await expect(builtInRoles).toBeVisible()
      await expect(customRoles).toHaveCount(0)
      rolesAvailable = true
      rolesResponse = []
      await reloadRoles.click()
      await expect(page.getByText('No custom roles yet')).toBeVisible()
      assert.deepEqual(authoringRequests, [])

      // Role definitions remain readable even if the people projection fails.
      await expect(page).toHaveURL(/tab=roles/)
      rolesResponse = [unassignableRole]
      peopleAvailable = false
      await page.reload()
      await expect(
        page.getByText(/Built-in roles could not be loaded/),
      ).toBeVisible()
      await expect(customRoles.getByText('Access steward')).toBeVisible()
      peopleAvailable = true

      // Direct navigation with restrictive server-issued scope must not even
      // request the catalogue, regardless of the session's capabilities.
      const readsBeforeDenials = roleReads
      canAssign = true
      deviceGroupScoped = true
      await page.reload()
      await expect(page.getByText('access.read', { exact: true })).toBeVisible()
      assert.equal(scopedPeopleReads, 0)
      await expect(reloadRoles).toHaveCount(0)
      deviceGroupScoped = false
      canAssign = false
      canReadAccess = false
      await page.reload()
      await expect(page.getByText('access.read', { exact: true })).toBeVisible()
      await expect(reloadRoles).toHaveCount(0)
      assert.equal(roleReads, readsBeforeDenials)
      assert.deepEqual(authoringRequests, [])

      // Owner authoring still uses the separate catalogue and vocabulary.
      const postsBeforeOwner = assignPosts.length
      canReadAccess = true
      canAssign = true
      ownerAuthority = true
      peopleEmpty = false
      await page.reload()
      await expect(customRoles.getByText('Fleet viewer')).toBeVisible()
      await expect(
        customRoles.getByRole('button', { name: 'Edit' }),
      ).toBeVisible()
      await expect(
        customRoles.getByRole('button', { name: 'Retire' }),
      ).toBeVisible()
      const newRole = roleToolbar.getByRole('button', { name: 'New role' })
      await newRole.click()
      const roleEditor = page.getByRole('dialog', { name: 'New role' })
      await expect(
        roleEditor.getByRole('button', { name: 'Save role' }),
      ).toBeDisabled()
      await roleEditor.getByLabel('Role name').fill('Draft viewer')
      const permissionSearch = roleEditor.getByRole('searchbox', {
        name: 'Find a permission',
      })
      await permissionSearch.fill('no permission')
      await expect(
        roleEditor.getByText('No permissions match this search.'),
      ).toBeVisible()
      await permissionSearch.fill('fleet.read')
      await roleEditor.getByRole('checkbox', { name: 'View fleet' }).check()
      const roleReview = roleEditor.getByRole('region', { name: 'Role review' })
      await expect(roleReview).toContainText(
        'Set separately on each role assignment',
      )
      await roleReview
        .getByText('Review selected permissions', { exact: true })
        .click()
      await expect(
        roleReview.getByText('View fleet', { exact: true }),
      ).toBeVisible()
      await expect(
        roleEditor.getByRole('button', { name: 'Save role' }),
      ).toBeEnabled()
      await roleEditor.getByRole('button', { name: 'Cancel' }).click()
      await expect(roleEditor).toBeHidden()
      await expect(newRole).toBeFocused()
      await expect(fleetViewer).toBeVisible()
      assert.equal(roleReads, readsBeforeDenials)
      assert.ok(authoringRequests.length > 0)
      assert.ok(authoringRequests.every((method) => method === 'GET'))

      // These Owner cases use the same app and intercepted API, not server
      // persistence, authorisation, audit or an identity-provider ceremony.
      rolesResponse = [assignableRole]
      page.setDefaultTimeout(5_000)
      await page.getByRole('tab', { name: 'People', exact: true }).click()
      await expect(page).toHaveURL(/tab=people/u)

      await t.test(
        'Owner saves a device-group scope and sees the refetched People row',
        async () => {
          const row = table
            .getByRole('row')
            .filter({ hasText: firstPersonName })
          await expect(
            row.getByRole('cell', { name: 'All devices', exact: true }),
          ).toBeVisible()
          const picker = row.getByRole('combobox', {
            name: `Role for ${firstPersonName}`,
          })
          await picker.selectOption('admin')
          const confirm = page.getByRole('dialog', { name: 'Change role' })
          await expect(confirm).toContainText('Scope: All devices')
          await expect(confirm.getByRole('radio')).toHaveCount(0)
          await confirm.getByRole('button', { name: 'Cancel' }).click()
          await expect(confirm).toBeHidden()
          assert.equal(
            scopeWrites.length,
            0,
            'Cancelled promotion changed access',
          )
          await row.getByRole('button', { name: 'Scope', exact: true }).click()
          const scope = page.getByRole('dialog', {
            name: `Device-group scope for ${firstPersonName}`,
          })
          await scope
            .getByRole('radio', { name: /Selected device groups/u })
            .check()
          const choice = scope.getByRole('checkbox', {
            name: `Select ${scopeGroup.name}`,
            exact: true,
          })
          await expect(choice).not.toBeChecked()
          await choice.check()
          await scope.getByRole('button', { name: 'Save scope' }).click()
          await expect(scope).toBeHidden()
          assert.equal(scopeWrites.length, 1, 'Expected one scope PUT')
          const [write] = scopeWrites
          const headers = await write.allHeaders()
          const csrfHeader = headers['x-csrf-token']
          const csrfCookies = (headers.cookie ?? '')
            .split(';')
            .map((entry) => entry.trim())
            .filter((entry) => entry.startsWith(`${csrfCookie}=`))
          assert.ok(
            csrfHeader === csrf &&
              csrfCookies.length === 1 &&
              csrfCookies[0] === `${csrfCookie}=${csrfHeader}`,
            'Scope PUT did not send a single CSRF cookie paired with its header',
          )
          assert.ok(
            write.url() === `${origin}${scopePath}` &&
              write.method() === 'PUT' &&
              headers['content-type'] === 'application/json' &&
              matchesRequestJSON(write, {
                expectedVersion: version,
                assignments: [
                  { role: 'auditor', scope: limited(scopeGroup.id) },
                ],
              }),
            'Scope PUT did not match the route, content type and JSON body',
          )
          await expect(
            row.getByRole('cell', { name: scopeReadback.name, exact: true }),
          ).toBeVisible()
        },
      )

      await t.test(
        'Owner assignment step-up refusal offers in-place IdP recovery',
        async () => {
          // Keep the outcome independent of any scope dialog left open on failure.
          await page.reload()
          const email = 'owner-assignment-target@example.test'
          const expectedPost = {
            email,
            customRoleId: assignableRole.id,
            scope: fleet,
          }
          const customChoice = `custom:${assignableRole.id}`
          assignRefusal = 'step-up-required'
          await open.click()
          const recipient = drawer.getByLabel('Email address', { exact: true })
          await recipient.fill(email)
          await roleSelect.selectOption(customChoice)
          const peopleURL = page.url()
          assert.equal(
            assignPosts.length - postsBeforeOwner,
            0,
            'Owner draft sent an assignment POST before submit',
          )
          await submit.click()
          const stepUp = page.getByRole('dialog', {
            name: 'Confirm with your identity provider',
          })
          await expect(
            stepUp.getByRole('button', {
              name: 'Continue to identity provider',
            }),
          ).toBeEnabled()
          await expect(page).toHaveURL(peopleURL)
          assertSingleAssignPost(
            postsBeforeOwner,
            expectedPost,
            'Pending confirmation',
          )
          await stepUp
            .getByRole('button', { name: 'Cancel', exact: true })
            .click()
          await expect(stepUp).toBeHidden()
          const recovery = drawer.getByRole('alert')
          await expect(recovery).toContainText(/assign person again/iu)
          await expect(recovery).toContainText(
            /confirm with your identity provider/iu,
          )
          await expect(page).toHaveURL(peopleURL)
          await expect(recipient).toHaveValue(email)
          await expect(roleSelect).toHaveValue(customChoice)
          await expect(submit).toBeEnabled()
          assertSingleAssignPost(postsBeforeOwner, expectedPost, 'After cancel')
        },
      )

      await t.test(
        'Renaming an in-use custom role preserves its capabilities',
        async () => {
          await page.reload()
          await page.getByRole('tab', { name: 'Roles', exact: true }).click()
          await expect(page).toHaveURL(/tab=roles/u)
          await customRoles.getByRole('button', { name: 'Edit' }).click()
          const editRole = page.getByRole('dialog', { name: 'Edit role' })
          await expect(
            editRole.getByRole('checkbox', { name: 'View fleet' }),
          ).toBeDisabled()
          await editRole
            .getByRole('textbox', { name: 'Role name' })
            .fill('Renamed fleet viewer')
          await editRole.getByRole('button', { name: 'Save role' }).click()
          await expect(editRole).toBeHidden()
          assert.deepEqual(reviseWrites, [
            {
              name: 'Renamed fleet viewer',
              capabilities: ['fleet.read'],
              expectedRevision: 2,
            },
          ])
          await expect(
            customRoles.getByRole('button', { name: 'Renamed fleet viewer' }),
          ).toBeVisible()
        },
      )
    } finally {
      try {
        await browser?.close()
      } finally {
        await bundle.close()
      }
    }
  },
)

test('mixed roles show fleet audit navigation without extending group operations or combining prerequisites', () => {
  const auditor = {
    role: 'auditor',
    limited: false,
    capabilities: ['fleet.read', 'audit.read'],
  }
  const operator = {
    role: 'operator',
    limited: true,
    capabilities: ['operations.create', 'fleet.read'],
  }
  const custom = {
    customRoleId: assignedCustomRoleId,
    limited: false,
    capabilities: ['software.manage', 'fleet.read'],
  }
  for (const assignments of [
    [operator, auditor, custom],
    [auditor, custom, operator],
  ]) {
    function Probe() {
      const grants = useCapabilities()
      assert.equal(
        consoleRouteVisible(
          { capability: 'audit.read' },
          grants.hasCapability,
          grants.deviceGroupScoped,
        ),
        true,
      )
      assert.equal(
        consoleRouteVisible(
          { capability: 'operations.create' },
          grants.hasCapability,
        ),
        false,
      )
      assert.equal(
        consoleRouteVisible(
          { capability: 'operations.create', deviceGroupScoped: true },
          grants.hasCapability,
        ),
        true,
      )
      assert.equal(grants.hasOperation('operations.create', 'fleet.read'), true)
      assert.equal(
        grants.hasOperation('operations.create', 'software.manage'),
        false,
      )
      assert.equal(grants.hasFleetCapability('operations.create'), false)
      return null
    }
    renderToStaticMarkup(
      createElement(
        CapabilityProvider,
        {
          assignments,
          deviceGroupScoped: true,
          ownerAuthority: false,
          role: 'operator',
          sessionIdentity: {},
          capabilities: [
            'fleet.read',
            'audit.read',
            'software.manage',
            'operations.create',
          ],
        },
        createElement(Probe),
      ),
    )
  }
})

test('a selected role can be added, switched to a copy or removed without changing unrelated scopes', () => {
  const first = assignment('auditor')
  const custom = {
    id: assignedUserId,
    source: 'local',
    customRoleId: assignedCustomRoleId,
    scope: limited(),
  }
  const user = { ...listedPerson(), assignments: [first, custom] }
  const copy = {
    customRoleId: '77777777-7777-4777-8777-777777777777',
    scope: limited(),
  }
  const reader = { role: 'auditor', scope: fleet }
  assert.deepEqual(editAssignments(user, custom.id, copy), [reader, copy])
  assert.deepEqual(editAssignments(user, custom.id), [reader])
  assert.deepEqual(editAssignments(user, undefined, copy), [
    reader,
    { customRoleId: assignedCustomRoleId, scope: limited() },
    copy,
  ])
})

test('people projection and versioned assignment writes distinguish fleet, limited and empty scopes', async () => {
  const groupA = '55555555-5555-4555-8555-555555555555'
  const groupB = '66666666-6666-4666-8666-666666666666'
  const respond = (extra) =>
    createAccessApiClient({
      cookies: () => '__Host-brewmdm-csrf=csrf-token',
      fetch: async () =>
        Response.json({
          items: [{ ...listedPerson(), ...extra }],
          nextCursor: null,
          roleCapabilities: ['owner', 'admin', 'operator', 'auditor'].map(
            (entry) => ({ role: entry, capabilities: [] }),
          ),
        }),
    }).listUsers()

  const saved = { assignments: [assignment()], version: 'b'.repeat(64) }
  const { client, calls } = recordingAccessClient(200, saved)
  for (const scope of [fleet, limited(groupA, groupB), limited()]) {
    const assignments = [assignment('auditor', scope)]
    const projection = await respond({
      assignments,
      roleSource: 'local',
      ...(scope.kind === 'groups'
        ? {
            deviceGroupScope: scope.deviceGroupIds.map((id) => ({
              id,
              name: id === groupA ? 'London' : 'Tokyo',
            })),
          }
        : {}),
      deviceGroupScopeEditable: true,
    })
    assert.deepEqual(projection.items[0].assignments, assignments)
    assert.equal(projection.items[0].deviceGroupScopeEditable, true)
    const choice = { role: 'auditor', scope }
    saved.assignments = assignments
    await client.setAssignments(assignedUserId, projection.items[0].version, [
      choice,
    ])
    const call = calls.shift()
    assert.equal(call.method, 'PUT')
    assert.equal(
      call.path,
      `/api/v1/access/users/${assignedUserId}/assignments`,
    )
    assert.equal(call.headers['X-CSRF-Token'], 'csrf-token')
    assert.deepEqual(JSON.parse(call.body), {
      expectedVersion: version,
      assignments: [choice],
    })
  }
  const operator = {
    ...assignment('operator', limited(groupA)),
    id: assignedUserId,
  }
  const multiple = [assignment(), operator]
  const multi = {
    role: null,
    roleSource: null,
    assignments: multiple,
  }
  assert.deepEqual((await respond(multi)).items[0].assignments, multiple)
  saved.assignments = multiple
  const choices = [
    { role: 'auditor', scope: fleet },
    { role: 'operator', scope: limited(groupA) },
  ]
  await client.setAssignments(assignedUserId, version, choices)
  assert.deepEqual(JSON.parse(calls.shift().body), {
    expectedVersion: version,
    assignments: choices,
  })
  await assert.rejects(
    recordingAccessClient(200, {
      ...saved,
      assignments: [assignment(), { ...operator, scope: fleet }],
    }).client.setAssignments(assignedUserId, version, choices),
    AccessConsoleAPIError,
  )
  for (const bad of [
    [],
    [choices[0], choices[0]],
    [...choices, { role: 'operator', scope: fleet }],
  ])
    await assert.rejects(client.setAssignments(assignedUserId, version, bad))
  for (const bad of [
    { ...multi, deviceGroupScope: [{ id: groupA, name: 'Lab' }] },
    { ...multi, assignments: [assignment(), { ...operator, source: 'scim' }] },
    { ...multi, assignments: [assignment(), { ...operator, role: 'auditor' }] },
    { deviceGroupScopeEditable: false },
    { deviceGroupScopeEditable: 'yes' },
    { version: 'old' },
    { roleSource: 'local' },
    { role: 'operator' },
    { deviceGroupScope: [] },
    { deviceGroupScope: null },
    { assignments: [assignment(), assignment('admin')] },
    { assignments: [{ ...assignment(), id: 'bad' }] },
    { assignments: [{ ...assignment(), source: 'invalid' }] },
    { assignments: [{ ...assignment(), customRoleId: assignedCustomRoleId }] },
  ])
    await assert.rejects(respond(bad))
  for (const groups of [
    undefined,
    [],
    [{ id: groupA, name: ' ' }],
    [{ id: groupB, name: 'Tokyo' }],
    [{ id: groupA, name: 'London', extra: true }],
    [
      { id: groupA, name: 'London' },
      { id: groupA, name: 'Duplicate' },
    ],
  ])
    await assert.rejects(
      respond({
        assignments: [assignment('auditor', limited(groupA), 'scim')],
        deviceGroupScope: groups,
      }),
    )
  for (const [role, scope] of [
    ['admin', limited(groupA)],
    ['owner', limited()],
    ['operator', limited(groupA, groupA)],
    ['operator', limited('bad')],
    ['auditor', null],
    ['auditor', { kind: 'fleet', deviceGroupIds: [] }],
    ['operator', { ...limited(), extra: true }],
  ]) {
    await assert.rejects(respond({ assignments: [assignment(role, scope)] }))
    await assert.rejects(
      client.setAssignments(assignedUserId, version, [{ role, scope }]),
    )
  }
  await assert.rejects(
    client.setAssignments('bad', version, [{ role: 'operator', scope: fleet }]),
  )
  await assert.rejects(
    client.setAssignments(assignedUserId, 'stale', [
      {
        role: 'operator',
        scope: fleet,
      },
    ]),
  )
  assert.deepEqual(calls, [])
})

test('UsersPanel shows assignment scope and gates authoring on deviceGroupScopeEditable', () => {
  const groupA = '55555555-5555-4555-8555-555555555555'
  const groupB = '66666666-6666-4666-8666-666666666666'
  assert.equal(deviceGroupScopeLabel(undefined), 'No assignment')
  assert.equal(deviceGroupScopeLabel(fleet), 'All devices')
  assert.equal(deviceGroupScopeLabel(limited()), 'No devices')
  assert.equal(
    deviceGroupScopeLabel(limited(groupA, groupB)),
    `${groupA}, ${groupB}`,
  )
  assert.equal(deviceGroupScopeChanged(fleet, fleet), false)
  assert.equal(deviceGroupScopeChanged(fleet, limited()), true)
  assert.equal(deviceGroupScopeChanged(limited(), fleet), true)
  assert.equal(deviceGroupScopeChanged(limited(groupA), limited(groupB)), true)
  assert.equal(
    deviceGroupScopeChanged(limited(groupA, groupB), limited(groupB, groupA)),
    false,
  )

  const renderPanel = (person) =>
    renderToStaticMarkup(
      createElement(UsersPanel, {
        users: { items: [person], nextCursor: null, roleCapabilities: [] },
        paginationEnabled: true,
        query: {},
        onQueryChange: () => undefined,
        onLoadMore: () => undefined,
        canMutate: true,
        canReadGroups: true,
        api: {
          changeLifecycle: async () => undefined,
          setAssignments: async () => undefined,
        },
        onChanged: async () => true,
      }),
    )

  const protectedTarget = renderPanel({
    ...listedPerson(),
    assignments: [assignment('auditor'), assignment('owner')],
  })
  assert.doesNotMatch(
    protectedTarget,
    />Disable<|>Reinstate<|>Remove<|>Remove Auditor role<|aria-label="Add assignment for/u,
  )
  const editable = renderPanel({
    ...listedPerson(),
    assignments: [assignment('auditor', limited(groupA))],
    roleSource: 'local',
    deviceGroupScope: [{ id: groupA, name: 'London' }],
    deviceGroupScopeEditable: true,
  })
  assert.match(editable, />Scope<\/th>/u)
  assert.match(editable, />London</u)
  assert.match(editable, /<button(?![^>]*\sdisabled="")[^>]*>Scope<\/button>/u)

  const locked = renderPanel({
    ...listedPerson(),
  })
  assert.match(locked, />All devices</u)
  assert.match(locked, /<button[^>]*\sdisabled=""[^>]*>Scope<\/button>/u)

  const dialog = renderToStaticMarkup(
    createElement(DeviceGroupScopeDialog, {
      assignment: assignment('auditor', limited()),
      roleLabel: 'Auditor',
      user: {
        ...listedPerson(),
        displayName: 'Fixture person',
        assignments: [assignment('auditor', limited())],
        deviceGroupScopeEditable: true,
      },
      groups: [
        {
          ownership: null,
          id: groupA,
          name: 'London',
          description: null,
          kind: 'static',
          currentRevision: 2,
          memberCount: 4,
          endpointCount: 4,
          createdAt: '2026-08-20T08:00:00Z',
          updatedAt: '2026-08-20T08:00:00Z',
        },
      ],
      onClose: () => undefined,
      onSave: async () => undefined,
    }),
  )
  assert.match(dialog, /Device-group scope for Fixture person/u)
  assert.match(dialog, /All devices \(fleet-wide\)/u)
  assert.match(dialog, /Selected device groups/u)
  assert.match(dialog, /gives access to no devices/u)
  assert.match(dialog, /Save scope/u)
  assert.doesNotMatch(dialog, /device-reported facts/u)

  const reportedDialog = renderToStaticMarkup(
    createElement(DeviceGroupScopeDialog, {
      assignment: assignment('auditor', limited(groupA)),
      roleLabel: 'Auditor',
      user: {
        ...listedPerson(),
        displayName: 'Fixture person',
        assignments: [assignment('auditor', limited(groupA))],
        deviceGroupScopeEditable: true,
      },
      groups: [
        {
          ownership: null,
          id: groupA,
          name: 'Reported Macs',
          description: null,
          kind: 'dynamic',
          currentRevision: 2,
          memberCount: 4,
          endpointCount: 4,
          deviceReportedMembership: true,
          createdAt: '2026-08-20T08:00:00Z',
          updatedAt: '2026-08-20T08:00:00Z',
        },
      ],
      onClose: () => undefined,
      onSave: async () => undefined,
    }),
  )
  assert.match(
    reportedDialog,
    /Warning: Reported Macs uses device-reported facts for membership/u,
  )
})

test('Release gains requires separate recorded assignment and Admin upgrades', async () => {
  const defaultTabs = accessTabs('people-and-roles').map((tab) => tab.id)
  assert.deepEqual(defaultTabs, ['people', 'roles'])
  const ownerTabs = accessTabs('people-and-roles', {
    includeReleaseGains: true,
  }).map((tab) => tab.id)
  assert.deepEqual(ownerTabs, ['people', 'roles', 'release-gains'])

  const params = new URLSearchParams('tab=release-gains')
  assert.equal(accessTabFromSearchParams(params, 'people-and-roles'), 'people')
  assert.equal(
    accessTabFromSearchParams(params, 'people-and-roles', {
      includeReleaseGains: true,
    }),
    'release-gains',
  )

  const projection = {
    release: '09',
    recordedAt: '2026-12-25T22:00:00Z',
    gains: [
      {
        userId: assignedUserId,
        assignments: [assignment('operator', limited(), 'scim')],
      },
    ],
  }
  const next = {
    release: '10',
    recordedAt: '2026-12-26T22:00:00Z',
    gains: [
      {
        userId: assignedUserId,
        assignments: [assignment('admin')],
        addedCapabilities: ['identity.manage', 'approve_device_enrollment'],
        agentCredentialCount: 0,
      },
    ],
  }
  const view = { releases: [projection, next] }
  const { client, calls } = recordingAccessClient(200, view)
  assert.deepEqual(await client.getReleaseGains(), view)
  assert.equal(calls[0].method, 'GET')
  assert.equal(calls[0].path, '/api/v1/access/release-gains')
  assert.equal(calls[0].headers['X-CSRF-Token'], 'csrf-token')
  await assert.rejects(
    recordingAccessClient(200, {
      releases: [projection, { ...next, recordedAt: null }],
    }).client.getReleaseGains(),
  )
  for (const bad of [
    { assignments: [assignment('operator')] },
    { agentCredentialCount: -1 },
    { agentCredentialCount: undefined },
    { addedCapabilities: [null] },
  ])
    await assert.rejects(
      recordingAccessClient(200, {
        releases: [
          projection,
          { ...next, gains: [{ ...next.gains[0], ...bad }] },
        ],
      }).client.getReleaseGains(),
    )
  for (const bad of [
    { ...projection, release: '10' },
    { ...projection, recordedAt: null },
    {
      ...projection,
      gains: [
        {
          userId: assignedUserId,
          assignments: [assignment('admin', limited())],
        },
      ],
    },
  ])
    await assert.rejects(
      recordingAccessClient(200, {
        releases: [bad, next],
      }).client.getReleaseGains(),
    )
})
