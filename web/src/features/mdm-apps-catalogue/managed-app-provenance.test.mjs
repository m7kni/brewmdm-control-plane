import partialCatalogue from '../../../../internal/httpapi/testdata/apps-catalogue/partial.json' with { type: 'json' }
import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import enrolmentFixture from '../../../../internal/httpapi/testdata/mdm-enrolment-read/current-ddm.json' with { type: 'json' }
import signedCatalogue from '../../../../internal/httpapi/testdata/mdm-package-catalogue/catalogue.json' with { type: 'json' }
import signedItem from '../../../../internal/httpapi/testdata/mdm-package-catalogue/item-detail.json' with { type: 'json' }
import signedStatus from '../../../../internal/httpapi/testdata/mdm-package-catalogue/assignment-status.json' with { type: 'json' }

const newApp = {
  id: '22222222-2222-4222-8222-222222222222',
  identifier: 'com.example.stable-declaration',
  displayName: 'Replacement App',
  source: 'custom',
  appStoreId: null,
  bundleId: null,
}
const observedAt = '2026-10-13T12:00:00Z'
const configuredAt = '2026-10-14T12:00:00Z'
const revisionId = '44444444-4444-4444-8444-444444444444'
const reportId = '33333333-3333-4333-8333-333333333333'
const previousBundle = 'com.example.previous-app'
const { enrolmentId } = enrolmentFixture.enrolment
const declarations = {
  status: 'complete',
  readAt: configuredAt,
  items: [
    {
      id: newApp.id,
      identifier: newApp.identifier,
      class: 'configuration',
      type: 'com.apple.configuration.app.managed',
      origin: 'authored',
      revisionId,
      configuredAt,
      assignmentsStatus: 'complete',
      assignments: [
        {
          enrolmentId,
          channel: 'device',
          assignedAt: observedAt,
          ownership: 'direct',
          observationStatus: 'reported',
          lastReportAt: configuredAt,
          lastFullReportAt: configuredAt,
          manifestRecomputeFailedAt: null,
          evidenceDeviceId: null,
          deviceName: null,
          sentAt: null,
          sentRevisionId: null,
          // A current declaration match is not a revision match for the app row.
          reported: {
            state: 'matched',
            revisionId,
            active: true,
            valid: 'valid',
            reasons: [],
            observedAt: configuredAt,
          },
        },
      ],
    },
  ],
}
const detail = structuredClone(enrolmentFixture)
Object.assign(
  detail.deviceFacts.items.find(
    ({ statusItem }) => statusItem === 'app.managed.list',
  ),
  {
    state: 'reported',
    observedAt,
    reportId,
    value: [
      {
        identifier: previousBundle,
        'declaration-identifier': newApp.identifier,
        'short-version': '2.3',
        version: '45',
        state: 'managed',
        'update-state': 'failed',
        observedAt,
        reportId,
      },
    ],
  },
)
const deviceId = '55555555-5555-4555-8555-555555555555'
const packageIdentity = 'fixture/other/shared'
const macEnrolmentId = '66666666-6666-4666-8666-666666666666'
const iosOnlyFacts = new Set([
  'passcode.is-compliant',
  'passcode.is-present',
  'mdm.is-return-to-service',
  'mdm.is-shared-ipad',
])
// The Mac read omits the iPhone's report and owns its own declarative channel.
const macEnrolmentFixture = {
  ...enrolmentFixture,
  declarativeChannel: {
    ...enrolmentFixture.declarativeChannel,
    enrolmentId: macEnrolmentId,
    lastReportAt: null,
    lastFullReportAt: null,
  },
}
delete macEnrolmentFixture.statusFacts
const responses = new Map([
  [
    `/api/v1/mdm/enrolments/${macEnrolmentId}`,
    {
      ...macEnrolmentFixture,
      enrolment: {
        ...enrolmentFixture.enrolment,
        enrolmentId: macEnrolmentId,
        platform: 'macos',
        modelFamily: 'Mac',
      },
      // Match the Mac enrolment read rather than serving the iPhone envelope.
      installedApplications: null,
      actions: enrolmentFixture.actions.filter(
        ({ action }) => !['lock', 'erase', 'clear-passcode'].includes(action),
      ),
      declarativeStatus: 'unavailable',
      deviceFacts: {
        schemaVersion: 6,
        items: enrolmentFixture.deviceFacts.items
          .filter(({ statusItem }) => !iosOnlyFacts.has(statusItem))
          .map((item) => ({
            ...item,
            state: 'unreported',
            observedAt: null,
            reportId: null,
            value: null,
          })),
      },
    },
  ],
  [
    `/api/v1/mdm/enrolments/${macEnrolmentId}/applications`,
    { enrolmentId: macEnrolmentId, items: [], truncated: false },
  ],
  [
    '/api/v1/mdm/package-catalogue',
    {
      admission: {
        state: 'unavailable',
        publisherTeams: [],
        maxPackageBytes: 0,
      },
      items: [],
      truncated: false,
      curatedTitles: [],
    },
  ],
  [
    `/api/v1/devices/${deviceId}/inventory/homebrew`,
    {
      deviceId,
      collectedAt: observedAt,
      acceptedAt: observedAt,
      catalogueMetadata: [],
      catalogueMetadataComplete: true,
      items: ['fixture/example', 'fixture/other'].map((tap) => ({
        kind: 'formula',
        tap,
        token: 'shared',
        installedVersions: ['1.2'],
        currentVersion: '1.2',
        outdated: false,
      })),
      itemsComplete: true,
      nextCursor: null,
    },
  ],
  [
    `/api/v1/inventory/homebrew/package-rollups/detail?kind=formula&identity=${encodeURIComponent(packageIdentity)}`,
    {
      kind: 'formula',
      identity: packageIdentity,
      devices: [
        {
          deviceId,
          deviceName: 'Fixture Mac',
          installedVersions: ['1.2'],
          currentVersion: '1.2',
          outdated: false,
          installation: 'explicit',
          asOf: observedAt,
        },
      ],
      truncated: false,
    },
  ],
  [
    '/api/v1/mdm/apps-catalogue',
    {
      status: 'no-library',
      asOf: configuredAt,
      libraries: [],
      iosApps: [newApp],
    },
  ],
  ['/api/v1/mdm/apps-catalogue/assignments', { asOf: configuredAt, items: [] }],
  ['/api/v1/mdm/declarations', declarations],
  [`/api/v1/mdm/enrolments/${enrolmentId}`, detail],
])

// Share the server and browser process, but never a page, storage or routes.
let server
let browser
let origin

test.before(async () => {
  server = await createServer({
    server: { host: '127.0.0.1', port: 0, ws: false },
  })
  await server.listen()
  origin = `http://127.0.0.1:${server.httpServer.address().port}`
  browser = await chromium.launch({
    headless: true,
    ...browserLaunchOptions(),
  })
})

test.after(async () => {
  try {
    await browser?.close()
  } finally {
    await server?.close()
  }
})

async function withSoftwareFixture(
  parameters,
  run,
  overrides = new Map(),
  writes = new Map(),
) {
  const context = await browser.newContext({ serviceWorkers: 'block' })
  try {
    const page = await context.newPage()
    await page.addInitScript((fixtureOrigin) => {
      if (window.location.origin !== fixtureOrigin) return
      document.cookie = '__Host-brewmdm-csrf=fixture-csrf; Path=/; Secure'
    }, origin)
    await page.route('**/*', (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin) return route.abort()
      if (request.method() !== 'GET') {
        const write = writes.get(`${request.method()} ${url.pathname}`)
        return write === undefined
          ? route.abort()
          : route.fulfill(write(request.postDataJSON()))
      }
      if (!url.pathname.startsWith('/api/')) return route.continue()
      const key = url.pathname + url.search
      const override = overrides.has(key)
        ? overrides.get(key)
        : overrides.get(url.pathname)
      if (override === null) return route.fulfill({ status: 503 })
      const json =
        override ??
        responses.get(url.pathname + url.search) ??
        responses.get(url.pathname)
      return json === undefined
        ? route.fulfill({ status: 404 })
        : route.fulfill({ json })
    })
    await page.goto(
      `${origin}/src/features/mdm-apps-catalogue/managed-app-provenance.fixture.html?${new URLSearchParams(parameters)}`,
    )
    await expect(page.locator('html')).toHaveAttribute(
      'data-theme',
      parameters.theme,
    )
    await expect(page.locator('html')).toHaveCSS(
      'color-scheme',
      parameters.theme,
    )
    await run(page)
  } finally {
    await context.close()
  }
}

test(
  'Library Apps saves write-only configurations and revises only current metadata',
  { timeout: 60_000 },
  async () => {
    const path = '/api/v1/mdm/apps-catalogue/configurations'
    const reads = new Map([[path, null]])
    const bundleIdentifier = 'com.example.configured'
    const otherConfiguration = {
      bundleIdentifier: 'com.example.other-configured',
      revision: 1,
      createdAt: configuredAt,
    }
    let revision = 0
    const payload =
      '<dict><key>label</key><string>{{device_name}}</string></dict>'
    const writes = new Map([
      [
        `POST ${path}`,
        (body) => {
          assert.deepEqual(body, {
            bundleIdentifier,
            expectedRevision: revision,
            plist: payload,
          })
          if (revision === 2) {
            return {
              status: 409,
              json: {
                error: 'invalid-state',
                cause: 'fixture-private-detail',
                retryable: false,
              },
            }
          }
          const json = {
            bundleIdentifier,
            revision: ++revision,
            createdAt: configuredAt,
          }
          reads.set(path, { configurations: [json, otherConfiguration] })
          return { status: 200, json }
        },
      ],
    ])
    await withSoftwareFixture(
      { theme: 'light', edit: 'yes' },
      async (page) => {
        await page.getByRole('button', { name: 'App configurations' }).click()
        const drawer = page.getByRole('dialog')
        const retry = drawer.getByRole('button', { name: 'Try again' })
        await expect(retry).toBeVisible()
        reads.set(path, { configurations: [] })
        await retry.click()
        await expect(drawer.getByText('No saved configurations.')).toBeVisible()
        await drawer.getByRole('button', { name: 'New configuration' }).click()
        await drawer.getByLabel('Bundle identifier').fill(bundleIdentifier)
        const xml = drawer.getByLabel('Configuration XML')
        const save = drawer.getByRole('button', { name: 'Save revision' })
        await xml.fill(payload)
        await save.click()
        const revise = drawer.getByRole('button', {
          name: `Revise ${bundleIdentifier}`,
        })
        await expect(
          drawer.getByRole('button', {
            name: `Revise ${otherConfiguration.bundleIdentifier}`,
          }),
          'Revision actions distinguish bundles sharing the same revision number',
        ).toBeEnabled()
        await expect(revise).toBeEnabled()
        reads.set(path, null)
        await drawer.getByRole('button', { name: 'Refresh' }).click()
        await expect(retry).toBeVisible()
        await expect(revise).toBeDisabled()
        reads.set(path, {
          configurations: [
            { bundleIdentifier, revision, createdAt: configuredAt },
            otherConfiguration,
          ],
        })
        await retry.click()
        await revise.click()
        await expect(xml).toHaveValue('')
        await xml.fill(payload)
        await save.click()
        await expect(
          drawer.getByText(`Saved revision 2 for ${bundleIdentifier}.`),
        ).toBeVisible()
        await expect(drawer).not.toContainText('{{device_name}}')
        await revise.click()
        await xml.fill(payload)
        await save.click()
        await expect(drawer.getByRole('alert')).toContainText('newer revision')
        await expect(drawer).not.toContainText('fixture-private-detail')
        await drawer.getByRole('button', { name: 'Back to list' }).click()
        await revise.click()
        await expect(xml).toHaveValue('')
      },
      reads,
      writes,
    )
  },
)

test(
  'Library Apps shows configuration delivery by channel',
  { timeout: 60_000 },
  async () => {
    const path = '/api/v1/mdm/apps-catalogue/configurations'
    const bundleIdentifier = 'com.example.configured'
    const targetRead = `${path}?bundleIdentifier=${bundleIdentifier}&view=`
    const deliveries = `${targetRead}deliveries`
    const reads = new Map([
      [
        path,
        {
          configurations: [
            { bundleIdentifier, revision: 2, createdAt: configuredAt },
          ],
        },
      ],
      [`${targetRead}assignments`, { items: [] }],
      [deliveries, null],
    ])
    const rows = [
      ['Fixture published', 'declarative', 'published', 'Published'],
      ['Fixture pending', 'declarative', 'pending', 'Pending publication'],
      [
        'Fixture parked',
        'imperative',
        'variable-unresolved',
        'Parked - unresolved template variable',
      ],
      ['Fixture acknowledged', 'imperative', 'acknowledged', 'Acknowledged'],
    ].map(([label, deliveryChannel, state, text], index) => {
      const id = `00000000-0000-4000-8000-00000000000${index + 1}`
      return {
        text,
        row: {
          id,
          targetId: id,
          targetKind: 'enrolment',
          label,
          deliveryChannel,
          state,
          desiredRevision: 2,
          acknowledgedRevision: state === 'acknowledged' ? 2 : null,
        },
      }
    })
    await withSoftwareFixture(
      { theme: 'light', edit: 'yes' },
      async (page) => {
        await page.getByRole('button', { name: 'App configurations' }).click()
        const drawer = page.getByRole('dialog')
        await drawer
          .getByRole('button', { name: `Assignments for ${bundleIdentifier}` })
          .click()
        await drawer.getByRole('button', { name: 'Delivery status' }).click()
        const retry = drawer.getByRole('button', { name: 'Try again' })
        await expect(retry).toBeVisible()
        reads.set(deliveries, { items: [] })
        await retry.click()
        await expect(
          drawer.getByText('No device delivery recorded yet.'),
        ).toBeVisible()
        const refresh = drawer.getByRole('button', { name: 'Refresh' })
        reads.set(deliveries, { items: rows.map(({ row }) => row) })
        await refresh.click()
        const table = drawer.getByRole('table', {
          name: 'Configuration delivery status',
        })
        for (const { row, text } of rows) {
          const rendered = table.getByRole('row').filter({ hasText: row.label })
          const channel =
            row.deliveryChannel === 'declarative' ? 'Declarative' : 'Imperative'
          await expect(
            rendered.getByRole('cell', { name: channel, exact: true }),
          ).toBeVisible()
          await expect(
            rendered.getByRole('cell', { name: text, exact: true }),
          ).toBeVisible()
        }
        await expect(drawer).toContainText(
          'Publication does not confirm that the app is installed or that the configuration is applied.',
        )
        // An unknown state or a contradictory Settings acknowledgement cannot
        // replace valid results. The shared boundary labels the retained rows.
        for (const invalid of [
          { state: 'unknown-state' },
          { deliveryChannel: 'unknown-channel' },
          { acknowledgedRevision: 2 },
        ]) {
          reads.set(deliveries, {
            items: [{ ...rows[0].row, label: 'Invalid fixture', ...invalid }],
          })
          await refresh.click()
          await expect(
            drawer.getByRole('heading', { name: 'Refresh is partial' }),
          ).toBeVisible()
          await expect(table.getByText('Fixture published')).toBeVisible()
          await expect(table.getByText('Invalid fixture')).toHaveCount(0)
          // Clear the partial banner before the next probe so it must appear anew.
          reads.set(deliveries, { items: rows.map(({ row }) => row) })
          await refresh.click()
          await expect(
            drawer.getByRole('heading', { name: 'Refresh is partial' }),
          ).toHaveCount(0)
        }
      },
      reads,
    )
  },
)

const groupAssignmentPath = '/api/v1/mdm/apps-catalogue/assignments'
const configurationPath = '/api/v1/mdm/apps-catalogue/configurations'

function groupAssignmentFixture() {
  const catalogue = structuredClone(partialCatalogue)
  const { unitId, asset } = catalogue.libraries[0]
  const { pricingParam } = asset.snapshot.rows[0]
  const adamId = '123456'
  const bundleIdentifier = 'com.example.configured'
  Object.assign(asset.snapshot.rows[0], {
    adamId,
    bundleIdentifier,
    revocable: true,
  })
  const groups = ['Fixture design', 'Fixture finance'].map((name, index) => ({
    id: `00000000-0000-4000-8000-00000000000${index + 1}`,
    name,
    ownership: null,
    description: null,
    kind: 'static',
    currentRevision: 1,
    memberCount: 0,
    endpointCount: 0,
    createdAt: configuredAt,
    updatedAt: configuredAt,
  }))
  const [design, finance] = groups
  const target = (id, targetId, label, targetKind) => ({
    id,
    targetId,
    targetKind,
    label,
    state: 'assigned',
    deliveryChannel: null,
    desiredRevision: null,
    acknowledgedRevision: null,
  })
  const [assignedDesign, assignedFinance, directDevice] = [
    target(design.id, design.id, design.name, 'group'),
    target(finance.id, finance.id, finance.name, 'group'),
    target(macEnrolmentId, design.id, 'Fixture direct device', 'enrolment'),
  ]
  const savedGroup = (groupId, installMode) => ({
    groupId,
    installMode,
    assignedAt: configuredAt,
    removeOnUnassign: false,
    removeOnUnenrol: false,
    automaticUpdates: 'always-on',
  })
  const assetKey = { unitId, adamId, pricingParam }
  const assignments = {
    asOf: configuredAt,
    items: [
      {
        ...assetKey,
        groups: [savedGroup(design.id, 'required')],
        counts: { deployed: 1, pending: 0, failed: 0 },
        allocateDeviceLicences: true,
      },
    ],
  }
  const configurationRead = `${configurationPath}?bundleIdentifier=${bundleIdentifier}&view=assignments`
  const configuredTargets = {
    items: [assignedDesign, assignedFinance, directDevice],
  }
  const reads = new Map([
    ['/api/v1/mdm/apps-catalogue', catalogue],
    ['/api/v1/device-groups', { items: groups, nextCursor: null }],
    [groupAssignmentPath, assignments],
    [
      `${groupAssignmentPath}/devices`,
      {
        asOf: configuredAt,
        devices: [
          {
            enrolmentId: macEnrolmentId,
            licence: 'assigned',
            licenceAt: configuredAt,
            request: null,
            install: {
              installMode: 'Required',
              state: 'install-failed',
              reason: 'fixture-install-failure',
              bundleIdentifier,
              at: configuredAt,
            },
          },
        ],
        nextAfter: null,
        installedApps: { devices: 0, alwaysOn: 0 },
      },
    ],
    [configurationRead, configuredTargets],
  ])
  return {
    assetKey,
    design,
    finance,
    reads,
    assignments,
    savedGroup,
    configurationRead,
    configuredTargets,
    assignedDesign,
  }
}

const openGroupAssignment = (page) =>
  page
    .getByRole('button', {
      name: /view details for asset 123456, pricing STDQ/i,
    })
    .click()
const coverageName = 'Managed configuration coverage'
const groupLicenceChoice = 'Allocate licences for these groups'

const cataloguePath = '/api/v1/mdm/apps-catalogue'

function licenceTest(name, run, prepare = () => {}) {
  test(
    `Library Apps device licence default: ${name}`,
    { timeout: 60_000 },
    async () => {
      const fixture = groupAssignmentFixture()
      const { assetKey, design, finance, reads, assignments } = fixture
      const [saved] = assignments.items
      assignments.items = []
      const { asset } = reads.get(cataloguePath).libraries[0]
      prepare({ ...fixture, saved, asset, row: asset.snapshot.rows[0] })

      await withSoftwareFixture(
        { theme: 'light', edit: '1', entry: '/library/signed-packages' },
        async (page) => {
          await page
            .getByRole('link', { name: 'Browse managed apps and licences' })
            .click()
          await openGroupAssignment(page)
          const drawer = page.getByRole('dialog')
          const allocate = drawer.getByRole('checkbox', {
            name: groupLicenceChoice,
          })
          const mode = drawer.getByLabel('Install mode for selected groups')
          const save = drawer.getByRole('button', { name: 'Save assignment' })
          await expect(mode).toBeEnabled()
          const saveGroup = async (name, expected) => {
            await drawer.getByRole('checkbox', { name, exact: true }).check()
            const [request] = await Promise.all([
              page.waitForRequest(
                (request) =>
                  request.method() === 'PUT' &&
                  new URL(request.url()).pathname === groupAssignmentPath,
              ),
              save.click(),
            ])
            assert.deepEqual(request.postDataJSON(), {
              ...assetKey,
              ...expected,
            })
            await expect(drawer.getByText(/Assignment saved:/)).toBeVisible()
          }
          await run({
            page,
            drawer,
            reads,
            mode,
            allocate,
            save,
            saveGroup,
            design,
            finance,
          })
        },
        reads,
        new Map([[`PUT ${groupAssignmentPath}`, () => ({ status: 204 })]]),
      )
    },
  )
}

licenceTest(
  'a new eligible Required group follows the install mode',
  async ({ mode, save, allocate, saveGroup, design }) => {
    await expect(mode).toHaveValue('required')
    await expect(save).toBeDisabled()
    await expect(
      allocate,
      'New eligible Required assignment must preselect device licences',
    ).toBeChecked()
    await mode.selectOption('optional')
    await expect(allocate).not.toBeChecked()
    await mode.selectOption('required')
    await expect(allocate).toBeChecked()
    await saveGroup(design.name, {
      groupIds: [design.id],
      installMode: 'required',
      allocateDeviceLicences: true,
    })
  },
)

licenceTest(
  'an explicit opt-out survives a return to Required',
  async ({ allocate, mode, saveGroup, design }) => {
    await allocate.uncheck()
    await mode.selectOption('optional')
    await mode.selectOption('required')
    await expect(allocate).not.toBeChecked()
    await saveGroup(design.name, {
      groupIds: [design.id],
      installMode: 'required',
      allocateDeviceLicences: false,
    })
  },
)

licenceTest(
  'a new Optional group omits the licence choice',
  async ({ mode, allocate, saveGroup, design }) => {
    await mode.selectOption('optional')
    await expect(allocate).not.toBeChecked()
    await saveGroup(design.name, {
      groupIds: [design.id],
      installMode: 'optional',
    })
  },
)

licenceTest(
  'an Optional group can explicitly opt in',
  async ({ mode, allocate, saveGroup, design }) => {
    await mode.selectOption('optional')
    await allocate.check()
    await saveGroup(design.name, {
      groupIds: [design.id],
      installMode: 'optional',
      allocateDeviceLicences: true,
    })
  },
)

for (const stored of [true, false, undefined]) {
  licenceTest(
    `changing groups preserves a saved choice of ${stored ?? 'unspecified'}`,
    async ({ allocate, mode, saveGroup, design, finance }) => {
      await expect(allocate).toBeChecked({ checked: stored === true })
      await mode.selectOption('optional')
      await expect(allocate).toBeChecked({ checked: stored === true })
      await saveGroup(finance.name, {
        groupIds: [design.id, finance.id],
        installMode: 'optional',
      })
    },
    ({ assignments, saved }) => {
      assignments.items = [{ ...saved, allocateDeviceLicences: stored }]
    },
  )
}

licenceTest(
  'mixed install modes preserve the saved opt-out',
  async ({ mode, allocate }) => {
    await expect(mode).toHaveValue('mixed')
    await expect(allocate).not.toBeChecked()
    await mode.selectOption('required')
    await expect(allocate).not.toBeChecked()
  },
  ({ assignments, saved, savedGroup, finance }) => {
    assignments.items = [
      {
        ...saved,
        allocateDeviceLicences: false,
        groups: [...saved.groups, savedGroup(finance.id, 'optional')],
      },
    ]
  },
)

for (const [reason, prepare] of [
  [
    'revocability is unknown',
    ({ row }) => {
      row.revocable = null
    },
  ],
  [
    'the asset is not device assignable',
    ({ row }) => {
      row.deviceAssignable = false
    },
  ],
  [
    'the latest read is unavailable',
    ({ asset }) => {
      asset.latestAttempt.outcome = 'unavailable'
    },
  ],
]) {
  licenceTest(
    `a Required group omits the choice when ${reason}`,
    async ({ allocate, saveGroup, design }) => {
      await expect(allocate).toHaveCount(0)
      await saveGroup(design.name, {
        groupIds: [design.id],
        installMode: 'required',
      })
    },
    prepare,
  )
}

licenceTest(
  'a partial refresh removes the default from a previously eligible asset',
  async ({ allocate, drawer, reads, page, saveGroup, design }) => {
    await expect(allocate).toBeChecked()
    await drawer.getByRole('button', { name: /close asset/i }).click()
    reads.set(cataloguePath, null)
    await page.getByRole('button', { name: 'Refresh', exact: true }).click()
    await expect(
      page.getByRole('heading', { name: 'Refresh is partial' }),
    ).toBeVisible()
    await openGroupAssignment(page)
    await expect(allocate).not.toBeChecked()
    await saveGroup(design.name, {
      groupIds: [design.id],
      installMode: 'required',
    })
  },
)

test(
  'Library Apps device licence default does not apply to a read-only editor',
  { timeout: 60_000 },
  async () => {
    const { reads, assignments } = groupAssignmentFixture()
    assignments.items = []
    await withSoftwareFixture(
      { theme: 'light' },
      async (page) => {
        await openGroupAssignment(page)
        const drawer = page.getByRole('dialog')
        const allocate = drawer.getByRole('checkbox', {
          name: groupLicenceChoice,
        })
        await expect(allocate).toBeDisabled()
        await expect(allocate).not.toBeChecked()
        await expect(
          drawer.getByRole('button', { name: 'Save assignment' }),
        ).toBeDisabled()
      },
      reads,
    )
  },
)

test(
  'Library Apps group assignment compares saved groups with managed configuration coverage',
  { timeout: 60_000 },
  async () => {
    const {
      assetKey,
      design,
      finance,
      reads,
      assignments,
      savedGroup,
      configurationRead,
      configuredTargets,
      assignedDesign,
    } = groupAssignmentFixture()
    const writes = []
    let accept = false
    await withSoftwareFixture(
      { theme: 'light', edit: '1' },
      async (page) => {
        const configurationWrites = []
        page.on('request', (request) => {
          if (
            new URL(request.url()).pathname === configurationPath &&
            request.method() !== 'GET'
          )
            configurationWrites.push(request.method())
        })
        await openGroupAssignment(page)
        const drawer = page.getByRole('dialog')
        const coverage = drawer.getByRole('region', { name: coverageName })
        await expect(
          coverage,
          'The asset drawer shows configuration coverage for its saved groups',
        ).toBeVisible()
        const designCoverage = coverage.getByText(design.name)
        const financeCoverage = coverage.getByText(finance.name)
        const draft = drawer.getByRole('checkbox', { name: finance.name })
        const save = drawer.getByRole('button', { name: 'Save assignment' })
        await expect(designCoverage).toBeVisible()
        await expect(coverage.getByText('Fixture direct device')).toHaveCount(0)
        await expect(
          drawer.getByText(
            /Install failed on the device.*fixture-install-failure/,
          ),
        ).toBeVisible()

        await draft.check()
        await expect(financeCoverage).toHaveCount(0)
        await drawer.getByRole('button', { name: /close asset/i }).click()
        await expect(drawer).toHaveCount(0)
        assert.deepEqual(writes, [])
        await openGroupAssignment(page)
        await expect(draft).not.toBeChecked()
        await expect(financeCoverage).toHaveCount(0)

        await draft.check()
        await drawer
          .getByLabel('Install mode for selected groups')
          .selectOption('optional')
        await save.click()
        await expect(
          drawer.getByText(/assignment could not be saved/i),
        ).toBeVisible()
        await expect(financeCoverage).toHaveCount(0)
        accept = true
        await save.click()
        await expect(financeCoverage).toBeVisible()
        await expect(designCoverage).toBeVisible()
        assert.deepEqual(
          writes,
          Array.from({ length: 2 }, () => ({
            ...assetKey,
            groupIds: [design.id, finance.id],
            installMode: 'optional',
          })),
        )

        const refresh = coverage.getByRole('button', {
          name: 'Refresh configuration coverage',
        })
        reads.set(configurationRead, null)
        await refresh.click()
        await expect(
          coverage.getByRole('heading', { name: 'Refresh is partial' }),
        ).toBeVisible()
        await expect(financeCoverage).toBeVisible()
        reads.set(configurationRead, { items: [] })
        await coverage.getByRole('button', { name: 'Try again' }).click()
        const empty = coverage.getByText(
          'No matching group configuration assignments.',
        )
        await expect(empty).toBeVisible()
        await expect(financeCoverage).toHaveCount(0)

        reads.set(configurationRead, {
          items: [assignedDesign],
          next: assignedDesign.id,
        })
        reads.set(`${configurationRead}&afterId=${assignedDesign.id}`, {
          items: configuredTargets.items.slice(1),
        })
        await refresh.click()
        await expect(designCoverage).toBeVisible()
        await expect(financeCoverage).toHaveCount(0)
        await coverage
          .getByRole('button', { name: 'Next configuration assignments' })
          .click()
        await expect(financeCoverage).toBeVisible()
        await expect(designCoverage).toHaveCount(0)

        reads.set(groupAssignmentPath, null)
        await drawer.getByRole('button', { name: /close asset/i }).click()
        await page.getByRole('button', { name: 'Refresh', exact: true }).click()
        await expect(
          page.getByText(/last ones known are shown for reference only/),
        ).toBeVisible()
        await expect(
          page.getByRole('link', { name: 'Add a managed app' }),
        ).toHaveAttribute(
          'href',
          '/library/configuration/new?type=com.apple.configuration.app.managed',
        )
        await openGroupAssignment(page)
        await expect(save).toBeDisabled()
        await expect(
          coverage.getByText(/current saved group assignments/),
        ).toBeVisible()
        await expect(designCoverage).toHaveCount(0)
        await expect(financeCoverage).toHaveCount(0)

        reads.set(configurationRead, null)
        reads.set(groupAssignmentPath, assignments)
        await drawer.getByRole('button', { name: /close asset/i }).click()
        await page
          .getByRole('button', { name: 'Try again', exact: true })
          .click()
        await expect(
          page.getByText(/last ones known are shown for reference only/),
        ).toHaveCount(0)
        await openGroupAssignment(page)
        await expect(
          coverage.getByRole('button', { name: 'Try again' }),
        ).toBeVisible()
        await expect(empty).toHaveCount(0)
        assert.deepEqual(configurationWrites, [])
      },
      reads,
      new Map([
        [
          `PUT ${groupAssignmentPath}`,
          (body) => {
            writes.push(body)
            if (!accept) return { status: 503 }
            assignments.items[0].groups = body.groupIds.map((id) =>
              savedGroup(id, body.installMode),
            )
            return { status: 204 }
          },
        ],
      ]),
    )
  },
)

test(
  'Library Apps group assignment keeps licence and install evidence visible without configuration permission',
  { timeout: 60_000 },
  async () => {
    const { reads } = groupAssignmentFixture()
    await withSoftwareFixture(
      { theme: 'light' },
      async (page) => {
        const configurationRequests = []
        page.on('request', (request) => {
          if (new URL(request.url()).pathname === configurationPath)
            configurationRequests.push(request.method())
        })
        await openGroupAssignment(page)
        const drawer = page.getByRole('dialog')
        await expect(
          drawer.getByRole('button', { name: 'Save assignment' }),
        ).toBeDisabled()
        await expect(
          drawer.getByText(
            /Licence assignment recorded.*Install failed on the device/,
          ),
        ).toBeVisible()
        await expect(
          drawer.getByRole('region', { name: coverageName }),
        ).toHaveCount(0)
        assert.deepEqual(configurationRequests, [])
      },
      reads,
    )
  },
)

const configurationChoices = 'Managed app configuration and credentials'
const authorisedAssignmentRead = `${groupAssignmentPath}?includeConfiguration=true`

test(
  'Library Apps assignment choices preserve, select and clear only references',
  { timeout: 60_000 },
  async () => {
    const {
      assetKey,
      design,
      finance,
      reads,
      assignments,
      savedGroup,
      configurationRead,
      configuredTargets,
      assignedDesign,
    } = groupAssignmentFixture()
    const bundleIdentifier = 'com.example.configured'
    const installId = '00000000-0000-4000-8000-000000000101'
    const financeInstallId = '00000000-0000-4000-8000-000000000102'
    const declarationId = '00000000-0000-4000-8000-000000000103'
    const nextRevisionId = '00000000-0000-4000-8000-000000000104'
    const retiredId = '00000000-0000-4000-8000-000000000105'
    const savedReference = {
      kind: 'certificate',
      identifier: 'retired anchor',
      declarationId: retiredId,
    }
    const anchor = {
      kind: 'declaration',
      id: declarationId,
      identifier: 'com.example.anchor',
      name: 'Trust anchor',
      class: 'asset',
      type: 'com.apple.asset.credential.certificate',
      payloadTypes: [],
      revisionId,
      revisionCount: 1,
      updatedAt: configuredAt,
      targets: {
        total: 1,
        ok: 0,
        warn: 1,
        fail: 0,
        withdrawing: 0,
        unactivated: 0,
      },
      layerAssignments: null,
      worst: 'WARN',
    }
    const list = {
      configurations: [
        { bundleIdentifier, revision: 2, createdAt: configuredAt },
      ],
    }
    const selected = (revision, assigned) => ({
      bundleIdentifier,
      revision,
      assigned,
    })
    const designConfiguration = () => ({
      ...selected(list.configurations[0].revision, true),
      assignmentId: assignedDesign.id,
    })
    const saved = structuredClone(assignments)
    function publish() {
      const groups = assignments.items[0].groups
      saved.items[0].groups = groups
        .map(
          (group) =>
            saved.items[0].groups.find(
              ({ groupId }) => groupId === group.groupId,
            ) ?? {
              ...group,
              assignmentId: financeInstallId,
              credentialRefs: [],
            },
        )
        .map((group, index) => ({ ...group, ...groups[index] }))
    }
    Object.assign(saved.items[0].groups[0], {
      assignmentId: installId,
      configuration: designConfiguration(),
      credentialRefs: [savedReference],
    })
    reads.set(authorisedAssignmentRead, saved)
    reads.set(configurationPath, list)
    reads.set(configurationRead, {
      items: [assignedDesign, configuredTargets.items[2]],
    })
    reads.set('/api/v1/mdm/builder/library', {
      status: 'complete',
      readAt: configuredAt,
      items: [anchor],
    })
    const writes = []
    await withSoftwareFixture(
      { theme: 'light', edit: '1', entry: '/library/signed-packages' },
      async (page) => {
        await page
          .getByRole('link', { name: 'Browse managed apps and licences' })
          .click()
        await openGroupAssignment(page)
        const drawer = page.getByRole('dialog')
        const open = drawer.getByRole('button', { name: configurationChoices })
        await expect(
          open,
          'The group assignment must offer managed configuration and credentials',
        ).toBeVisible()
        await drawer
          .getByLabel('Install mode for selected groups')
          .selectOption('optional')
        await drawer.getByRole('button', { name: 'Save install mode' }).click()
        await expect.poll(() => writes.length).toBe(1)
        assert.deepEqual(writes[0], {
          ...assetKey,
          groupIds: [design.id],
          installMode: 'optional',
        })
        await expect(
          drawer.getByLabel('Install mode for selected groups'),
        ).toBeEnabled()

        await drawer.getByRole('checkbox', { name: finance.name }).check()
        await open.click()
        const group = drawer.getByLabel('Configuration group')
        const choice = drawer.getByLabel('Library configuration')
        const save = drawer.getByRole('button', {
          name: 'Save assignment',
          exact: true,
        })
        await expect(
          drawer.getByText(
            'retired anchor (Certificate) - unavailable reference',
          ),
        ).toBeVisible()
        await group.selectOption(finance.id)
        const edit = async (revision) => {
          await expect(
            choice.getByRole('option', { name: `Assign revision ${revision}` }),
          ).toHaveCount(1)
          await choice.selectOption('assign')
          await drawer.getByLabel('Credential type').selectOption('certificate')
          await drawer
            .getByLabel('App credential identifier')
            .fill('trust anchor')
          await expect(
            drawer.getByLabel('Credential asset').locator('option'),
          ).toHaveCount(2)
          await drawer
            .getByLabel('Credential asset')
            .selectOption(declarationId)
          await drawer.getByRole('button', { name: 'Add reference' }).click()
        }
        await edit(2)
        await save.click()
        await expect(
          drawer.getByText(/review the latest choices before saving again/i),
        ).toBeVisible()
        assert.deepEqual(writes[1], {
          ...assetKey,
          groupIds: [design.id, finance.id],
          installMode: 'optional',
          groupConfigurations: [
            {
              groupId: finance.id,
              configuration: selected(2, true),
              credentialRefs: [
                {
                  kind: 'certificate',
                  identifier: 'trust anchor',
                  declarationId,
                  revisionId,
                },
              ],
            },
          ],
        })
        await expect(choice).toHaveValue('keep')
        assert.equal(writes.length, 2)
        await edit(3)
        await save.click()
        await expect.poll(() => writes.length).toBe(3)
        assert.deepEqual(writes[2], {
          ...assetKey,
          groupIds: [design.id, finance.id],
          installMode: 'optional',
          groupConfigurations: [
            {
              groupId: finance.id,
              configuration: selected(3, true),
              credentialRefs: [
                {
                  kind: 'certificate',
                  identifier: 'trust anchor',
                  declarationId,
                  revisionId: nextRevisionId,
                },
              ],
            },
          ],
        })

        await expect(open).toBeVisible()
        await open.click()
        await group.selectOption(design.id)
        await choice.selectOption('clear')
        await drawer
          .getByRole('button', { name: 'Remove reference retired anchor' })
          .click()
        await drawer
          .getByRole('button', { name: 'Save configuration choices' })
          .click()
        await expect.poll(() => writes.length).toBe(4)
        assert.deepEqual(writes[3], {
          ...assetKey,
          groupIds: [design.id, finance.id],
          installMode: 'optional',
          groupConfigurations: [
            {
              groupId: design.id,
              assignmentId: installId,
              configuration: {
                ...selected(3, false),
                assignmentId: assignedDesign.id,
              },
              credentialRefs: [],
            },
          ],
        })
      },
      reads,
      new Map([
        [
          `PUT ${groupAssignmentPath}`,
          (body) => {
            writes.push(body)
            if (writes.length === 2) {
              list.configurations[0].revision = 3
              anchor.revisionId = nextRevisionId
              saved.items[0].groups[0].configuration = designConfiguration()
              return { status: 409 }
            }
            assignments.items[0].groups = body.groupIds.map((id) =>
              savedGroup(id, body.installMode),
            )
            publish()
            if (writes.length === 3) {
              const edit = body.groupConfigurations[0]
              Object.assign(saved.items[0].groups[1], {
                credentialRefs: edit.credentialRefs,
                configuration: {
                  ...edit.configuration,
                  assignmentId: finance.id,
                },
              })
              reads.set(configurationRead, { items: configuredTargets.items })
            }
            return { status: 204 }
          },
        ],
      ]),
    )
  },
)

test(
  'Library Apps assignment choices do not opt a read-only role into references',
  { timeout: 60_000 },
  async () => {
    const { reads } = groupAssignmentFixture()
    await withSoftwareFixture(
      { theme: 'light' },
      async (page) => {
        const requests = []
        page.on('request', (request) => {
          const url = new URL(request.url())
          if (
            url.pathname.startsWith(configurationPath) ||
            url.searchParams.has('includeConfiguration') ||
            url.pathname === '/api/v1/mdm/builder/library'
          )
            requests.push(url.pathname + url.search)
        })
        await openGroupAssignment(page)
        const drawer = page.getByRole('dialog')
        await expect(
          drawer.getByRole('button', { name: configurationChoices }),
        ).toHaveCount(0)
        await expect(
          drawer.getByText(
            /Licence assignment recorded.*Install failed on the device/,
          ),
        ).toBeVisible()
        assert.deepEqual(requests, [])
      },
      reads,
    )
  },
)

function testInBothThemes(name, options, run) {
  for (const theme of ['light', 'dark']) {
    test(`${name} (${theme})`, options, () => run(theme))
  }
}

testInBothThemes(
  'a retained bundle report is not delivery evidence for the replacement app',
  { timeout: 60_000 },
  (theme) =>
    withSoftwareFixture({ theme }, async (page) => {
      await page
        .getByRole('row')
        .filter({ hasText: newApp.displayName })
        .getByRole('link', { name: /evidence|report/i })
        .click()
      const drawer = page.getByRole('dialog')
      await expect(drawer.getByRole('combobox')).toHaveValue('')
      await expect(
        drawer.getByText(previousBundle, { exact: false }),
      ).toHaveCount(0)
      await drawer.getByRole('combobox').selectOption(enrolmentId)
      const observation = drawer
        .getByRole('listitem')
        .filter({ hasText: previousBundle })
      await expect(observation).toContainText(
        'managed. Observed version 2.3 (build 45)',
      )
      await expect(observation).toContainText('Update state: failed')
      await expect(observation.locator('time')).toHaveAttribute(
        'datetime',
        new Date(observedAt).toISOString(),
      )
      // Validate the fixture reached the real report path before comparing attribution.
      const heading = await drawer.getByRole('heading').textContent()
      assert.ok(
        !heading.includes(newApp.displayName),
        'an unlinked revision must not attribute the old observation to the replacement app',
      )
      await expect(drawer).toHaveAccessibleName(/report history/i)
      await expect(drawer).toContainText(
        'not evidence of delivery for the current app',
      )
      await expect(drawer).toContainText('Intended version: unavailable.')
      await expect(drawer).toContainText(
        'Enrolment device: iPhone · OS 26.1 · serial SERIAL-MDM-READ',
      )
      await drawer
        .getByRole('link', { name: 'View managed app facts on this enrolment' })
        .click()
      await expect(
        page.getByRole('region', {
          name: 'Managed application list',
          exact: true,
        }),
      ).toContainText(previousBundle)
      await page.getByRole('link', { name: 'Software', exact: true }).click()
      await expect(
        page.getByText(
          'No acknowledged installed-application report is available.',
        ),
      ).toBeVisible()
      await page.getByRole('link', { name: 'Browse Apps catalogue' }).click()
      await expect(
        page.getByRole('heading', { name: 'Apps', exact: true }),
      ).toBeVisible()
    }),
)

testInBothThemes(
  'device Homebrew inventory opens the exact tapped package for a reader',
  { timeout: 60_000 },
  (theme) =>
    withSoftwareFixture(
      { theme, entry: `/devices/${deviceId}?tab=software` },
      async (page) => {
        const inventory = page.getByRole('table', {
          name: 'Homebrew inventory',
        })
        await expect(
          inventory.getByText('fixture/example/shared', { exact: true }),
        ).toBeVisible()
        await inventory
          .getByRole('link', { name: packageIdentity, exact: true })
          .click()
        await expect(
          page.getByRole('heading', { name: packageIdentity, exact: true }),
        ).toBeVisible()
        const mac = page.getByRole('link', { name: 'Fixture Mac' })
        await expect(page.getByRole('row').filter({ has: mac })).toContainText(
          '1.2',
        )
        await expect(mac).toHaveAttribute(
          'href',
          `/devices/${deviceId}?${new URLSearchParams({
            tab: 'software',
            returnTo: '/software/packages/formula~fixture%2Fother%2Fshared',
          })}`,
        )
        await mac.click()
        await expect(
          inventory.getByRole('link', { name: packageIdentity }),
        ).toBeVisible()
      },
    ),
)

testInBothThemes(
  'Mac Software opens the signed catalogue without guessing a revision',
  { timeout: 60_000 },
  (theme) =>
    withSoftwareFixture(
      {
        theme,
        entry: `/devices/enrolments/${macEnrolmentId}?tab=software`,
      },
      async (page) => {
        await expect(
          page.getByRole('heading', {
            name: 'Installed applications unavailable',
          }),
        ).toBeVisible()
        await expect(
          page.getByText(
            'MDM installed application inventory is not available for this enrolment.',
          ),
        ).toBeVisible()
        const historyLink = page.getByRole('link', {
          name: 'View package delivery history on this Mac',
        })
        const historyHref = await historyLink.getAttribute('href')
        await historyLink.click()
        await expect(
          page.getByRole('heading', {
            name: 'Signed package delivery',
            exact: true,
          }),
        ).toBeVisible()
        assert.equal(
          historyHref,
          `/devices/enrolments/${macEnrolmentId}?tab=configuration&section=packages`,
        )
        await expect(
          page.getByText('No packages delivered to this Mac.'),
        ).toBeVisible()
        await page.getByRole('link', { name: 'Software', exact: true }).click()
        const catalogue = page.getByRole('link', {
          name: 'Browse Signed packages',
        })
        await expect(catalogue).toHaveAttribute(
          'href',
          '/library/signed-packages',
        )
        await catalogue.click()
        await expect(
          page.getByRole('heading', { name: 'Signed packages' }),
        ).toBeVisible()
        await expect(page.getByText('No catalogue items yet')).toBeVisible()
      },
    ),
)

test(
  'signed package release history does not show a previous read during refresh',
  { timeout: 60_000 },
  async () => {
    const itemPath = `/api/v1/mdm/package-catalogue/items/${signedItem.item.id}`
    const observed = {
      id: '11111111-2222-4333-8444-555555555551',
      sourceHost: 'metadata.example.test',
      trigger: 'scheduled',
      checkedAt: '2026-12-01T09:00:00Z',
      status: 'observed',
      version: '9.8.7',
      reason: null,
      revisionId: null,
    }
    const unchanged = {
      ...observed,
      id: '11111111-2222-4333-8444-555555555552',
      trigger: 'manual',
      checkedAt: '2026-12-01T10:00:00Z',
    }
    const failed = {
      ...observed,
      id: '11111111-2222-4333-8444-555555555553',
      checkedAt: '2026-12-01T11:00:00Z',
      status: 'failed',
      version: null,
      reason: 'source-unavailable',
    }
    const overrides = new Map([
      ['/api/v1/mdm/package-catalogue', signedCatalogue],
      [itemPath, signedItem],
      [`${itemPath}/assignments`, { items: [], truncated: false }],
      [`${itemPath}/assignment-status`, signedStatus],
    ])
    await withSoftwareFixture(
      { theme: 'light' },
      async (page) => {
        let checks = []
        let held = null
        const historyURL = new URL(`${itemPath}/release-source`, page.url())
        await page.route(historyURL.href, async (route) => {
          if (held !== null) {
            await held.promise
            return route.fulfill({ status: 503 })
          }
          return route.fulfill({ json: { customHost: null, checks } })
        })
        const link = page.getByRole('link', {
          name: 'Browse signed Mac packages',
        })
        await expect(link).toHaveAttribute('href', '/library/signed-packages')
        await link.click()
        const item = page.getByRole('link', {
          name: signedItem.item.displayName,
          exact: true,
        })
        await item.click()
        const history = page
          .getByRole('heading', { name: 'Release check history' })
          .locator('xpath=..')
        await expect(
          history.getByText('No release checks have been recorded.'),
        ).toBeVisible()

        const refresh = page.getByRole('button', {
          name: 'Refresh',
          exact: true,
        })
        checks = [failed, unchanged, observed]
        await refresh.click()
        await expect(history.getByText(/9\.8\.7/u)).toHaveCount(2)

        held = Promise.withResolvers()
        try {
          await refresh.click()
          await expect(
            history.getByText(/9\.8\.7/u),
            'refresh must retire the previous release history',
          ).toHaveCount(0)
          await expect(
            history.getByText('Loading release checks…'),
          ).toBeVisible()
        } finally {
          held.resolve()
        }
        await expect(
          history.getByText('Release source and history could not be read.'),
        ).toBeVisible()
        await expect(history.getByText(/9\.8\.7/u)).toHaveCount(0)

        held = null
        checks = [failed]
        const retry = history.getByRole('button', {
          name: 'Retry release history',
        })
        await retry.click()
        const table = history.getByRole('table', {
          name: 'Recent release checks',
        })
        await expect(
          table.getByRole('row', { name: /Latest recorded check/u }),
        ).toContainText('Source did not return a usable release')
        await expect(table.getByText(/9\.8\.7/u)).toHaveCount(0)

        checks = [failed, unchanged, observed]
        await refresh.click()
        await expect(
          table.getByRole('row').filter({ hasText: 'Manual' }),
        ).toContainText('9.8.7 (unchanged)')
        await expect(table.getByText('Installer not verified')).toHaveCount(2)
        await expect(
          page.getByText('Active catalogue version: 1.2.3 (revision 1)', {
            exact: true,
          }),
        ).toBeVisible()
      },
      overrides,
    )
  },
)

testInBothThemes(
  'signed package results open only the exact attempt on the assigned Mac',
  { timeout: 60_000 },
  (theme) => {
    const itemPath = `/api/v1/mdm/package-catalogue/items/${signedItem.item.id}`
    const target = {
      ...signedStatus.targets[0],
      enrolmentId: macEnrolmentId,
    }
    const attemptDelivery = target.latestAttempt.delivery
    const delivery = {
      ...attemptDelivery,
      verification: {
        ...attemptDelivery.verification,
        observedVersion: '1.1.0',
        observedAt: '2026-11-28T12:30:00Z',
      },
    }
    const separateAttempt = {
      ...delivery,
      id: '77777777-7777-4777-8777-777777777777',
      expectedVersion: '9.9.9',
      verification: {
        ...delivery.verification,
        state: 'not-verified',
        at: delivery.verification.deadline,
        attempts: 3,
        observedVersion: null,
      },
    }
    const historyPath = `/api/v1/mdm/enrolments/${macEnrolmentId}/applications`
    const overrides = new Map([
      ['/api/v1/mdm/package-catalogue', signedCatalogue],
      [itemPath, signedItem],
      [`${itemPath}/assignments`, { items: [], truncated: false }],
      [
        `${itemPath}/assignment-status`,
        { ...signedStatus, itemId: signedItem.item.id, targets: [target] },
      ],
      [
        historyPath,
        {
          enrolmentId: macEnrolmentId,
          items: [delivery, separateAttempt],
          truncated: false,
        },
      ],
    ])
    return withSoftwareFixture(
      {
        theme,
        entry: `/library/signed-packages?search=${encodeURIComponent(signedItem.item.displayName)}`,
      },
      async (page) => {
        const search = page.getByLabel('Search catalogue items')
        await search.fill('missing fixture')
        await expect(
          page.getByText('No catalogue items match these filters'),
        ).toBeVisible()
        await expect(
          page.getByRole('link', { name: 'Search installed formulae' }),
        ).toHaveAttribute('href', '/software?search=missing+fixture')
        await search.fill(signedItem.item.displayName)
        await page
          .getByRole('link', {
            name: signedItem.item.displayName,
            exact: true,
          })
          .click()
        const result = page.getByRole('row').filter({ hasText: macEnrolmentId })
        await expect(result).toContainText(target.desired.targetVersion)
        const attempt = result.getByRole('link', {
          name: 'View this delivery on the Mac',
        })
        const attemptHref = await attempt.getAttribute('href')
        await attempt.click()
        const history = page.getByRole('table', { name: 'Package deliveries' })
        await expect(history).toContainText(delivery.bundleIdentifier)
        const address = new URL(attemptHref, origin)
        assert.equal(address.pathname, `/devices/enrolments/${macEnrolmentId}`)
        const returnTo = `/library/signed-packages?${new URLSearchParams({
          search: signedItem.item.displayName,
          item: signedItem.item.id,
        })}`
        assert.deepEqual(Object.fromEntries(address.searchParams), {
          tab: 'configuration',
          section: 'packages',
          returnTo,
          packageDelivery: delivery.id,
        })
        await expect(
          page.getByRole('link', { name: 'Back to results', exact: true }),
        ).toHaveAttribute('href', returnTo)
        await expect(history).toContainText(delivery.expectedVersion)
        await expect(history).toContainText(
          `inventory reported version ${delivery.verification.observedVersion}`,
        )
        await expect(history).not.toContainText(separateAttempt.expectedVersion)
        await expect(history).not.toContainText('Spotlight')
        overrides.set(historyPath, {
          enrolmentId: macEnrolmentId,
          items: [separateAttempt],
          truncated: true,
        })
        await page
          .getByRole('button', { name: 'Refresh package deliveries' })
          .click()
        await expect(
          page.getByText(/This delivery is not in the returned history/u),
        ).toBeVisible()
        await expect(
          page.getByText(separateAttempt.expectedVersion, { exact: true }),
        ).toHaveCount(0)
        await page
          .getByRole('button', { name: 'Show all recorded deliveries' })
          .click()
        await expect(history).toContainText(separateAttempt.expectedVersion)
        await expect(history).toContainText(
          'Not verified after acknowledgement',
        )
        await expect(history).toContainText('mdutil -s /System/Volumes/Data')

        // A copied link from before the Configuration subsections still opens
        // the exact attempt and can show the whole history on the same tab.
        overrides.set(historyPath, {
          enrolmentId: macEnrolmentId,
          items: [delivery, separateAttempt],
          truncated: false,
        })
        const legacy = new URL(page.url())
        legacy.searchParams.set(
          'entry',
          `/devices/enrolments/${macEnrolmentId}?tab=configuration&packageDelivery=${separateAttempt.id}`,
        )
        await page.goto(legacy.href)
        await expect(history).toContainText(separateAttempt.expectedVersion)
        await expect(history).not.toContainText(delivery.expectedVersion)
        await page
          .getByRole('button', { name: 'Show all recorded deliveries' })
          .click()
        await expect(history).toContainText(delivery.expectedVersion)
      },
      overrides,
    )
  },
)

testInBothThemes(
  'an unavailable signed catalogue still offers a search in other sources',
  { timeout: 60_000 },
  (theme) =>
    withSoftwareFixture(
      { theme, entry: '/library/signed-packages?search=fixture' },
      async (page) => {
        await expect(
          page.getByRole('button', { name: 'Retry the package catalogue' }),
        ).toBeVisible()
        await expect(
          page.getByRole('link', { name: 'Search installed formulae' }),
        ).toHaveAttribute('href', '/software?search=fixture')
        await expect(
          page.getByRole('link', {
            name: 'Find installed applications by device',
          }),
        ).toHaveAttribute('href', '/devices')
        await expect(page.getByText('No catalogue items yet')).toHaveCount(0)
      },
      new Map([['/api/v1/mdm/package-catalogue', null]]),
    ),
)

testInBothThemes(
  'bundle search keeps the managed report reachable only through a qualified store asset',
  { timeout: 60000 },
  async (theme) => {
    const catalogue = structuredClone(partialCatalogue)
    const app = { ...newApp, source: 'app-store', appStoreId: '123456' }
    catalogue.iosApps = [app]
    const [asset, book] = catalogue.libraries[0].asset.snapshot.rows
    Object.assign(asset, {
      adamId: app.appStoreId,
      bundleIdentifier: 'com.example.mobile',
    })
    Object.assign(book, {
      adamId: app.appStoreId,
      bundleIdentifier: 'com.example.unrelated',
    })
    await withSoftwareFixture(
      { theme },
      async (page) => {
        const search = page.getByLabel('Search assets')
        await search.fill(book.bundleIdentifier)
        await expect(
          page.getByText('No iPhone or iPad app matches the search.'),
        ).toBeVisible()
        await search.fill(asset.bundleIdentifier)
        await expect(
          page.getByText(asset.bundleIdentifier, { exact: true }),
        ).toBeVisible()
        const row = page.getByRole('row').filter({ hasText: app.displayName })
        await expect(row).toBeVisible()
        await row.getByRole('link', { name: /report history/i }).click()
        await expect(
          page.getByRole('dialog').getByRole('combobox'),
        ).toBeVisible()
      },
      new Map([['/api/v1/mdm/apps-catalogue', catalogue]]),
    )
  },
)

test(
  'assign a store app from the device Software tab and return to its outcome',
  { timeout: 60_000 },
  async () => {
    const catalogue = structuredClone(partialCatalogue)
    const { unitId, asset } = catalogue.libraries[0]
    const row = asset.snapshot.rows[0]
    Object.assign(row, {
      adamId: '123456',
      revocable: true,
      bundleIdentifier: 'app.example.assigned',
    })
    const deviceRead = { asOf: configuredAt, installs: [] }
    const devicesPath = '/api/v1/mdm/apps-catalogue/assignments/devices'
    const reads = new Map([
      ['/api/v1/mdm/apps-catalogue', catalogue],
      ['/api/v1/mdm/apps-catalogue/installs', deviceRead],
      [
        devicesPath,
        {
          asOf: configuredAt,
          devices: [],
          nextAfter: null,
          installedApps: { devices: 0, alwaysOn: 0 },
        },
      ],
    ])
    const devices = reads.get(devicesPath)
    await withSoftwareFixture(
      {
        theme: 'light',
        edit: '1',
        entry: `/devices/enrolments/${macEnrolmentId}?tab=software`,
      },
      async (page) => {
        await page
          .getByRole('link', { name: 'Assign an app to this device' })
          .click()
        await page
          .getByRole('button', {
            name: /view details for asset 123456, pricing STDQ/i,
          })
          .click()
        const dialog = page.getByRole('dialog')
        await dialog
          .getByRole('button', { name: 'Assign to this device' })
          .click()
        await expect(dialog.getByText(/assignment saved/i)).toBeVisible()
        const withdraw = dialog.getByRole('button', {
          name: 'Withdraw direct assignment',
        })
        const failure = dialog.getByText(
          /saved assignment options could not be read/i,
        )
        await expect(failure).toBeVisible()
        await expect(withdraw).toBeDisabled()
        reads.set(devicesPath, devices)
        await failure.getByRole('button', { name: 'Refresh' }).click()
        await expect(withdraw).toBeEnabled()
        await dialog.getByRole('link', { name: 'selected device' }).click()
        const outcome = page
          .getByRole('row')
          .filter({ hasText: row.bundleIdentifier })
        await expect(outcome).toContainText('Install queued')
        deviceRead.installs[0].state = 'installed'
        devices.installedApps = { devices: 1, alwaysOn: 1 }
        await page.reload()
        await expect(outcome).toContainText('Installed and managed')
        await page
          .getByRole('link', { name: 'Assign an app to this device' })
          .click()
        await page
          .getByRole('button', {
            name: /view details for asset 123456, pricing STDQ/i,
          })
          .click()
        const updates = dialog
          .getByRole('region', { name: 'Direct device assignment' })
          .getByRole('combobox')
        await updates.selectOption('always-off')
        await dialog
          .getByRole('button', { name: 'Assign to this device' })
          .click()
        await page
          .getByRole('button', { name: 'Save and change installed apps' })
          .click()
        await expect(dialog.getByText(/assignment saved/i)).toBeVisible()
        await expect(updates).toHaveValue('always-off')
        await withdraw.click()
        await expect(
          dialog.getByText('Direct assignment withdrawn.'),
        ).toBeVisible()
        await expect(updates).toBeEnabled()
        await expect(withdraw).toBeDisabled()
      },
      reads,
      new Map([
        [
          'PUT /api/v1/mdm/apps-catalogue/assignments',
          (body) => {
            if (devices.devices.length > 0) {
              const changing =
                devices.devices[0].automaticUpdates === 'always-on'
              assert.deepEqual(body, {
                unitId,
                adamId: row.adamId,
                pricingParam: row.pricingParam,
                enrolmentId: macEnrolmentId,
                assigned: changing,
                ...(changing ? { automaticUpdates: 'always-off' } : {}),
              })
              if (changing) devices.devices[0].automaticUpdates = 'always-off'
              else devices.devices = []
              return { status: 204 }
            }
            assert.deepEqual(body, {
              unitId,
              adamId: row.adamId,
              pricingParam: row.pricingParam,
              enrolmentId: macEnrolmentId,
              assigned: true,
            })
            reads.set(devicesPath, null)
            devices.devices.push({
              enrolmentId: macEnrolmentId,
              licence: 'unrecorded',
              licenceAt: null,
              request: null,
              install: null,
              removeOnUnassign: false,
              removeOnUnenrol: false,
              automaticUpdates: 'always-on',
            })
            deviceRead.installs.push({
              unitId,
              adamId: row.adamId,
              pricingParam: row.pricingParam,
              installMode: 'Required',
              state: 'install-queued',
              reason: null,
              bundleIdentifier: row.bundleIdentifier,
              at: configuredAt,
            })
            return { status: 204 }
          },
        ],
      ]),
    )
  },
)

test(
  'direct app removal sends only the reviewed device and confirmation after consent',
  { timeout: 60_000 },
  async () => {
    const catalogue = structuredClone(partialCatalogue)
    const { unitId, asset } = catalogue.libraries[0]
    const row = asset.snapshot.rows[0]
    Object.assign(row, {
      adamId: '123456',
      revocable: true,
      bundleIdentifier: 'app.example.assigned',
    })
    const target = {
      unitId,
      adamId: row.adamId,
      pricingParam: row.pricingParam,
      enrolmentId: macEnrolmentId,
      assigned: false,
    }
    const writes = []
    const confirmation = 'a'.repeat(64)
    const path = '/api/v1/mdm/apps-catalogue'
    await withSoftwareFixture(
      {
        theme: 'light',
        remove: '1',
        entry: `/library/apps?assignDevice=${macEnrolmentId}`,
      },
      async (page) => {
        await page
          .getByRole('button', {
            name: /view details for asset 123456, pricing STDQ/i,
          })
          .click()
        await page
          .getByRole('button', { name: 'Review withdrawal and uninstall' })
          .click()
        const review = page.getByRole('dialog', {
          name: `Withdraw and uninstall ${row.bundleIdentifier}?`,
        })
        await expect(review).toContainText(macEnrolmentId)
        assert.deepEqual(writes, [{ ...target, previewRemoval: true }])
        await review
          .getByRole('button', { name: 'Withdraw and request uninstall' })
          .click()
        await expect(
          page.getByRole('link', { name: 'View managed app removal results' }),
        ).toHaveAttribute('href', `/library/apps?removal=${reportId}`)
        assert.deepEqual(writes, [
          { ...target, previewRemoval: true },
          { ...target, confirmation },
        ])
      },
      new Map([
        [path, catalogue],
        [
          `${path}/assignments/devices`,
          {
            asOf: configuredAt,
            devices: [
              {
                enrolmentId: macEnrolmentId,
                licence: 'unrecorded',
                licenceAt: null,
                request: null,
                install: null,
                removeOnUnassign: true,
                removeOnUnenrol: false,
                automaticUpdates: 'always-on',
              },
            ],
            nextAfter: null,
            installedApps: { devices: 1, alwaysOn: 1 },
          },
        ],
      ]),
      new Map([
        [
          `PUT ${path}/assignments`,
          (body) => {
            writes.push(body)
            if (body.previewRemoval)
              return {
                status: 200,
                json: {
                  enrolmentId: macEnrolmentId,
                  bundleIdentifier: row.bundleIdentifier,
                  confirmation,
                },
              }
            return {
              status: 202,
              json: { requestId: reportId, checksQueued: 1, skipped: 0 },
            }
          },
        ],
      ]),
    )
  },
)

testInBothThemes(
  'Apps and Books distinguishes an empty page from a failed observation and carries a missed search to signed packages',
  { timeout: 60000 },
  async (theme) => {
    const catalogue = structuredClone(partialCatalogue)
    const { asset } = catalogue.libraries[0]
    asset.snapshot.rows = []
    asset.snapshot.source.size = 0
    await withSoftwareFixture(
      { theme },
      async (page) => {
        const empty = page.getByText('The recorded page reported no assets.')
        await expect(empty).toBeVisible()
        asset.coverage = 'missing'
        asset.snapshot = null
        asset.latestAttempt = { outcome: 'unavailable', at: configuredAt }
        await page.reload()
        await expect(
          page.getByText('Latest refresh unavailable', { exact: true }),
        ).toBeVisible()
        await expect(
          page.getByText(/No asset observation is recorded/),
        ).toBeVisible()
        await expect(empty).toHaveCount(0)
        await page.getByLabel('Search assets').fill('missing fixture')
        await page
          .getByRole('link', { name: 'Search signed Mac packages' })
          .click()
        await expect(page.getByLabel('Search catalogue items')).toHaveValue(
          'missing fixture',
        )
      },
      new Map([['/api/v1/mdm/apps-catalogue', catalogue]]),
    )
  },
)

test(
  'a signed package editor saves, reopens and clears its App Auto-Patch label',
  { timeout: 60_000 },
  async () => {
    const detail = structuredClone(signedItem)
    detail.item.deliveryRoute = 'patcher'
    detail.item.patcherLabel = null
    const itemPath = `/api/v1/mdm/package-catalogue/items/${detail.item.id}`
    const writes = []
    await withSoftwareFixture(
      { theme: 'light', edit: '1', entry: '/library/signed-packages' },
      async (page) => {
        const openItem = () =>
          page
            .getByRole('link', { name: detail.item.displayName, exact: true })
            .click()
        const openLabel = () =>
          page
            .getByRole('button', { name: 'Edit App Auto-Patch label' })
            .click()
        const dialog = page.getByRole('dialog', {
          name: 'Edit App Auto-Patch label',
        })
        const label = dialog.getByRole('textbox', {
          name: 'App Auto-Patch label',
        })
        const save = dialog.getByRole('button', { name: 'Save label' })

        await openItem()
        await expect(page.getByText('App Auto-Patch label: None')).toBeVisible()
        await openLabel()
        await label.fill('example-fixture')
        await save.click()
        await expect(dialog).toBeHidden()
        await expect(
          page.getByText('App Auto-Patch label: example-fixture'),
        ).toBeVisible()
        await page.reload()
        await openItem()
        await openLabel()
        await expect(label).toHaveValue('example-fixture')
        await expect(save).toBeDisabled()
        await label.fill('taken-fixture')
        await save.click()
        await expect(dialog.getByRole('alert')).toContainText(
          'Another item uses this App Auto-Patch label',
        )
        await expect(label).toHaveValue('taken-fixture')
        await expect(
          page.getByText('App Auto-Patch label: example-fixture'),
        ).toHaveCount(1)
        await label.fill('held-fixture')
        await save.click()
        await expect(dialog.getByRole('alert')).toContainText(
          'reserved, active or stopping App Auto-Patch claim',
        )
        await label.fill('')
        await save.click()
        await expect(dialog).toBeHidden()
        await expect(page.getByText('App Auto-Patch label: None')).toBeVisible()
        assert.deepEqual(writes, [
          { patcherLabel: 'example-fixture' },
          { patcherLabel: 'taken-fixture' },
          { patcherLabel: 'held-fixture' },
          { patcherLabel: null },
        ])
      },
      new Map([
        [
          '/api/v1/mdm/package-catalogue',
          { ...signedCatalogue, items: [detail.item] },
        ],
        [itemPath, detail],
        [`${itemPath}/assignments`, { items: [], truncated: false }],
        [`${itemPath}/assignment-status`, signedStatus],
      ]),
      new Map([
        [
          `POST ${itemPath}/patcher-label`,
          (body) => {
            writes.push(body)
            if (body.patcherLabel === 'taken-fixture') {
              return { status: 409, json: { error: 'conflict' } }
            }
            if (body.patcherLabel === 'held-fixture') {
              return { status: 409, json: { error: 'delivery-route-held' } }
            }
            detail.item.patcherLabel = body.patcherLabel
            return { status: 200, json: detail.item }
          },
        ],
      ]),
    )
  },
)

test(
  'the signed catalogue shows its App Auto-Patch label to a reader without an editor action',
  { timeout: 60_000 },
  async () => {
    const detail = structuredClone(signedItem)
    detail.item.deliveryRoute = 'patcher'
    detail.item.patcherLabel = 'example-fixture'
    const itemPath = `/api/v1/mdm/package-catalogue/items/${detail.item.id}`
    await withSoftwareFixture(
      { theme: 'light', entry: '/library/signed-packages' },
      async (page) => {
        await page
          .getByRole('link', { name: detail.item.displayName, exact: true })
          .click()
        await expect(
          page.getByText('App Auto-Patch label: example-fixture'),
        ).toBeVisible()
        await expect(
          page.getByRole('button', { name: 'Edit App Auto-Patch label' }),
        ).toHaveCount(0)
      },
      new Map([
        [
          '/api/v1/mdm/package-catalogue',
          { ...signedCatalogue, items: [detail.item] },
        ],
        [itemPath, detail],
        [`${itemPath}/assignments`, { items: [], truncated: false }],
        [`${itemPath}/assignment-status`, signedStatus],
      ]),
    )
  },
)

test(
  'package availability dates the Homebrew list and distinguishes missing evidence from a failed read',
  { timeout: 60_000 },
  async () => {
    const path = '/api/v1/catalogue/availability/package'
    const sourceAsOf = '2026-09-02T12:00:00.000Z'
    const items = ['bottle', 'no-bottle', 'unknown', 'no-bottle'].map(
      (status, index) => ({
        source: 'control-plane-baseline',
        packageKind: 'formula',
        packageIdentity,
        platform: index < 2 ? 'macos' : 'linux',
        architecture: index % 2 ? 'x86_64' : 'arm64',
        status,
        bottleTag: null,
      }),
    )
    const overrides = new Map([
      [
        path,
        {
          items: items.map((item) => ({
            ...item,
            sourceAsOf,
            generatedAt: '2026-09-03T12:00:00.000Z',
            freshnessState: 'stale',
          })),
        },
      ],
    ])
    await withSoftwareFixture(
      {
        theme: 'light',
        availability: '1',
        entry: `/devices/${deviceId}?tab=software`,
      },
      async (page) => {
        const openPackage = () =>
          page
            .getByRole('table', { name: 'Homebrew inventory' })
            .getByRole('link', { name: packageIdentity, exact: true })
            .click()
        const back = () =>
          page.getByRole('link', { name: 'Fixture Mac' }).click()
        await openPackage()
        const list = page.getByLabel('Availability by platform')
        await expect(list).toContainText(
          'Prebuilt binary available (stale list)',
        )
        await expect(list).toContainText('No prebuilt binary')
        await expect(
          page.locator(`time[datetime="${sourceAsOf}"]`),
        ).toBeVisible()
        await back()
        overrides.set(path, {
          items: items.map((item) => ({ ...item, status: 'unknown' })),
        })
        await openPackage()
        const empty = page.getByText(/No availability data for this package/)
        await expect(empty).toBeVisible()
        await expect(list).toHaveCount(0)
        await expect(
          page.locator(`time[datetime="${sourceAsOf}"]`),
        ).toHaveCount(0)
        await back()
        overrides.set(path, null)
        await openPackage()
        await expect(
          page.getByText('The package availability could not be loaded'),
        ).toBeVisible()
        await expect(empty).toHaveCount(0)
      },
      overrides,
    )
  },
)
