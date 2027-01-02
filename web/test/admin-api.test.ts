import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import adeDetailFixture from '../../internal/httpapi/testdata/ade-read/detail.json' with { type: 'json' }

import {
  createOwnerApiClient,
  loadDeviceWorkspace,
  OwnerApiError,
  ownerDeviceParserFields,
  reconcileRetentionPolicyUpdate,
  type PolicyActivationRequest,
  type RetentionPolicyUpdateRequest,
} from '../src/admin-api.ts'
import { ConsoleAPIError } from '../src/lib/console-api-error.ts'
import {
  ownerApiExactKeyParserRegistry,
  ownerApiOperationParserFixtureRegistry,
} from '../src/owner-api-exact-key-parser-registry.ts'
import {
  ownerDeviceFixture,
  ownerReadResponseFixtures,
  ownerDeviceWireShape,
} from '../e2e/fixtures/owner-device-fixture.ts'

test('security baseline consumes the public-handler fixture and refuses false resulting-state claims', async () => {
  const fixture = JSON.parse(
    readFileSync(
      new URL(
        '../../internal/httpapi/testdata/security-baseline/observed.json',
        import.meta.url,
      ),
      'utf8',
    ),
  )
  const read = (value: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async (input) => {
        assert.ok(
          String(input).endsWith(
            `/api/v1/devices/${deviceID}/mdm/security-baseline`,
          ),
        )
        return Response.json(value)
      },
    }).getDeviceSecurityBaseline(deviceID)
  const accepted = await read(fixture)
  assert.equal(accepted.channels[0]!.baseline.schemaVersion, 1)
  assert.deepEqual(
    accepted.channels[0]!.baseline.controls.map((control) => control.control),
    [
      'passcode',
      'disk-management',
      'background-tasks',
      'firewall',
      'gatekeeper',
      'system-extension',
      'managed-login-item',
      'notifications',
    ],
  )
  assert.equal(
    accepted.channels[0]!.baseline.controls.find(
      (control) => control.control === 'firewall',
    )!.value!.firewall!.FirewallEnabled,
    false,
  )
  assert.equal(
    accepted.channels[0]!.baseline.controls.find(
      (control) => control.control === 'firewall',
    )!.value!.firewall!.BlockAllIncoming,
    undefined,
  )
  assert.equal(
    accepted.channels[0]!.baseline.controls.find(
      (control) => control.control === 'managed-login-item',
    )!.value!.registrations![0]!.type,
    'login-item',
  )
  const reject = async (mutate: (value: typeof fixture) => void) => {
    const value = structuredClone(fixture)
    mutate(value)
    await assert.rejects(
      read(value),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
  for (const name of [
    'passcode',
    'disk-management',
    'gatekeeper',
    'system-extension',
    'notifications',
  ])
    await reject((value) => {
      const control = value.channels[0].baseline.controls.find(
        (control: { control: string }) => control.control === name,
      )
      control.availability = 'reported'
      control.value = { enforced: true }
    })
  await reject((value) => {
    value.status = ['observed']
  })
  await reject((value) => {
    value.channels[0].baseline.schemaVersion = 2
  })
  await reject((value) => {
    value.channels[0].baseline.controls.push(
      value.channels[0].baseline.controls[0],
    )
  })
  await reject((value) => {
    value.channels[0].baseline.controls[2].value.registrations[0].state =
      'running'
  })
  await reject((value) => {
    value.channels[0].baseline.controls[2].value.registrations[0].launchd[
      'program-arguments'
    ] = ['secret']
  })
  await reject((value) => {
    delete value.channels[0].baseline.controls[2].value.registrations[0]
      .launchd['device-management']['asset-identifier']
  })
  // A declaration server token is an unsalted payload hash: the console parser
  // refuses it rather than rendering a token the server should never send.
  await reject((value) => {
    value.channels[0].baseline.controls[2].value.registrations[0].launchd[
      'device-management'
    ]['asset-server-token'] = 'a'.repeat(64)
  })
  await reject((value) => {
    value.channels[0].baseline.controls[3].provenance.reportId = observationID
  })
  await reject((value) => {
    value.channels[0].baseline.controls[3].value.firewall.BlockAllIncoming =
      null
  })
  await reject((value) => {
    value.channels[0].baseline.controls[3].value.firewall.Applications =
      Array.from({ length: 257 }, () => ({ Allowed: true }))
  })
  await reject((value) => {
    value.channels[0].baseline.controls[6].value.registrations[0].type =
      'daemon'
  })
})

test('typed v3 background registration is closed without mutating readable v2', async () => {
  const fixture = structuredClone(
    ownerReadResponseFixtures.getDevice,
  ) as unknown as {
    id: string
    ddmFacts: {
      deviceFacts: {
        schemaVersion: number
        items: {
          statusItem: string
          kind: string
          state: string
          observedAt: string | null
          reportId: string | null
          value: unknown
        }[]
      }
    }
  }
  fixture.ddmFacts.deviceFacts.schemaVersion = 3
  fixture.ddmFacts.deviceFacts.items =
    fixture.ddmFacts.deviceFacts.items.filter(
      (item) =>
        item.statusItem !== 'services.background-task' &&
        !item.statusItem.startsWith('passcode.') &&
        !typedV5Items.has(item.statusItem),
    )
  fixture.ddmFacts.deviceFacts.items.push({
    statusItem: 'services.background-task',
    kind: 'background-tasks',
    state: 'reported',
    observedAt: timestamp,
    reportId: observationID,
    value: [
      {
        identifier: 'registration',
        uid: 501,
        path: '/Applications/Example.app',
        state: 'enabled',
        type: 'login-item',
        observedAt: timestamp,
        reportId: observationID,
      },
    ],
  })
  const read = (value: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () => Response.json(value),
    }).getDevice(fixture.id)
  assert.equal((await read(fixture)).ddmFacts!.deviceFacts.schemaVersion, 3)
  const utf8Sorted = structuredClone(fixture)
  const registration = (
    utf8Sorted.ddmFacts.deviceFacts.items.at(-1)!.value as Record<
      string,
      unknown
    >[]
  )[0]!
  utf8Sorted.ddmFacts.deviceFacts.items.at(-1)!.value = [
    { ...registration, identifier: '\uE000' },
    { ...registration, identifier: '\u{10000}' },
  ]
  assert.equal((await read(utf8Sorted)).ddmFacts!.deviceFacts.schemaVersion, 3)
  const reject = async (mutate: (value: typeof fixture) => void) => {
    const value = structuredClone(fixture)
    mutate(value)
    await assert.rejects(
      read(value),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
  await reject((value) => {
    value.ddmFacts.deviceFacts.schemaVersion = 2
  })
  await reject((value) => {
    value.ddmFacts.deviceFacts.items.pop()
  })
  await reject((value) => {
    const task = (
      value.ddmFacts.deviceFacts.items.at(-1)!.value as Record<
        string,
        unknown
      >[]
    )[0]!
    task.state = 'running'
  })
  await reject((value) => {
    const task = (
      value.ddmFacts.deviceFacts.items.at(-1)!.value as Record<
        string,
        unknown
      >[]
    )[0]!
    task.launchd = { label: 'L', program: 'P', checksum: 'C' }
  })
})

test('typed v4 passcode facts are closed booleans and the version is exact', async () => {
  const fixture = structuredClone(
    ownerReadResponseFixtures.getDevice,
  ) as unknown as {
    id: string
    ddmFacts: {
      deviceFacts: {
        schemaVersion: number
        items: {
          statusItem: string
          kind: string
          state: string
          observedAt: string | null
          reportId: string | null
          value: unknown
        }[]
      }
    }
  }
  // Reconstruct the frozen v4 wire format from the canonical fixture, which is
  // the Mac's version 6 view: restore the iOS-only items to get version 5, then
  // drop the version 5 additions.
  const facts = fixture.ddmFacts.deviceFacts
  toCurrentTypedFacts(facts)
  assert.equal(facts.schemaVersion, 5)
  facts.schemaVersion = 4
  facts.items = facts.items.filter((item) => !typedV5Items.has(item.statusItem))
  const passcode = (name: string) =>
    facts.items.find((item) => item.statusItem === name)!
  assert.equal(passcode('passcode.is-compliant').kind, 'boolean')
  assert.equal(passcode('passcode.is-present').kind, 'boolean')
  Object.assign(passcode('passcode.is-compliant'), {
    state: 'reported',
    observedAt: timestamp,
    reportId: observationID,
    value: false,
  })
  const read = (value: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () => Response.json(value),
    }).getDevice(fixture.id)
  const accepted = await read(fixture)
  assert.equal(accepted.ddmFacts!.deviceFacts.schemaVersion, 4)
  assert.equal(
    accepted.ddmFacts!.deviceFacts.items.find(
      (item) => item.statusItem === 'passcode.is-compliant',
    )!.value,
    false,
  )
  const reject = async (mutate: (value: typeof fixture) => void) => {
    const value = structuredClone(fixture)
    mutate(value)
    await assert.rejects(
      read(value),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
  await reject((value) => {
    value.ddmFacts.deviceFacts.items.find(
      (item) => item.statusItem === 'passcode.is-compliant',
    )!.value = 'true'
  })
  await reject((value) => {
    value.ddmFacts.deviceFacts.items.find(
      (item) => item.statusItem === 'passcode.is-compliant',
    )!.value = null
  })
  await reject((value) => {
    value.ddmFacts.deviceFacts.items = value.ddmFacts.deviceFacts.items.filter(
      (item) => item.statusItem !== 'passcode.is-present',
    )
  })
  await reject((value) => {
    value.ddmFacts.deviceFacts.schemaVersion = 5
  })
})

// BMC-0439: the scalar iOS device metadata typed version 5 adds.
const typedV5Items: ReadonlySet<string> = new Set([
  'device.identifier.serial-number',
  'device.identifier.udid',
  'device.model.family',
  'device.model.identifier',
  'device.model.marketing-name',
  'device.model.number',
  'device.operating-system.family',
  'device.operating-system.marketing-name',
  'enhanced-logging.status',
  'enhanced-logging.timestamp',
  'mdm.is-return-to-service',
  'mdm.is-shared-ipad',
])

test('typed v5 iOS device metadata is closed and the version is exact', async () => {
  const fixture = structuredClone(
    ownerReadResponseFixtures.getDevice,
  ) as unknown as {
    id: string
    ddmFacts: {
      deviceFacts: {
        schemaVersion: number
        items: {
          statusItem: string
          kind: string
          state: string
          observedAt: string | null
          reportId: string | null
          value: unknown
        }[]
      }
    }
  }
  // The generated Mac fixture is the Mac view (version 6); version 5 is the
  // whole current document, so it restores the unreported iOS-only items.
  const facts = fixture.ddmFacts.deviceFacts
  toCurrentTypedFacts(facts)
  assert.equal(facts.schemaVersion, 5)
  const item = (name: string) =>
    facts.items.find((candidate) => candidate.statusItem === name)!
  for (const name of typedV5Items) assert.ok(item(name), name)
  Object.assign(item('device.identifier.udid'), {
    state: 'reported',
    observedAt: timestamp,
    reportId: observationID,
    value: 'SYNTHETIC-UDID',
  })
  Object.assign(item('enhanced-logging.status'), {
    state: 'reported',
    observedAt: timestamp,
    reportId: observationID,
    value: 'collecting',
  })
  const read = (value: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () => Response.json(value),
    }).getDevice(fixture.id)
  const accepted = await read(fixture)
  assert.equal(accepted.ddmFacts!.deviceFacts.schemaVersion, 5)
  assert.equal(
    accepted.ddmFacts!.deviceFacts.items.find(
      (candidate) => candidate.statusItem === 'device.identifier.udid',
    )!.value,
    'SYNTHETIC-UDID',
  )
  const reject = async (mutate: (value: typeof fixture) => void) => {
    const value = structuredClone(fixture)
    mutate(value)
    await assert.rejects(
      read(value),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
  await reject((value) => {
    value.ddmFacts.deviceFacts.items.find(
      (candidate) => candidate.statusItem === 'enhanced-logging.status',
    )!.value = 'unknown-state'
  })
  await reject((value) => {
    value.ddmFacts.deviceFacts.items.find(
      (candidate) => candidate.statusItem === 'device.identifier.udid',
    )!.value = 7
  })
  await reject((value) => {
    value.ddmFacts.deviceFacts.items = value.ddmFacts.deviceFacts.items.filter(
      (candidate) => candidate.statusItem !== 'mdm.is-shared-ipad',
    )
  })
  await reject((value) => {
    value.ddmFacts.deviceFacts.schemaVersion = 6
  })
})

// BMC-0449: the presentation-only version 6 is the Mac's view, the current
// items without the four iOS-only ones. The canonical fixture is that view.
const typedIOSOnlyItems: readonly string[] = [
  'passcode.is-compliant',
  'passcode.is-present',
  'mdm.is-return-to-service',
  'mdm.is-shared-ipad',
]

// toCurrentTypedFacts turns the Mac's version 6 view into the stored version 5
// document: the iOS-only items come back as unreported.
function toCurrentTypedFacts(facts: {
  schemaVersion: number
  items: {
    statusItem: string
    kind: string
    state: string
    observedAt: string | null
    reportId: string | null
    value: unknown
  }[]
}) {
  assert.equal(facts.schemaVersion, 6)
  facts.schemaVersion = 5
  for (const statusItem of typedIOSOnlyItems)
    facts.items.push({
      statusItem,
      kind: 'boolean',
      state: 'unreported',
      observedAt: null,
      reportId: null,
      value: null,
    })
}

test('typed v6 Mac view carries every macOS item and none of the iOS-only ones, and the version is exact', async () => {
  const fixture = structuredClone(
    ownerReadResponseFixtures.getDevice,
  ) as unknown as {
    id: string
    ddmFacts: {
      deviceFacts: {
        schemaVersion: number
        items: {
          statusItem: string
          kind: string
          state: string
          observedAt: string | null
          reportId: string | null
          value: unknown
        }[]
      }
    }
  }
  const facts = fixture.ddmFacts.deviceFacts
  assert.equal(facts.schemaVersion, 6)
  const item = (name: string) =>
    facts.items.find((candidate) => candidate.statusItem === name)!
  for (const name of typedIOSOnlyItems)
    assert.equal(item(name), undefined, name)
  for (const name of [
    'device.identifier.serial-number',
    'device.model.family',
    'enhanced-logging.status',
    'services.background-task',
    'package.list',
  ])
    assert.ok(item(name), name)
  Object.assign(item('device.identifier.serial-number'), {
    state: 'reported',
    observedAt: timestamp,
    reportId: observationID,
    value: 'SYNTHETIC-SERIAL',
  })
  const read = (value: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () => Response.json(value),
    }).getDevice(fixture.id)
  const accepted = await read(fixture)
  assert.equal(accepted.ddmFacts!.deviceFacts.schemaVersion, 6)
  assert.equal(
    accepted.ddmFacts!.deviceFacts.items.find(
      (candidate) => candidate.statusItem === 'device.identifier.serial-number',
    )!.value,
    'SYNTHETIC-SERIAL',
  )
  const reject = async (mutate: (value: typeof fixture) => void) => {
    const value = structuredClone(fixture)
    mutate(value)
    await assert.rejects(
      read(value),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
  // An iOS-only item has no place in the Mac view.
  await reject((value) => {
    value.ddmFacts.deviceFacts.items.push({
      statusItem: 'passcode.is-present',
      kind: 'boolean',
      state: 'unreported',
      observedAt: null,
      reportId: null,
      value: null,
    })
  })
  // A Mac item cannot be missing.
  await reject((value) => {
    value.ddmFacts.deviceFacts.items = value.ddmFacts.deviceFacts.items.filter(
      (candidate) => candidate.statusItem !== 'device.model.family',
    )
  })
  // The Mac view is not the stored version 5 document.
  await reject((value) => {
    value.ddmFacts.deviceFacts.schemaVersion = 5
  })
  await reject((value) => {
    Object.assign(
      value.ddmFacts.deviceFacts.items.find(
        (candidate) => candidate.statusItem === 'enhanced-logging.status',
      )!,
      {
        state: 'reported',
        observedAt: timestamp,
        reportId: observationID,
        value: 'unknown-state',
      },
    )
  })
})

test('a background owner read is marked and an operator read is not', async () => {
  const calls: Array<{ method: string | undefined; headers: Headers }> = []
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async (input, init) => {
      assert.equal(String(input), '/api/v1/dashboard')
      calls.push({ method: init?.method, headers: new Headers(init?.headers) })
      return Response.json(ownerReadResponseFixtures.getFleetDashboard)
    },
  })

  await client.getFleetDashboard({ background: true })
  await client.getFleetDashboard()
  assert.deepEqual(
    calls.map(({ method, headers }) => [
      method,
      headers.get('X-CSRF-Token'),
      headers.get('X-BrewMDM-Background'),
    ]),
    [
      ['GET', 'csrf-token', '1'],
      ['GET', 'csrf-token', null],
    ],
  )
})

test('owner reads ignore metadata outside the background flag', async () => {
  let metadataReads = 0
  const options = {
    background: true,
    get expectedStatus() {
      metadataReads++
      return undefined
    },
  }
  const fixtures = new Map<string, unknown>([
    ['/api/v1/dashboard', ownerReadResponseFixtures.getFleetDashboard],
    [
      '/api/v1/maintenance/health',
      ownerReadResponseFixtures.getMaintenanceHealth,
    ],
  ])
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async (input, init) => {
      const fixture = fixtures.get(String(input))
      assert.ok(fixture)
      assert.equal(init?.method, 'GET')
      assert.equal(init?.body, undefined)
      assert.equal(new Headers(init?.headers).get('X-BrewMDM-Background'), '1')
      return Response.json(fixture)
    },
  })

  assert.deepEqual(
    await client.getFleetDashboard(options),
    fixtures.get('/api/v1/dashboard'),
  )
  assert.deepEqual(
    await client.getMaintenanceHealth(options),
    fixtures.get('/api/v1/maintenance/health'),
  )
  assert.equal(metadataReads, 0)
})

const csrfCookie = '__Host-brewmdm-csrf=csrf-token'
const deviceID = '11111111-1111-4111-8111-111111111111'
const observationID = '22222222-2222-4222-8222-222222222222'
const executionID = '33333333-3333-4333-8333-333333333333'
const timestamp = '2026-08-08T10:00:00Z'
const livenessEvaluation = {
  policyRevision: 1,
  evaluatedAt: timestamp,
  staleCutoff: '2026-08-01T10:00:00Z',
} as const

test('retained v2 software-update dictionaries remain closed and versioned through the Owner parser', async () => {
  const fixture = structuredClone(
    ownerReadResponseFixtures.getDevice,
  ) as unknown as {
    id: string
    ddmFacts: {
      enrolmentId: string
      deviceFacts: {
        schemaVersion: number
        items: { statusItem: string; value: unknown; state: string }[]
      }
    }
  }
  // Reconstruct only the frozen v2 wire format from the canonical server
  // fixture, whether root has regenerated its current output to v3 or not.
  fixture.ddmFacts.deviceFacts.schemaVersion = 2
  fixture.ddmFacts.deviceFacts.items =
    fixture.ddmFacts.deviceFacts.items.filter(
      (item) =>
        item.statusItem !== 'services.background-task' &&
        !item.statusItem.startsWith('passcode.') &&
        !typedV5Items.has(item.statusItem),
    )
  const read = (value: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () => Response.json(value),
    }).getDevice(fixture.id)
  const accepted = await read(fixture)
  assert.equal(accepted.ddmFacts?.deviceFacts.schemaVersion, 2)
  assert.equal(
    accepted.ddmFacts?.deviceFacts.items.find(
      (item) => item.statusItem === 'softwareupdate.install-state',
    )?.value,
    'prepared',
  )
  const reject = async (mutate: (value: typeof fixture) => void) => {
    const value = structuredClone(fixture)
    mutate(value)
    await assert.rejects(
      read(value),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
  for (const version of [1, 99])
    await reject((value) => {
      value.ddmFacts.deviceFacts.schemaVersion = version
    })
  const malformed: readonly [string, unknown][] = [
    [
      'softwareupdate.install-reason',
      { reason: ['mdm'], 'declaration-id': 'not attributable' },
    ],
    ['softwareupdate.install-reason', { reason: null }],
    ['softwareupdate.install-reason', { reason: ['future-reason'] }],
    ['softwareupdate.install-reason', { reason: [], extra: true }],
    ['softwareupdate.pending-version', { 'os-version': '26.1' }],
    [
      'softwareupdate.pending-version',
      {
        'os-version': '26.1',
        'build-version': '25B',
        'target-local-date-time': '2027-02-29T18:30:00',
      },
    ],
    [
      'softwareupdate.pending-version',
      {
        'os-version': '26.1',
        'build-version': '25B',
        'target-local-date-time': '2026-11-01T18:30:00Z',
      },
    ],
    ['softwareupdate.failure-reason', { count: 0, reason: 'contradiction' }],
    ['softwareupdate.failure-reason', { count: 1, timestamp: 'tomorrow' }],
    ['softwareupdate.failure-reason', { count: 9007199254740992 }],
    ['softwareupdate.failure-reason', { count: 1, reason: null }],
  ]
  for (const [name, raw] of malformed)
    await reject((value) => {
      const item = value.ddmFacts.deviceFacts.items.find(
        (item) => item.statusItem === name,
      )!
      item.value = raw
      item.state = 'reported'
    })
  await reject((value) => {
    value.ddmFacts.deviceFacts.items.find(
      (item) => item.statusItem === 'softwareupdate.pending-version',
    )!.state = 'partial'
  })
  // Requirement-derived witnesses from the installed Go 1.27.1 parser's
  // complete RFC3339Nano fast/fallback grammar, independently exercised through
  // real server ingestion. These remain constructed, not device-recorded.
  const acceptedTimestamps = [
    '2026-10-01T1:00:00Z',
    '0000-02-29T0:00:00,123456789123+24:60',
    '2024-02-29T23:59:59.123456789123-24:60',
    `2026-10-01T1:00:00.${'1'.repeat(25000)}Z`,
  ]
  for (const reportedTimestamp of acceptedTimestamps) {
    const value = structuredClone(fixture)
    value.ddmFacts.deviceFacts.items.find(
      (item) => item.statusItem === 'softwareupdate.failure-reason',
    )!.value = { count: 1, timestamp: reportedTimestamp }
    const result = await read(value)
    assert.deepEqual(
      result.ddmFacts?.deviceFacts.items.find(
        (item) => item.statusItem === 'softwareupdate.failure-reason',
      )?.value,
      { count: 1, timestamp: reportedTimestamp },
    )
  }
  for (const invalidTimestamp of [
    '2026-02-29T1:00:00Z',
    '2026-10-01T24:00:00Z',
    '2026-10-01T1:60:00Z',
    '2026-10-01T1:00:60Z',
    '2026-10-01T1:00:00',
    '2026-10-01T1:00:00+25:00',
    '2026-10-01T1:00:00+00:61',
    '2026-10-01T1:00:00.1e3Z',
    '2026-10-01T1:00:00Z\n',
  ])
    await reject((value) => {
      value.ddmFacts.deviceFacts.items.find(
        (item) => item.statusItem === 'softwareupdate.failure-reason',
      )!.value = { count: 1, timestamp: invalidTimestamp }
    })
})

test('Owner device projection fixture is accepted for both list and detail reads', async () => {
  assert.deepEqual(
    [...ownerDeviceParserFields.required].sort(),
    ownerDeviceWireShape.required,
  )
  assert.deepEqual(
    [...ownerDeviceParserFields.optional].sort(),
    ownerDeviceWireShape.optional,
  )
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async (input) =>
      Response.json(
        String(input).endsWith(`/devices/${ownerDeviceFixture.id}`)
          ? { ...ownerDeviceFixture, livenessEvaluation }
          : {
              items: [ownerDeviceFixture],
              nextCursor: null,
              livenessEvaluation,
            },
      ),
  })

  await client.listDevices()
  await client.getDevice(ownerDeviceFixture.id)
})

test('device detail accepts script readiness without admitting extra evidence', async () => {
  const scriptReadiness = {
    state: 'server-not-trusted',
    reportedAt: timestamp,
    runnerVersion: '0.9.0',
    waitingForRoom: 2,
    waitingForUser: 1,
    clockBehind: true,
    droppedResults: 0,
    lastRefusal: 'expired',
    signingHold: 'key-retired',
  }
  const unable = {
    ...scriptReadiness,
    state: 'agent-update-needed',
    reportedAt: null,
    runnerVersion: null,
    clockBehind: false,
    lastRefusal: null,
    signingHold: null,
  }
  const read = (readiness: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () =>
        Response.json({
          ...ownerDeviceFixture,
          platform: 'macos',
          livenessEvaluation,
          scriptReadiness: readiness,
        }),
    }).getDevice(ownerDeviceFixture.id)

  assert.deepEqual(
    (await read(scriptReadiness)).scriptReadiness,
    scriptReadiness,
  )
  assert.deepEqual((await read(unable)).scriptReadiness, unable)
  await assert.doesNotReject(
    read({ ...scriptReadiness, signingHold: 'key-lost' }),
  )
  for (const refused of [
    { ...scriptReadiness, entryId: 'private' },
    { ...scriptReadiness, state: 'eligible' },
    { ...scriptReadiness, reportedAt: null },
    { ...scriptReadiness, lastRefusal: 'unknown-reason' },
    { ...scriptReadiness, waitingForRoom: -1 },
    { ...scriptReadiness, signingHold: 'other' },
    { ...unable, signingHold: 'key-retired' },
    { ...unable, reportedAt: timestamp },
  ])
    await assert.rejects(read(refused))
})

test('fleet history accepts a bounded UTC strip and rejects invented or out-of-window evidence', async () => {
  const start = '2026-08-01T11:00:00Z'
  const hours = '.'.repeat(167) + '+'
  const disk = { freeBytes: 0, collectedAt: timestamp }
  const response = {
    items: [
      {
        ...ownerDeviceFixture,
        checkInHours: hours,
        disk,
        scopedPolicyPublications: [timestamp],
      },
    ],
    nextCursor: null,
    livenessEvaluation,
    checkInWindow: { startsAt: start, policyPublications: [timestamp] },
  }
  const readHistory = (value: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () => Response.json(value),
    }).listDevices()
  const result = await readHistory(response)
  assert.deepEqual(result.checkInWindow, response.checkInWindow)
  assert.equal(result.items[0]?.checkInHours, hours)
  assert.deepEqual(result.items[0]?.disk, disk)
  assert.deepEqual(result.items[0]?.scopedPolicyPublications, [timestamp])
  await assert.rejects(() =>
    readHistory({ ...response, checkInWindow: { startsAt: start } }),
  )
  await assert.rejects(() =>
    readHistory({
      ...response,
      items: [
        {
          ...response.items[0],
          disk: { ...disk, collectedAt: livenessEvaluation.staleCutoff },
        },
      ],
    }),
  )
  await assert.rejects(() =>
    readHistory({
      ...response,
      items: [{ ...response.items[0], checkInHours: '0' + hours.slice(1) }],
    }),
  )
  await assert.rejects(() =>
    readHistory({
      ...response,
      checkInWindow: {
        startsAt: start,
        policyPublications: [livenessEvaluation.staleCutoff],
      },
    }),
  )
})

test('all four ADE owner operations are registered and strict through the existing owner transport', async () => {
  const fixture = adeDetailFixture.device
  const cases = [
    {
      operation: 'ade.list',
      path: '/api/v1/mdm/ade-devices',
      run: (client: ReturnType<typeof createOwnerApiClient>) =>
        client.ade.list(),
    },
    {
      operation: 'ade.detail',
      path: `/api/v1/mdm/ade-devices/${fixture.id}`,
      run: (client: ReturnType<typeof createOwnerApiClient>) =>
        client.ade.detail(fixture.id),
    },
    {
      operation: 'ade.forEnrolment',
      path: `/api/v1/mdm/enrolments/${fixture.enrollment.active.enrolmentId}/ade`,
      run: (client: ReturnType<typeof createOwnerApiClient>) =>
        client.ade.forEnrolment(fixture.enrollment.active.enrolmentId),
    },
    {
      operation: 'ade.forDevice',
      path: `/api/v1/devices/${fixture.enrollment.active.agent.deviceId}/ade`,
      run: (client: ReturnType<typeof createOwnerApiClient>) =>
        client.ade.forDevice(fixture.enrollment.active.agent.deviceId),
    },
  ]
  const registered = ownerApiOperationParserFixtureRegistry.filter((entry) =>
    entry.operation.startsWith('ade.'),
  )
  assert.deepEqual(
    registered.map((entry) => entry.operation).sort(),
    cases.map((entry) => entry.operation).sort(),
  )
  const fixtures = ownerReadResponseFixtures as Record<string, unknown>
  for (const item of cases) {
    const entry = registered.find(
      (entry) => entry.operation === item.operation,
    )!
    assert.ok(Object.hasOwn(fixtures, entry.fixture))
    const wire = fixtures[entry.fixture] as Record<string, unknown>
    const client = (value: unknown) =>
      createOwnerApiClient({
        cookies: () => csrfCookie,
        fetch: async (input, init) => {
          assert.equal(String(input), item.path)
          assert.equal(init?.method, 'GET')
          assert.equal(init?.credentials, 'same-origin')
          assert.equal(init?.redirect, 'error')
          assert.equal(
            new Headers(init?.headers).get('X-CSRF-Token'),
            'csrf-token',
          )
          assert.equal(new Headers(init?.headers).has('Content-Type'), false)
          assert.equal(new Headers(init?.headers).has('Idempotency-Key'), false)
          return Response.json(value)
        },
      })
    await assert.doesNotReject(item.run(client(wire)))
    await assert.rejects(
      item.run(client({ ...wire, unexpectedServerField: true })),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

test('the Apps catalogue owner read is registered and strict through the existing owner transport', async () => {
  const registered = ownerApiOperationParserFixtureRegistry.filter((entry) =>
    entry.operation.startsWith('appsCatalogue.'),
  )
  assert.deepEqual(
    registered.map((entry) => entry.operation),
    ['appsCatalogue.read'],
  )
  const fixtures = ownerReadResponseFixtures as Record<string, unknown>
  assert.ok(Object.hasOwn(fixtures, registered[0]!.fixture))
  const wire = fixtures[registered[0]!.fixture] as Record<string, unknown>
  const client = (value: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async (input, init) => {
        assert.equal(String(input), '/api/v1/mdm/apps-catalogue')
        assert.equal(init?.method, 'GET')
        assert.equal(init?.credentials, 'same-origin')
        assert.equal(init?.redirect, 'error')
        assert.equal(
          new Headers(init?.headers).get('X-CSRF-Token'),
          'csrf-token',
        )
        assert.equal(new Headers(init?.headers).has('Content-Type'), false)
        assert.equal(new Headers(init?.headers).has('Idempotency-Key'), false)
        return Response.json(value)
      },
    })
  await assert.doesNotReject(client(wire).appsCatalogue.read())
  for (const invalid of [
    { ...wire, unexpectedServerField: true },
    { ...wire, libraries: [] },
  ])
    await assert.rejects(
      client(invalid).appsCatalogue.read(),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
})

test('the Owner configuration read keeps profile refusal evidence strict', async () => {
  const fixture = ownerReadResponseFixtures.getMDMConfiguration
  const issue = {
    actionId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    profileIdentifier: 'app.example.profile',
    action: 'install',
    state: 'parked',
    failedCommandUuid: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
    status: 'Error',
    observedAt: '2026-09-22T00:00:00Z',
  }
  const requestId = 'configuration-refusal-fixture'
  const read = (evidence: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async (input) => {
        assert.equal(
          String(input),
          `/api/v1/mdm/enrolments/${fixture.enrolmentId}/configuration`,
        )
        return Response.json(
          {
            ...fixture,
            intents: [
              {
                kind: 'profile',
                sourceKind: 'direct',
                id: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
                identifier: issue.profileIdentifier,
                name: null,
                class: null,
                desired: 'present',
                state: null,
                revisionId: null,
                type: null,
                payloadTypes: [],
                delivery: {
                  desiredRoute: 'imperative',
                  transitionState: 'parked',
                  issue: evidence,
                },
              },
            ],
          },
          { headers: { 'X-Request-ID': requestId } },
        )
      },
    }).getMDMConfiguration(fixture.enrolmentId)

  for (const evidence of [issue, { ...issue, errorCode: -12021 }]) {
    const result = await read(evidence)
    assert.deepEqual(result.intents[0]?.delivery?.issue, evidence)
  }

  for (const [name, invalid] of Object.entries({
    'nil action ID': {
      ...issue,
      actionId: '00000000-0000-0000-0000-000000000000',
    },
    'uppercase command UUID': {
      ...issue,
      failedCommandUuid: issue.failedCommandUuid.toUpperCase(),
    },
    'missing command UUID': Object.fromEntries(
      Object.entries(issue).filter(([key]) => key !== 'failedCommandUuid'),
    ),
    'unknown state': { ...issue, state: 'cancelled' },
    'non-refusal status': { ...issue, status: 'Acknowledged' },
    'invalid observation time': { ...issue, observedAt: 'not-a-date' },
    'extra key': { ...issue, rawPayload: 'not-for-console' },
    'string error code': { ...issue, errorCode: '12021' },
    'fractional error code': { ...issue, errorCode: 12021.5 },
    'unsafe error code': { ...issue, errorCode: Number.MAX_SAFE_INTEGER + 1 },
  }))
    await assert.rejects(
      read(invalid),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response' &&
        error.cause.requestId === requestId,
      name,
    )
})

test('a link review sends the selected claimant and rejects other agents', async () => {
  const base = ownerReadResponseFixtures.getMDMLinkSuggestions.items[0]!
  const first = base.agents[0]!
  const second = {
    ...first,
    name: 'Other Mac',
    deviceId: '88888888-8888-4888-8888-888888888888',
  }
  const sent: unknown[] = []
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async (_, init) => {
      if (init?.method === 'POST') {
        sent.push(JSON.parse(String(init.body)))
        return Response.json(ownerReadResponseFixtures.reviewMDMLink)
      }
      return Response.json({
        items: [{ ...base, status: 'conflict', agents: [first, second] }],
      })
    },
  })
  const [link] = (await client.getMDMLinkSuggestions()).items
  assert.deepEqual(
    link!.agents.map((a) => a.deviceId),
    [first.deviceId, second.deviceId],
  )
  await assert.rejects(
    client.reviewMDMLink(link!, '77777777-7777-4777-8777-777777777777'),
  )
  await client.reviewMDMLink(link!, second.deviceId)
  assert.deepEqual(sent, [
    { agentDeviceId: second.deviceId, expectedAgentDeviceId: null },
  ])
})

test('link review refuses a different record or a continuation on a record read', async () => {
  const fixture = ownerReadResponseFixtures.getMDMLinkSuggestions
  const suggestion = fixture.items[0]!
  const other = '746d1475-956b-4500-8b08-7d840b287004'
  let cursor: string | undefined
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async () => Response.json({ ...fixture, nextCursor: cursor }),
  })
  await assert.rejects(client.getMDMLinkSuggestions({ deviceId: other }))
  await assert.rejects(client.getMDMLinkSuggestions({ enrolmentId: other }))
  cursor = 'YQ'
  await assert.rejects(
    client.getMDMLinkSuggestions({ enrolmentId: suggestion.enrolmentId }),
  )
  await assert.rejects(client.getMDMLinkSuggestions({ cursor }))
  cursor = ''
  await assert.rejects(client.getMDMLinkSuggestions())
})

test('rejecting a suggestion checks the agent and the returned decision', async () => {
  let verified = true
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async (_, init) => {
      if (init?.method !== 'POST')
        return Response.json(ownerReadResponseFixtures.getMDMLinkSuggestions)
      assert.deepEqual(JSON.parse(String(init.body)), {
        agentDeviceId: null,
        expectedAgentDeviceId: ownerDeviceFixture.id,
      })
      return Response.json(
        verified
          ? ownerReadResponseFixtures.reviewMDMLink
          : {
              status: 'uncorrelated',
              confidence: 'none',
              evaluatedAt: timestamp,
              evidence: {
                basis: 'current-correlation-evaluation',
                tuple: 'unavailable',
              },
            },
      )
    },
  })
  const [link] = (await client.getMDMLinkSuggestions()).items
  await assert.rejects(client.reviewMDMLink(link!, null))
  verified = false
  assert.equal((await client.reviewMDMLink(link!, null)).status, 'uncorrelated')
})

test('every strict-parsed Owner operation accepts its server-owned fixture', async () => {
  const fixtures = ownerReadResponseFixtures as Record<string, unknown>
  const fixtureKeys = Object.keys(fixtures).sort()
  const registeredFixtureKeys = ownerApiOperationParserFixtureRegistry
    .map((entry) => entry.fixture)
    .sort()
  assert.deepEqual(registeredFixtureKeys, fixtureKeys)
  assert.deepEqual(
    ownerApiOperationParserFixtureRegistry
      .map((entry) => entry.operation)
      .sort(),
    fixtureKeys,
  )
  assert.throws(() => {
    assert.deepEqual(
      registeredFixtureKeys.filter((key) => key !== 'getMaintenanceHealth'),
      fixtureKeys,
    )
  })

  const fixtureForRequest = (
    input: RequestInfo | URL,
    init?: RequestInit,
  ): unknown => {
    const url = new URL(String(input), 'https://console.test')
    const method = init?.method ?? 'GET'
    const path = url.pathname
    if (path === '/api/v1/mdm/ade-devices') return fixtures['ade.list']
    if (path === '/api/v1/mdm/apps-catalogue')
      return fixtures['appsCatalogue.read']
    if (path === `/api/v1/mdm/ade-devices/${adeDetailFixture.device.id}`)
      return fixtures['ade.detail']
    if (
      path ===
      `/api/v1/devices/${adeDetailFixture.device.enrollment.active.agent.deviceId}/ade`
    )
      return fixtures['ade.forDevice']
    if (
      path ===
      `/api/v1/mdm/enrolments/${adeDetailFixture.device.enrollment.active.enrolmentId}/ade`
    )
      return fixtures['ade.forEnrolment']
    if (
      path ===
      '/api/v1/mdm/enrolments/88888888-8888-4888-8888-888888888888/configuration'
    )
      return fixtures.getMDMConfiguration
    if (path === '/api/v1/mdm/enrolment-rebind-refusals')
      return fixtures.getMDMEnrolmentRebindRefusals
    if (
      method === 'POST' &&
      path ===
        `/api/v1/mdm/enrolment-rebind-requests/${ownerReadResponseFixtures.approveMDMEnrolmentReturn.requestId}/approve`
    )
      return fixtures.approveMDMEnrolmentReturn
    if (path === '/api/v1/mdm/enrolments') return fixtures.getMDMEnrolments
    if (path === '/api/v1/mdm/enrolments/11111111-1111-4111-8111-111111111111')
      return fixtures.getMDMEnrolment
    if (path === '/api/v1/commands')
      return method === 'POST' ? fixtures.createCommand : fixtures.listCommands
    if (path === '/api/v1/devices') return fixtures.listDevices
    if (path === `/api/v1/devices/${ownerDeviceFixture.id}`)
      return fixtures.getDevice
    if (path === `/api/v1/devices/${deviceID}/facts`)
      return fixtures.getDeviceFacts
    if (path === `/api/v1/devices/${deviceID}/mdm`) return fixtures.getDeviceMDM
    if (path === `/api/v1/devices/${deviceID}/mdm/security-baseline`)
      return fixtures.getDeviceSecurityBaseline
    if (path === '/api/v1/mdm/device-correlations/suggestions')
      return fixtures.getMDMLinkSuggestions
    if (path === '/api/v1/mdm/device-correlations/review-mac/resolutions')
      return fixtures.reviewMDMLink
    if (path === '/api/v1/mdm/uncorrelated-enrolments')
      return fixtures.getUncorrelatedMDMEnrolments
    if (path === '/api/v1/device-retirements') return fixtures.retireDevices
    if (path === `/api/v1/devices/${deviceID}/inventory/homebrew`)
      return fixtures.getHomebrewInventory
    if (path === `/api/v1/devices/${deviceID}/compliance/homebrew`)
      return fixtures.getHomebrewCompliance
    if (path === '/api/v1/diagnostics-levels')
      return fixtures.getFleetDiagnosticsLevels
    if (path === '/api/v1/diagnostics-levels/overrides')
      return fixtures.listDiagnosticsOverrides
    if (path === `/api/v1/devices/${deviceID}/diagnostics-levels`)
      return fixtures.getDeviceDiagnosticsLevels
    if (path === `/api/v1/devices/${deviceID}/inventory/homebrew/history/diff`)
      return fixtures.getHomebrewInventoryHistoryDiff
    if (path === `/api/v1/devices/${deviceID}/inventory/homebrew/history`)
      return fixtures.getHomebrewInventoryHistory
    if (path === '/api/v1/inventory/homebrew/packages')
      return fixtures.getPackageCurrentDevices
    if (path === '/api/v1/inventory/homebrew/packages/history')
      return fixtures.getPackageHistory
    if (path === '/api/v1/inventory/homebrew/package-rollups/detail')
      return fixtures.getFleetPackage
    if (path === '/api/v1/inventory/homebrew/package-rollups')
      return fixtures.getFleetPackages
    if (path === '/api/v1/taps') return fixtures.listObservedTaps
    if (path === '/api/v1/inventory/homebrew/licence-rollups')
      return fixtures.getLicenseRollups
    if (path === '/api/v1/dashboard' && url.search === '?invalidDeclarations=0')
      return fixtures.getInvalidDeclarations
    if (path === '/api/v1/dashboard') return fixtures.getFleetDashboard
    if (path === `/api/v1/devices/${deviceID}/compliance/homebrew/history`)
      return fixtures.getHomebrewComplianceHistory
    if (path === `/api/v1/devices/${deviceID}/timeline`)
      return fixtures.getDeviceTimeline
    if (path === `/api/v1/devices/${deviceID}/packages/adoption`)
      return fixtures.getPackageAdoption
    if (path === '/api/v1/policy') return fixtures.getPolicy
    if (path === '/api/v1/oidc/connection') return fixtures.getOIDCConnection
    if (path === '/api/v1/admission/quotas') return fixtures.getAdmissionQuota
    if (path === '/api/v1/retention/policy')
      return method === 'POST'
        ? fixtures.updateRetentionPolicy
        : fixtures.getRetentionPolicy
    if (path === '/api/v1/retention/preview')
      return fixtures.getRetentionPreview
    if (path === '/api/v1/maintenance/health')
      return fixtures.getMaintenanceHealth
    throw new Error(`missing generated Owner fixture for ${method} ${path}`)
  }
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async (input, init) =>
      Response.json(fixtureForRequest(input, init), {
        status:
          new URL(String(input), 'https://console.test').pathname ===
            '/api/v1/commands' && init?.method === 'POST'
            ? 201
            : 200,
      }),
  })

  const invoke = {
    'ade.list': () => client.ade.list(),
    'ade.detail': () => client.ade.detail(adeDetailFixture.device.id),
    'ade.forDevice': () =>
      client.ade.forDevice(
        adeDetailFixture.device.enrollment.active.agent.deviceId,
      ),
    'ade.forEnrolment': () =>
      client.ade.forEnrolment(
        adeDetailFixture.device.enrollment.active.enrolmentId,
      ),
    'appsCatalogue.read': () => client.appsCatalogue.read(),
    getMDMConfiguration: () =>
      client.getMDMConfiguration('88888888-8888-4888-8888-888888888888'),
    getMDMEnrolmentRebindRefusals: () => client.getMDMEnrolmentRebindRefusals(),
    approveMDMEnrolmentReturn: () =>
      client.approveMDMEnrolmentReturn(
        '11111111-1111-4111-8111-111111111111',
        ownerReadResponseFixtures.approveMDMEnrolmentReturn.requestId,
      ),
    getMDMEnrolments: () => client.getMDMEnrolments(),
    getMDMEnrolment: () =>
      client.getMDMEnrolment('11111111-1111-4111-8111-111111111111'),
    listCommands: () => client.listCommands(),
    createCommand: () =>
      client.createCommand({
        subcommand: 'info',
        targetEndpointIds: [deviceID],
        target: { kind: 'formula', identity: 'homebrew/core/tree' },
      }),
    listDevices: () => client.listDevices(),
    getDevice: () => client.getDevice(ownerDeviceFixture.id),
    getDeviceFacts: () => client.getDeviceFacts(deviceID),
    getDeviceMDM: () => client.getDeviceMDM(deviceID),
    getDeviceSecurityBaseline: () => client.getDeviceSecurityBaseline(deviceID),
    getMDMLinkSuggestions: () => client.getMDMLinkSuggestions(),
    reviewMDMLink: async () => {
      const [link] = (await client.getMDMLinkSuggestions()).items
      return client.reviewMDMLink(link!, link!.agents[0]!.deviceId)
    },
    getUncorrelatedMDMEnrolments: () => client.getUncorrelatedMDMEnrolments(),
    retireDevices: () =>
      client.retireDevices([deviceID], 'retirement-idempotency-key'),
    getHomebrewInventory: () => client.getHomebrewInventory(deviceID),
    getHomebrewCompliance: () => client.getHomebrewCompliance(deviceID),
    getFleetDiagnosticsLevels: () => client.getFleetDiagnosticsLevels(),
    listDiagnosticsOverrides: () => client.listDiagnosticsOverrides(),
    getDeviceDiagnosticsLevels: () =>
      client.getDeviceDiagnosticsLevels(deviceID),
    getHomebrewInventoryHistory: () =>
      client.getHomebrewInventoryHistory(deviceID),
    getHomebrewInventoryHistoryDiff: () =>
      client.getHomebrewInventoryHistoryDiff(
        deviceID,
        observationID,
        executionID,
      ),
    getPackageCurrentDevices: () =>
      client.getPackageCurrentDevices('formula', 'homebrew/core/tree'),
    getPackageHistory: () =>
      client.getPackageHistory('formula', 'homebrew/core/tree'),
    getFleetPackages: () => client.getFleetPackages('formula'),
    getFleetPackage: () =>
      client.getFleetPackage('formula', 'homebrew/core/tree'),
    listObservedTaps: () => client.listObservedTaps(),
    getLicenseRollups: () => client.getLicenseRollups(),
    getInvalidDeclarations: () =>
      client.getInvalidDeclarations(0, new AbortController().signal),
    getFleetDashboard: () => client.getFleetDashboard(),
    getHomebrewComplianceHistory: () =>
      client.getHomebrewComplianceHistory(deviceID),
    getDeviceTimeline: () => client.getDeviceTimeline(deviceID),
    getPackageAdoption: () => client.getPackageAdoption(deviceID),
    getPolicy: () => client.getPolicy(),
    getOIDCConnection: () => client.getOIDCConnection(),
    getAdmissionQuota: () => client.getAdmissionQuota(),
    getRetentionPolicy: () => client.getRetentionPolicy(),
    getRetentionPreview: () => client.getRetentionPreview(),
    getMaintenanceHealth: () => client.getMaintenanceHealth(),
    updateRetentionPolicy: () =>
      client.updateRetentionPolicy({
        expectedRevision: 1,
        rawEvidenceRetentionDays: 30,
        historyRetentionDays: 90,
        maintenanceCadenceSeconds: 3600,
        maintenanceBatchSize: 10,
      }),
  } satisfies Record<
    (typeof ownerApiOperationParserFixtureRegistry)[number]['operation'],
    () => Promise<unknown>
  >

  for (const entry of ownerApiOperationParserFixtureRegistry) {
    await assert.doesNotReject(invoke[entry.operation](), entry.operation)
  }
})

test('Owner response diagnostics name unexpected fields in the browser console', async () => {
  const diagnostics: unknown[][] = []
  const originalError = console.error
  console.error = (...values: unknown[]) => diagnostics.push(values)
  try {
    const client = createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () =>
        Response.json({ ...ownerDeviceFixture, unexpectedServerField: null }),
    })

    await assert.rejects(
      client.getDevice(ownerDeviceFixture.id),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  } finally {
    console.error = originalError
  }

  assert.deepEqual(diagnostics, [
    ['Owner API response contains unexpected field(s): unexpectedServerField'],
  ])
})

test('every strict Owner response parser is registered', () => {
  const source = readFileSync(
    new URL('../src/admin-api.ts', import.meta.url),
    'utf8',
  )
  const functions = [...source.matchAll(/^function (\w+)\([^\n]*\)[^{]*\{/gm)]
  const discovered = functions.flatMap((match, index) => {
    const parser = match[1]
    if (parser === 'exactResponseRecord' || parser === 'responseRecord')
      return []
    const body = source.slice(match.index, functions[index + 1]?.index)
    const exactCalls = (body.match(/\bexactResponseRecord\(/g) ?? []).length
    const responseCalls = (body.match(/\bresponseRecord\(/g) ?? []).length
    return exactCalls === 0 && responseCalls === 0
      ? []
      : [{ parser, exactCalls, responseCalls }]
  })

  assert.deepEqual(discovered, ownerApiExactKeyParserRegistry)
  assert.equal(
    (source.match(/\bexactResponseRecord\(/g) ?? []).length - 1,
    ownerApiExactKeyParserRegistry.reduce(
      (total, entry) => total + entry.exactCalls,
      0,
    ),
  )
  assert.equal(
    (source.match(/\bresponseRecord\(/g) ?? []).length - 2,
    ownerApiExactKeyParserRegistry.reduce(
      (total, entry) => total + entry.responseCalls,
      0,
    ),
  )
})

const deviceDetailResponses = {
  facts: {
    deviceId: deviceID,
    observationId: observationID,
    collectedAt: timestamp,
    acceptedAt: timestamp,
    facts: {
      hashRevision: 'brewmdm.device-facts/v1',
      collectedAt: timestamp,
      operatingSystem: { name: 'macOS', version: '25.0', build: '25A100' },
      hardware: {
        modelIdentifier: 'Mac15,6',
        marketingName: 'MacBook Pro',
        architecture: 'arm64',
        chip: 'Apple M3 Pro',
        physicalMemoryBytes: 18_000_000_000,
        storageCapacityBytes: 1_000_000_000_000,
        storageFreeBytes: 500_000_000_000,
        serialNumber: 'SERIAL',
      },
      runtime: {
        uptimeSeconds: 3600,
        lastBootAt: timestamp,
        locale: 'en_GB',
        timeZone: 'Europe/London',
      },
      security: {
        systemIntegrityProtectionEnabled: true,
        fileVaultEnabled: true,
        gatekeeperEnabled: true,
        firewallEnabled: false,
        secureBoot: 'full',
        xprotectVersion: '5294',
      },
    },
  },
  inventory: {
    deviceId: deviceID,
    collectedAt: timestamp,
    acceptedAt: timestamp,
    catalogueMetadata: [
      {
        kind: 'formula',
        identity: 'homebrew/core/tree',
        displayName: 'tree',
        description: null,
        homepage: null,
        availableVersion: null,
        availability: {
          platform: 'macos',
          architecture: 'arm64',
          status: 'no-bottle',
          bottleTag: null,
        },
      },
    ],
    catalogueMetadataComplete: true,
    items: [
      {
        kind: 'formula',
        tap: 'homebrew/core',
        token: 'tree',
        installedVersions: ['2.0.0'],
        currentVersion: '2.0.0',
        outdated: false,
      },
    ],
    itemsComplete: true,
    nextCursor: null,
  },
  compliance: {
    deviceId: deviceID,
    status: 'compliant',
    firstViolationAt: null,
    lastViolationAt: null,
    latestExecutionId: null,
    latestOutcome: null,
  },
  history: {
    deviceId: deviceID,
    items: [
      {
        observationId: observationID,
        collectedAt: timestamp,
        acceptedAt: timestamp,
        lastSeenCollectedAt: timestamp,
        lastSeenAcceptedAt: timestamp,
        agentVersion: '1.0.0',
        homebrewVersion: '4.0.0',
        workbrewVersion: null,
        projectionOutcome: 'baseline',
        changesComplete: true,
      },
    ],
    nextCursor: null,
  },
  diff: {
    deviceId: deviceID,
    fromObservationId: observationID,
    toObservationId: executionID,
    changesComplete: true,
    changes: [
      {
        kind: 'formula',
        identity: 'homebrew/core/tree',
        changeKind: 'added',
        beforeInstalledVersions: [],
        afterInstalledVersions: ['2.0.0'],
        beforeInstalledVersionCount: 0,
        afterInstalledVersionCount: 1,
        versionsComplete: true,
      },
    ],
    nextCursor: null,
  },
  current: {
    kind: 'formula',
    identity: 'homebrew/core/tree',
    items: [
      { deviceId: deviceID, deviceName: 'Mac', firstObservedAt: timestamp },
    ],
    nextCursor: null,
  },
  packageHistory: {
    kind: 'formula',
    identity: 'homebrew/core/tree',
    items: [
      {
        deviceId: deviceID,
        deviceName: 'Mac',
        observationId: observationID,
        changeKind: 'added',
        occurredAt: timestamp,
        beforeInstalledVersions: [],
        afterInstalledVersions: ['2.0.0'],
        beforeInstalledVersionCount: 0,
        afterInstalledVersionCount: 1,
        versionsComplete: true,
      },
    ],
    nextCursor: null,
  },
  complianceHistory: {
    deviceId: deviceID,
    items: [
      {
        executionId: executionID,
        operation: 'install',
        targetKind: 'formula',
        targetIdentity: 'homebrew/core/tree',
        effectiveRevision: 1,
        outcome: 'executed-contained',
        status: 'compliant',
        acceptedAt: timestamp,
      },
    ],
    nextCursor: null,
  },
  timeline: {
    deviceId: deviceID,
    items: [{ kind: 'check-in', occurredAt: timestamp }],
    nextCursor: null,
  },
} as const

function deviceDetailResponseForPath(path: string): unknown {
  if (path.includes('/history/diff')) return deviceDetailResponses.diff
  if (path.includes('/packages/history'))
    return deviceDetailResponses.packageHistory
  if (path.includes('/packages?')) return deviceDetailResponses.current
  if (path.includes('/compliance/homebrew/history'))
    return deviceDetailResponses.complianceHistory
  if (path.includes('/timeline')) return deviceDetailResponses.timeline
  if (path.includes('/inventory/homebrew/history'))
    return deviceDetailResponses.history
  if (path.includes('/inventory/homebrew'))
    return deviceDetailResponses.inventory
  return deviceDetailResponses.compliance
}

test('current Homebrew inventory rejects an unstructured successful response', async () => {
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async () => Response.json({}),
  })

  await assert.rejects(
    client.getHomebrewInventory('11111111-1111-4111-8111-111111111111', {}),
    (error: unknown) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
})

test('current inventory accepts and strictly validates catalogue availability', async () => {
  const cask = {
    kind: 'cask',
    identity: 'homebrew/cask/example',
    displayName: 'Example',
    description: null,
    homepage: null,
    availableVersion: null,
    availability: {
      platform: 'linux',
      architecture: 'x86_64',
      status: 'hard-refused',
      bottleTag: null,
    },
  } as const
  const response = {
    ...deviceDetailResponses.inventory,
    catalogueMetadata: [
      ...deviceDetailResponses.inventory.catalogueMetadata,
      cask,
      {
        ...cask,
        identity: 'homebrew/cask/macos-example',
        availability: {
          platform: 'macos',
          architecture: 'arm64',
          status: 'no-bottle',
          bottleTag: null,
        },
      },
    ],
  }
  const parsed = await createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async () => Response.json(response),
  }).getHomebrewInventory(deviceID)
  assert.deepEqual(parsed.catalogueMetadata[1]?.availability, cask.availability)

  const malformed = [
    {
      ...cask,
      availability: { ...cask.availability, platform: 'windows' },
    },
    {
      ...cask,
      availability: { ...cask.availability, status: 'no-bottle' },
    },
    {
      ...cask,
      availability: { ...cask.availability, unexpected: true },
    },
  ]
  for (const entry of malformed) {
    await assert.rejects(
      createOwnerApiClient({
        cookies: () => csrfCookie,
        fetch: async () =>
          Response.json({
            ...response,
            catalogueMetadata: [entry],
          }),
      }).getHomebrewInventory(deviceID),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

test('current policy round-trips its closed nullable administrator contact', async () => {
  const policy = {
    policy: {
      id: observationID,
      revision: 1,
      activatedAt: timestamp,
      activatedByOwnerUserId: executionID,
      administratorContact: { email: 'it-support@example.com' },
      formulae: {
        admission: 'open',
        allowed: [],
        required: [],
        prohibited: [],
      },
      casks: {
        admission: 'open',
        allowed: [],
        required: [],
        prohibited: [],
      },
      forbiddenLicences: ['GPL-3.0-only'],
      forbiddenPackages: [
        { kind: 'formula', identity: 'homebrew/core/example' },
      ],
      allowedTaps: ['homebrew/core'],
      tapTrustTerms: [],
    },
  }
  const set = await createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async () => Response.json(policy),
  }).getPolicy()
  const cleared = await createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async () =>
      Response.json({
        policy: { ...policy.policy, administratorContact: null },
      }),
  }).getPolicy()

  assert.deepEqual(set.policy.administratorContact, {
    email: 'it-support@example.com',
  })
  assert.deepEqual(set.policy.forbiddenPackages, [
    { kind: 'formula', identity: 'homebrew/core/example' },
  ])
  assert.equal(cleared.policy.administratorContact, null)
})

test('invalid declaration pages reject unknown fields and inconsistent counts', async () => {
  const page = ownerReadResponseFixtures.getInvalidDeclarations
  for (const malformed of [
    { ...page, total: 0 },
    { ...page, items: [] },
    { ...page, items: [{ ...page.items[0], extra: true }] },
    { ...page, items: [{ ...page.items[0], class: 'unknown' }] },
    { ...page, items: [{ ...page.items[0], focusKey: 'incomplete' }] },
    { ...page, items: [{ ...page.items[0], focusKey: null }] },
  ]) {
    await assert.rejects(
      createOwnerApiClient({
        cookies: () => csrfCookie,
        fetch: async () => Response.json(malformed),
      }).getInvalidDeclarations(0, new AbortController().signal),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

test('dashboard rejects malformed present declaration pointers without requiring one', async () => {
  const tile = {
    invalid: 1,
    observedAt: timestamp,
    firstIdentifier: 'test.invalid',
  }
  const evidence = {
    enrolmentId: '55555555-5555-4555-8555-555555555555',
    observedAt: '2025-01-01T00:00:00.123456Z',
    focusKey: 'a'.repeat(64),
  }
  const liveness = {
    current: 0,
    stale: 0,
    neverSeen: null,
    retired: 0,
    observedAt: null,
  }
  const read = (mdmDeclarations: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () => Response.json({ liveness, mdmDeclarations }),
    }).getFleetDashboard()
  assert.deepEqual((await read(tile)).mdmDeclarations, tile)
  assert.deepEqual(
    (await read({ ...tile, firstInvalid: evidence })).mdmDeclarations
      ?.firstInvalid,
    evidence,
  )
  const unicodeTile = { ...tile, firstIdentifier: '😀'.repeat(128) }
  assert.deepEqual((await read(unicodeTile)).mdmDeclarations, unicodeTile)
  for (const firstInvalid of [
    null,
    { ...evidence, focusKey: 'A'.repeat(64) },
    { ...evidence, enrolmentId: 'unknown' },
    { ...evidence, observedAt: 'today' },
    { ...evidence, reportId: 'private' },
  ]) {
    await assert.rejects(() => read({ ...tile, firstInvalid }))
  }
  await assert.rejects(() =>
    read({ ...tile, firstIdentifier: null, firstInvalid: evidence }),
  )
})

test('current policy reads authored offsets without accepting a device requirement', async () => {
  const section = {
    admission: 'open',
    allowed: [],
    required: [],
    prohibited: [],
  }
  const document = {
    id: observationID,
    revision: 1,
    activatedAt: timestamp,
    activatedByOwnerUserId: executionID,
    administratorContact: null,
    formulae: { ...section, required: ['homebrew/core/hello'] },
    casks: section,
    forbiddenLicences: [],
    forbiddenPackages: [],
    allowedTaps: [],
    tapTrustTerms: [],
  }
  const get = (policy: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () => Response.json({ policy }),
    }).getPolicy()
  assert.equal((await get(document)).policy.upgradeSafety, undefined)
  const rule = {
    package: { kind: 'formula', identity: 'homebrew/core/hello' },
    targetVersion: '2.0.0',
    blockingBehavior: 'proceed',
    blockingProcesses: [],
  }
  const withRule = (entry: unknown) => ({
    ...document,
    upgradeSafety: {
      quietHours: {
        startMinute: 60,
        endMinute: 120,
        timeZone: 'Europe/London',
      },
      packages: [entry],
    },
  })
  for (const offset of [0, null]) {
    const view = await get(withRule({ ...rule, deadlineOffsetSeconds: offset }))
    assert.equal(
      view.policy.upgradeSafety?.packages[0]?.deadlineOffsetSeconds,
      offset,
    )
  }
  for (const entry of [
    rule,
    { ...rule, deadlineOffsetSeconds: 0.5 },
    { ...rule, deadlineOffsetSeconds: 0, deadlineAt: 0 },
  ]) {
    await assert.rejects(
      get(withRule(entry)),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

test('dashboard and package drill-through reads use closed truthful filters', async () => {
  const calls: string[] = []
  const dashboard = {
    outdatedPackages: {
      count: 1,
      observedAt: timestamp,
      packages: [
        { kind: 'formula', identity: 'homebrew/core/tree', deviceCount: 1 },
      ],
    },
    agentReleaseMismatch: { count: 1, observedAt: timestamp },
    liveness: {
      current: 1,
      stale: 0,
      neverSeen: null,
      retired: 0,
      observedAt: timestamp,
    },
    policyDeviation: { count: 0, observedAt: null },
    operations: {
      running: 1,
      queued: 0,
      recentlyFailed: 2,
      completedFailures: { count: 1, observedAt: timestamp },
      observedAt: timestamp,
      latestFailure: {
        operationId: '55555555-5555-4555-8555-555555555555',
        observedAt: '2025-01-01T00:00:00Z',
      },
    },
  } as const
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async (input) => {
      const path = String(input)
      calls.push(path)
      if (path === '/api/v1/dashboard') return Response.json(dashboard)
      if (path.includes('/detail?'))
        return Response.json({
          kind: 'formula',
          identity: 'homebrew/core/tree',
          devices: [
            {
              deviceId: deviceID,
              deviceName: 'Mac',
              installedVersions: ['2.0.0'],
              outdated: true,
              currentVersion: '2.1.0',
              installation: 'explicit',
              asOf: timestamp,
            },
          ],
          truncated: false,
        })
      return Response.json({
        items: [
          {
            kind: 'formula',
            identity: 'homebrew/core/tree',
            devicesInstalled: 2,
            outdatedDevices: 1,
            dependencyCount: 3,
            dependentCount: 4,
            installation: 'explicit',
            asOf: timestamp,
          },
        ],
        truncated: false,
      })
    },
  })

  for (const completedFailures of [
    { count: -1, observedAt: timestamp },
    { count: 1, observedAt: null },
    { count: 1, observedAt: timestamp, extra: true },
  ]) {
    await assert.rejects(
      createOwnerApiClient({
        cookies: () => csrfCookie,
        fetch: async () =>
          Response.json({
            ...dashboard,
            operations: { ...dashboard.operations, completedFailures },
          }),
      }).getFleetDashboard(),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
  assert.deepEqual(await client.getFleetDashboard(), dashboard)
  await client.getFleetPackages('formula', 'homebrew/core/tree', true)
  await client.getFleetPackage('formula', 'homebrew/core/tree', true)
  assert.deepEqual(calls, [
    '/api/v1/dashboard',
    '/api/v1/inventory/homebrew/package-rollups?kind=formula&search=homebrew%2Fcore%2Ftree&outdated=true',
    '/api/v1/inventory/homebrew/package-rollups/detail?kind=formula&identity=homebrew%2Fcore%2Ftree&outdated=true',
  ])

  await assert.rejects(
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () =>
        Response.json({
          ...dashboard,
          liveness: { ...dashboard.liveness, neverSeen: 'unknown' },
        }),
    }).getFleetDashboard(),
    (error: unknown) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
  await assert.rejects(
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () => Response.json({ items: [] }),
    }).getFleetPackages('formula'),
    (error: unknown) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
  await assert.rejects(
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () =>
        Response.json({ kind: 'formula', identity: 'tree', devices: [] }),
    }).getFleetPackage('formula', 'tree'),
    (error: unknown) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
})

test('diagnostics level controls observe the effective source, including group, raise closed levels, and clear each override route', async () => {
  const calls: Array<[RequestInfo | URL, RequestInit | undefined]> = []
  const diagnostics = {
    levels: { daemon: 'debug', containment: 'info', rootHelper: 'error' },
    issuedAt: 1786064400,
    expiresAt: 1786068000,
    source: 'group',
  } as const
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async (input, init) => {
      calls.push([input, init])
      if (init?.method === 'GET')
        return Response.json(
          input === '/api/v1/diagnostics-levels'
            ? { ...diagnostics, source: 'fleet' }
            : diagnostics,
        )
      return new Response(null, { status: 204 })
    },
  })

  const effective = await client.getDeviceDiagnosticsLevels(deviceID)
  assert.deepEqual(effective, diagnostics)
  await client.getFleetDiagnosticsLevels()
  await client.setDeviceDiagnosticsLevels(deviceID, {
    levels: diagnostics.levels,
    expiresInSeconds: 3600,
  })
  await client.setFleetDiagnosticsLevels({
    levels: diagnostics.levels,
    expiresInSeconds: 60,
  })
  await client.clearDeviceDiagnosticsLevels(deviceID)
  await client.clearFleetDiagnosticsLevels()

  assert.equal(calls[0]?.[0], `/api/v1/devices/${deviceID}/diagnostics-levels`)
  assert.equal(calls[2]?.[1]?.method, 'PUT')
  assert.deepEqual(JSON.parse(String(calls[2]?.[1]?.body)), {
    levels: diagnostics.levels,
    expiresInSeconds: 3600,
  })
  assert.equal(calls[3]?.[0], '/api/v1/diagnostics-levels')
  assert.equal(calls[3]?.[1]?.method, 'PUT')
  assert.equal(calls[4]?.[0], `/api/v1/devices/${deviceID}/diagnostics-levels`)
  assert.equal(calls[4]?.[1]?.method, 'DELETE')
  assert.equal(calls[5]?.[0], '/api/v1/diagnostics-levels')
  assert.equal(calls[5]?.[1]?.method, 'DELETE')
})

test('diagnostics override client keeps group and device cursors separate and uses authorised group write route', async () => {
  const calls: Array<[string, RequestInit | undefined]> = []
  const cursor = '11111111-1111-4111-8111-111111111111'
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async (input, init) => {
      calls.push([String(input), init])
      if (init?.method === 'PUT') return new Response(null, { status: 204 })
      return Response.json({
        groups: [],
        devices: [],
        nextGroupCursor: null,
        nextDeviceCursor: null,
      })
    },
  })
  const page = await client.listDiagnosticsOverrides(cursor)
  assert.deepEqual(page.groups, [])
  assert.equal(
    calls[0]?.[0],
    `/api/v1/diagnostics-levels/overrides?groupAfter=${cursor}`,
  )
  await client.setGroupDiagnosticsLevels(cursor, {
    levels: { daemon: 'error', containment: 'info', rootHelper: 'debug' },
    expiresInSeconds: 60,
  })
  assert.equal(
    calls[1]?.[0],
    `/api/v1/device-groups/${cursor}/diagnostics-levels`,
  )
  assert.equal(calls[1]?.[1]?.method, 'PUT')
  assert.equal(
    new Headers(calls[1]?.[1]?.headers).has('Idempotency-Key'),
    false,
  )
})

test('DeviceDetail reads accept only closed successful response shapes', async () => {
  const reads: Array<{
    readonly response: unknown
    readonly malformed: unknown
    readonly call: (
      client: ReturnType<typeof createOwnerApiClient>,
    ) => Promise<unknown>
  }> = [
    {
      response: deviceDetailResponses.facts,
      malformed: {
        ...deviceDetailResponses.facts,
        facts: {
          ...deviceDetailResponses.facts.facts,
          hardware: {
            ...deviceDetailResponses.facts.facts.hardware,
            architecture: 'ppc',
          },
        },
      },
      call: (client) => client.getDeviceFacts(deviceID),
    },
    {
      response: deviceDetailResponses.inventory,
      malformed: {
        ...deviceDetailResponses.inventory,
        items: [
          { ...deviceDetailResponses.inventory.items[0], unexpected: true },
        ],
      },
      call: (client) => client.getHomebrewInventory(deviceID, {}),
    },
    {
      response: deviceDetailResponses.compliance,
      malformed: { ...deviceDetailResponses.compliance, status: 'unknown' },
      call: (client) => client.getHomebrewCompliance(deviceID),
    },
    {
      response: deviceDetailResponses.history,
      malformed: {
        ...deviceDetailResponses.history,
        items: [
          { ...deviceDetailResponses.history.items[0], collectedAt: 'never' },
        ],
      },
      call: (client) => client.getHomebrewInventoryHistory(deviceID),
    },
    {
      response: deviceDetailResponses.diff,
      malformed: {
        ...deviceDetailResponses.diff,
        changes: [
          {
            ...deviceDetailResponses.diff.changes[0],
            beforeInstalledVersionCount: -1,
          },
        ],
      },
      call: (client) =>
        client.getHomebrewInventoryHistoryDiff(
          deviceID,
          observationID,
          executionID,
        ),
    },
    {
      response: deviceDetailResponses.current,
      malformed: {
        ...deviceDetailResponses.current,
        items: [
          { ...deviceDetailResponses.current.items[0], deviceId: 'not-a-uuid' },
        ],
      },
      call: (client) =>
        client.getPackageCurrentDevices('formula', 'homebrew/core/tree'),
    },
    {
      response: deviceDetailResponses.packageHistory,
      malformed: {
        ...deviceDetailResponses.packageHistory,
        items: [
          {
            ...deviceDetailResponses.packageHistory.items[0],
            versionsComplete: true,
            afterInstalledVersionCount: 2,
          },
        ],
      },
      call: (client) =>
        client.getPackageHistory('formula', 'homebrew/core/tree'),
    },
    {
      response: deviceDetailResponses.complianceHistory,
      malformed: {
        ...deviceDetailResponses.complianceHistory,
        items: [
          {
            ...deviceDetailResponses.complianceHistory.items[0],
            effectiveRevision: 0,
          },
        ],
      },
      call: (client) => client.getHomebrewComplianceHistory(deviceID),
    },
    {
      response: deviceDetailResponses.timeline,
      malformed: {
        ...deviceDetailResponses.timeline,
        items: [
          { ...deviceDetailResponses.timeline.items[0], kind: 'unexpected' },
        ],
      },
      call: (client) => client.getDeviceTimeline(deviceID),
    },
  ]

  for (const { response, malformed, call } of reads) {
    await call(
      createOwnerApiClient({
        cookies: () => csrfCookie,
        fetch: async () => Response.json(response),
      }),
    )
    await assert.rejects(
      call(
        createOwnerApiClient({
          cookies: () => csrfCookie,
          fetch: async () => Response.json(malformed),
        }),
      ),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
  await assert.rejects(
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () => Response.json({}),
    }).updateRetentionPolicy({
      expectedRevision: 1,
      rawEvidenceRetentionDays: 30,
      historyRetentionDays: 0,
      maintenanceCadenceSeconds: 3600,
      maintenanceBatchSize: 1000,
    }),
    (error: unknown) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
})

test('device facts preserve absent privacy collection separately from undetermined grants', async () => {
  const extended = {
    ...deviceDetailResponses.facts,
    facts: {
      ...deviceDetailResponses.facts.facts,
      security: {
        ...deviceDetailResponses.facts.facts.security,
        daemonPrivacyGrants: {
          fullDiskAccess: 'granted',
          appManagement: 'undetermined',
        },
      },
      configurationProfiles: [
        {
          identifier: 'app.brewmdm.example',
          uuid: '44444444-4444-4444-8444-444444444444',
          displayName: null,
          organization: null,
          installedAt: null,
          scope: 'device',
        },
      ],
    },
  }
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async () => Response.json(extended),
  })
  const result = await client.getDeviceFacts(deviceID)
  const facts = result.facts
  if ('platform' in facts && facts.platform === 'linux')
    throw new Error('expected a Mac record')
  assert.equal(
    facts.security.daemonPrivacyGrants?.appManagement,
    'undetermined',
  )
  assert.equal(facts.configurationProfiles?.length, 1)

  await assert.rejects(
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () =>
        Response.json({
          ...extended,
          facts: {
            ...extended.facts,
            security: {
              ...extended.facts.security,
              daemonPrivacyGrants: {
                fullDiskAccess: 'granted',
                appManagement: 'unknown',
              },
            },
          },
        }),
    }).getDeviceFacts(deviceID),
    (error: unknown) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
})

test('device facts accept exact v1 or v2 records and keep prefix omission distinct', async () => {
  const read = (body: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () => Response.json(body),
    }).getDeviceFacts(deviceID)
  const base = deviceDetailResponses.facts
  const v2 = (facts: Record<string, unknown>) => ({
    ...base,
    facts: { ...base.facts, hashRevision: 'brewmdm.device-facts/v2', ...facts },
  })
  const dual = await read(
    v2({
      homebrewPrefixObservations: {
        optHomebrew: 'present',
        usrLocal: 'present',
      },
    }),
  )
  assert.equal(dual.facts.hashRevision, 'brewmdm.device-facts/v2')
  assert.deepEqual(
    dual.facts.hashRevision === 'brewmdm.device-facts/v2'
      ? dual.facts.homebrewPrefixObservations
      : null,
    { optHomebrew: 'present', usrLocal: 'present' },
  )
  const omitted = await read(v2({}))
  assert.equal('homebrewPrefixObservations' in omitted.facts, false)
  for (const body of [
    {
      ...base,
      facts: {
        ...base.facts,
        homebrewPrefixObservations: {
          optHomebrew: 'present',
          usrLocal: 'present',
        },
      },
    },
    {
      ...base,
      facts: { ...base.facts, hashRevision: 'brewmdm.device-facts/v999' },
    },
    v2({ homebrewPrefixObservations: null }),
    v2({ homebrewPrefixObservations: { optHomebrew: 'present' } }),
    v2({
      homebrewPrefixObservations: { optHomebrew: 'present', usrLocal: 'maybe' },
    }),
    v2({
      homebrewPrefixObservations: {
        optHomebrew: 'present',
        usrLocal: 'absent',
        path: '/usr/local',
      },
    }),
  ]) {
    await assert.rejects(
      read(body),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

test('device facts read the closed Mac v3 branch with its native fields', async () => {
  const base = deviceDetailResponses.facts
  const read = (facts: Record<string, unknown>) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () => Response.json({ ...base, facts }),
    }).getDeviceFacts(deviceID)
  const v3 = { ...base.facts, hashRevision: 'brewmdm.device-facts/v3' }
  const prefixPair = { optHomebrew: 'present', usrLocal: 'undetermined' }
  const mac = {
    ...v3,
    platform: 'macos',
    homebrewPrefixObservations: prefixPair,
  }
  assert.deepEqual((await read(mac)).facts, mac)
  const omitted = await read({ ...v3, platform: 'macos' })
  assert.equal('homebrewPrefixObservations' in omitted.facts, false)
  for (const facts of [
    v3,
    { ...mac, platform: 'linux' },
    { ...mac, platform: null },
    { ...mac, operatingSystem: { name: 'Linux', version: '26', build: 'A' } },
    { ...mac, homebrewPrefixObservations: null },
    { ...mac, security: { ...base.facts.security, kernelLockdown: 'unknown' } },
    { ...base.facts, platform: 'macos' },
  ]) {
    await assert.rejects(
      read(facts),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

// Canonical macOS device-facts V4 response body from protocol #306 (CLT observations).
const macDeviceFactsV4 = JSON.parse(
  readFileSync(
    new URL('./fixtures/device-facts-macos-v4.json', import.meta.url),
    'utf8',
  ),
) as Record<string, unknown> & {
  commandLineTools: Record<string, unknown>
}

const macDeviceFactsV4Envelope = {
  ...deviceDetailResponses.facts,
  collectedAt: macDeviceFactsV4.collectedAt,
  acceptedAt: '2030-01-02T12:00:01Z',
}

const readMacDeviceFactsV4 = (facts: unknown) =>
  createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async () => Response.json({ ...macDeviceFactsV4Envelope, facts }),
  }).getDeviceFacts(deviceID)

test('device facts read the exact Mac v4 head without rewriting shared observations', async () => {
  const facts = macDeviceFactsV4
  const response = await readMacDeviceFactsV4(facts)
  assert.deepEqual(response, { ...macDeviceFactsV4Envelope, facts })

  const omitted = { ...facts }
  delete omitted.configurationProfiles
  delete omitted.homebrewPrefixObservations
  assert.deepEqual((await readMacDeviceFactsV4(omitted)).facts, omitted)

  const extended = {
    ...facts,
    configurationProfiles: [
      {
        identifier: 'com.example.profile',
        uuid: '44444444-4444-4444-8444-444444444444',
        displayName: null,
        organization: null,
        installedAt: null,
        scope: 'device',
      },
    ],
    security: {
      ...(facts.security as Record<string, unknown>),
      daemonPrivacyGrants: {
        fullDiskAccess: 'denied',
        appManagement: 'undetermined',
      },
    },
  }
  assert.deepEqual((await readMacDeviceFactsV4(extended)).facts, extended)

  for (const commandLineTools of [
    { ...facts.commandLineTools, version: null },
    { ...facts.commandLineTools, version: '00027' },
    ...['not-installed', 'incomplete', 'undetermined'].map((state) => ({
      state,
      version: null,
      path: null,
    })),
  ]) {
    const variant = { ...facts, commandLineTools }
    assert.deepEqual((await readMacDeviceFactsV4(variant)).facts, variant)
  }
})

test('device facts refuse malformed Mac v4 without legacy fallback', async () => {
  const { commandLineTools: tools, ...withoutTools } = macDeviceFactsV4
  const withTools = (commandLineTools: unknown) => ({
    ...withoutTools,
    commandLineTools,
  })
  for (const [name, facts] of Object.entries({
    'missing tools': withoutTools,
    'null tools': withTools(null),
    'array instead of tools': withTools([]),
    'extra tools key': withTools({ ...tools, error: 'dummy' }),
    'missing tools version': withTools({
      state: tools.state,
      path: tools.path,
    }),
    'missing tools path': withTools({
      state: tools.state,
      version: tools.version,
    }),
    'unknown tools state': withTools({ ...tools, state: 'unknown' }),
    'non-string version': withTools({ ...tools, version: 27 }),
    'non-dotted-numeric version': withTools({ ...tools, version: '27..0' }),
    'trailing newline version': withTools({ ...tools, version: '27.0\n' }),
    'non-ASCII digit': withTools({ ...tools, version: '２７.０' }),
    'forged installed path': withTools({ ...tools, path: '/usr/local/bin' }),
    'null installed path': withTools({ ...tools, path: null }),
    'non-installed with version': withTools({
      state: 'not-installed',
      version: '27',
      path: null,
    }),
    'non-installed with path': withTools({
      ...tools,
      state: 'incomplete',
      version: null,
    }),
    'wrong platform': { ...macDeviceFactsV4, platform: 'linux' },
    'missing platform': { ...macDeviceFactsV4, platform: undefined },
    'wrong OS': {
      ...macDeviceFactsV4,
      operatingSystem: { name: 'Linux', version: '27', build: 'A' },
    },
    'legacy with tools': {
      ...macDeviceFactsV4,
      hashRevision: 'brewmdm.device-facts/v3',
    },
    'unknown revision': {
      ...macDeviceFactsV4,
      hashRevision: 'brewmdm.device-facts/v5',
    },
    'unexpected facts key': { ...macDeviceFactsV4, posture: 'unknown' },
    'null prefix pair': {
      ...macDeviceFactsV4,
      homebrewPrefixObservations: null,
    },
    'null profiles': { ...macDeviceFactsV4, configurationProfiles: null },
  })) {
    await assert.rejects(
      readMacDeviceFactsV4(facts),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
      name,
    )
  }
})

test('MDM device reads bind the endpoint and reject an untrusted correlation summary', async () => {
  const readTimestamp = '2026-09-06T12:00:00Z'
  const mdmObservationID = '55555555-5555-4555-8555-555555555555'
  const response = {
    deviceId: deviceID,
    agent: {
      observationId: mdmObservationID,
      collectedAt: readTimestamp,
      acceptedAt: readTimestamp,
      profiles: { status: 'observed', items: [] },
      privacyGrants: {
        status: 'observed',
        fullDiskAccess: 'granted',
        appManagement: 'undetermined',
      },
    },
    mdm: {
      status: 'observed',
      modelIdentifier: 'Mac15,6',
      operatingSystem: 'macos',
      osVersion: '26.0',
      supportFlags: [
        { code: 'unsupported_os_floor', minimumOSVersion: '27.0' },
      ],
      profiles: {
        status: 'observed',
        items: [
          {
            identifier: 'app.brewmdm.enrollment',
            uuid: '44444444-4444-4444-8444-444444444444',
            displayName: 'BrewMDM enrolment',
            organization: 'BrewMDM',
            managed: true,
            source: 'enrolment',
          },
        ],
      },
      correlation: {
        status: 'high',
        confidence: 'high',
        evidence: {
          basis: 'complete-current-tuple',
          tuple: 'complete',
        },
        evaluatedAt: readTimestamp,
      },
      fileVault: {
        state: 'escrow_pending',
        recoverable: false,
        anomalyOpen: false,
        revealedSinceRotation: false,
        rotationIntervalMonths: null,
        nextRotationDueAt: null,
        rotationOverdue: false,
      },
      declarative: {
        status: 'observed',
        channels: [
          {
            enrolmentId: '66666666-6666-4666-8666-666666666666',
            channel: 'device',
            enabled: true,
            enabledAt: readTimestamp,
            enabledBy: 'owner',
            enabledByDisplayName: null,
            supervisionKnown: true,
            supervised: true,
            preSyncRefusal: { refused: false, reason: null },
            agentPackages: [],
            capabilities: 'advertised',
            manifestWithheld: false,
            manifestRecomputeFailedAt: null,
            assignedCount: 0,
            lastReportAt: readTimestamp,
            lastFullReportAt: readTimestamp,
            drift: 'unreported',
            declarations: [
              {
                identifier: 'com.example.drift',
                class: 'configuration',
                state: 'stale-token',
                active: true,
                valid: 'valid',
                reasonCodes: ['server-token-mismatch'],
              },
            ],
            receipts: [],
            statusFacts: [],
            inventoryFacts: [],
            deviceFacts: JSON.parse(
              readFileSync(
                new URL(
                  '../../internal/httpapi/testdata/device-mdm-read/all-states-200.json',
                  import.meta.url,
                ),
                'utf8',
              ),
            ).mdm.declarative.channels[1].deviceFacts,
          },
        ],
      },
    },
  }
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async () => Response.json(response),
  })
  const result = await client.getDeviceMDM(deviceID)
  assert.equal(result.mdm.correlation?.confidence, 'high')
  assert.equal(result.agent?.privacyGrants.appManagement, 'undetermined')
  // Drift is classified on the server and arrives as a state word only.
  assert.equal(
    result.mdm.declarative.channels[0]?.declarations[0]?.state,
    'stale-token',
  )

  // A fleet.read response never carries a declaration server token. The parser
  // is exact-key, so a server that started sending one again is refused.
  for (const leaked of ['sentToken', 'reportedToken']) {
    await assert.rejects(
      createOwnerApiClient({
        cookies: () => csrfCookie,
        fetch: async () =>
          Response.json({
            ...response,
            mdm: {
              ...response.mdm,
              declarative: {
                ...response.mdm.declarative,
                channels: [
                  {
                    ...response.mdm.declarative.channels[0],
                    declarations: [
                      {
                        ...response.mdm.declarative.channels[0]!
                          .declarations[0],
                        [leaked]: 'a'.repeat(64),
                      },
                    ],
                  },
                ],
              },
            },
          }),
      }).getDeviceMDM(deviceID),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }

  await assert.rejects(
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () =>
        Response.json({
          ...response,
          mdm: {
            ...response.mdm,
            correlation: {
              ...response.mdm.correlation,
              evidence: { basis: 'serial-only', tuple: 'complete' },
            },
          },
        }),
    }).getDeviceMDM(deviceID),
    (error: unknown) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )

  await assert.rejects(
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () =>
        Response.json({
          ...response,
          mdm: {
            ...response.mdm,
            declarative: {
              ...response.mdm.declarative,
              unexpectedServerField: null,
            },
          },
        }),
    }).getDeviceMDM(deviceID),
    (error: unknown) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
  // A device that has not reported its capabilities is still served the last
  // evaluated manifest: it is withheld only when nothing in it is sent.
  const withChannel = (channel: Record<string, unknown>) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () =>
        Response.json({
          ...response,
          mdm: {
            ...response.mdm,
            declarative: {
              ...response.mdm.declarative,
              channels: [
                { ...response.mdm.declarative.channels[0], ...channel },
              ],
            },
          },
        }),
    }).getDeviceMDM(deviceID)
  const listed = {
    identifier: 'com.example.listed',
    class: 'configuration',
    state: 'pending',
    active: null,
    valid: null,
    reasonCodes: [],
  }
  const unlisted = {
    ...listed,
    state: 'unexpected',
    active: true,
    valid: 'valid',
  }
  for (const [manifestWithheld, declarations] of [
    [false, [listed]],
    [false, [listed, unlisted]],
    [true, [unlisted]],
    [true, []],
  ] as const) {
    const channel = {
      capabilities: 'not-reported',
      assignedCount: 1,
      declarations,
    }
    const read = await withChannel({ ...channel, manifestWithheld })
    assert.equal(
      read.mdm.declarative.channels[0]?.manifestWithheld,
      manifestWithheld,
    )
    await assert.rejects(
      withChannel({ ...channel, manifestWithheld: !manifestWithheld }),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
  // BMC-0385: the verdict carries the scheduled rotation interval, the next
  // due instant and whether it is overdue, consistently or not at all.
  const withRotation = (fileVault: Record<string, unknown>) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () =>
        Response.json({
          ...response,
          mdm: {
            ...response.mdm,
            fileVault: { ...response.mdm.fileVault, ...fileVault },
          },
        }),
    }).getDeviceMDM(deviceID)
  const rotationAction = {
    deviceChannelId: 'mac-channel',
    available: true,
    reason: null,
    state: null,
  }
  const rotationRead = await createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async () =>
      Response.json({
        ...response,
        mdm: { ...response.mdm, fileVaultRotation: rotationAction },
      }),
  }).getDeviceMDM(deviceID)
  assert.deepEqual(rotationRead.mdm.fileVaultRotation, rotationAction)
  for (const invalid of [
    { ...rotationAction, available: false },
    { ...rotationAction, state: 'in_flight' },
    { ...rotationAction, state: 'executed' },
    { ...rotationAction, deviceChannelId: '' },
    { ...rotationAction, recoveryKey: 'must-not-be-returned' },
  ]) {
    await assert.rejects(
      createOwnerApiClient({
        cookies: () => csrfCookie,
        fetch: async () =>
          Response.json({
            ...response,
            mdm: { ...response.mdm, fileVaultRotation: invalid },
          }),
      }).getDeviceMDM(deviceID),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
  const scheduled = await withRotation({
    state: 'escrowed_verified',
    recoverable: true,
    rotationIntervalMonths: 6,
    nextRotationDueAt: '2027-05-01T12:00:00Z',
    rotationOverdue: true,
  })
  assert.equal(scheduled.mdm.fileVault?.rotationIntervalMonths, 6)
  assert.equal(
    scheduled.mdm.fileVault?.nextRotationDueAt,
    '2027-05-01T12:00:00Z',
  )
  assert.equal(scheduled.mdm.fileVault?.rotationOverdue, true)
  const unescrowed = await withRotation({ rotationIntervalMonths: 3 })
  assert.equal(unescrowed.mdm.fileVault?.nextRotationDueAt, null)
  for (const inconsistent of [
    { rotationIntervalMonths: 0 },
    { rotationIntervalMonths: 1.5 },
    { rotationIntervalMonths: '6' },
    { nextRotationDueAt: '2027-05-01T12:00:00Z' },
    { rotationIntervalMonths: 6, nextRotationDueAt: 'soon' },
    { rotationOverdue: true },
    { rotationOverdue: null },
    { rotationIntervalMonths: undefined },
  ]) {
    await assert.rejects(
      withRotation(inconsistent),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

test('FileVault rotation uses the existing non-idempotent POST and binds the queued receipt to its channel', async () => {
  const channel = 'fixture/mac channel'
  const receipt = {
    rotationId: deviceID,
    deviceChannelId: channel,
    enrolmentId: deviceID,
    commandUuid: deviceID,
    fromGeneration: 1,
    state: 'queued',
    requestedAt: '2026-09-06T12:00:00Z',
    expiresAt: '2027-08-01T00:00:00Z',
  }
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async (input, init) => {
      assert.equal(
        String(input),
        '/api/v1/mdm/filevault/devices/fixture%2Fmac%20channel/recovery-key/rotations',
      )
      assert.equal(init?.method, 'POST')
      assert.equal(init?.body, '{}')
      assert.equal(
        new Headers(init?.headers).get('Content-Type'),
        'application/json',
      )
      assert.equal(new Headers(init?.headers).get('X-CSRF-Token'), 'csrf-token')
      assert.equal(new Headers(init?.headers).get('Idempotency-Key'), null)
      assert.equal(init?.credentials, 'same-origin')
      return Response.json(receipt, { status: 202 })
    },
  })
  assert.deepEqual(await client.rotateFileVaultKey(channel), receipt)
  for (const invalid of [
    { ...receipt, deviceChannelId: 'other' },
    { ...receipt, state: 'completed' },
    { ...receipt, recoveryKey: 'must-not-be-returned' },
  ]) {
    await assert.rejects(
      createOwnerApiClient({
        cookies: () => csrfCookie,
        fetch: async () => Response.json(invalid, { status: 202 }),
      }).rotateFileVaultKey(channel),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

test('MDM device reads accept mdm.lockState and still refuse unknown or malformed members', async () => {
  const fixture = (ownerReadResponseFixtures as Record<string, unknown>)
    .getDeviceMDM as { mdm: Record<string, unknown> }
  // The shared fixture is an unavailable MDM source; lock state needs an observed one.
  const base = {
    ...fixture,
    mdm: {
      status: 'observed',
      modelIdentifier: null,
      operatingSystem: null,
      osVersion: null,
      supportFlags: [],
      profiles: { status: 'observed', items: [] },
      correlation: {
        status: 'high',
        confidence: 'high',
        evidence: { basis: 'complete-current-tuple', tuple: 'complete' },
        evaluatedAt: '2026-10-29T09:00:00Z',
      },
      declarative: { status: 'observed', channels: [] },
      fileVault: {
        state: 'escrow_pending',
        recoverable: false,
        anomalyOpen: false,
        revealedSinceRotation: false,
        rotationIntervalMonths: null,
        nextRotationDueAt: null,
        rotationOverdue: false,
      },
    },
  }
  const report = (support: string, reason: string | null) => ({
    support,
    reason,
    enabled: null,
    observedAt: null,
  })
  const lockState = {
    recoveryLock: report('supported', null),
    activationLock: {
      ...report('supported', null),
      enabled: true,
      observedAt: '2026-10-29T09:00:00.123456Z',
      bypassEscrow: { support: 'unsupported', reason: 'supervision-required' },
    },
    evidence: {
      platform: 'macos',
      appleSilicon: true,
      supervised: false,
      enrolmentMode: 'device',
      ade: false,
    },
  }
  const read = (value: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () =>
        Response.json({ ...base, mdm: { ...base.mdm, lockState: value } }),
    }).getDeviceMDM(deviceID)

  const result = await read(lockState)
  assert.equal(
    (result.mdm as { lockState?: { recoveryLock: { support: string } } })
      .lockState?.recoveryLock.support,
    'supported',
  )
  // The field stays optional: the server omits it for an unobserved device.
  await createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async () => Response.json(base),
  }).getDeviceMDM(deviceID)

  // An unavailable MDM source carries no lock state.
  await assert.rejects(
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () =>
        Response.json({
          ...base,
          mdm: {
            ...fixture.mdm,
            status: 'unavailable',
            modelIdentifier: null,
            operatingSystem: null,
            osVersion: null,
            supportFlags: [],
            profiles: { status: 'unavailable', items: [] },
            correlation: null,
            declarative: { status: 'unavailable', channels: [] },
            fileVault: null,
            lockState,
          },
        }),
    }).getDeviceMDM(deviceID),
    (error: unknown) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )

  for (const bad of [
    { ...lockState, extra: true },
    { ...lockState, recoveryLock: { ...lockState.recoveryLock, extra: 1 } },
    { ...lockState, recoveryLock: report('maybe', null) },
    {
      ...lockState,
      recoveryLock: { ...report('supported', null), observedAt: 'yesterday' },
    },
    {
      ...lockState,
      activationLock: { ...lockState.activationLock, bypassEscrow: undefined },
    },
    {
      ...lockState,
      activationLock: {
        ...lockState.activationLock,
        bypassEscrow: { support: 'unsupported', reason: null, extra: 1 },
      },
    },
    { ...lockState, evidence: { ...lockState.evidence, ade: null } },
  ]) {
    await assert.rejects(
      read(bad),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

test('uncorrelated MDM enrolments reject trusted-correlation states', async () => {
  const readTimestamp = '2026-09-06T12:00:00Z'
  const response = {
    enrolments: [
      {
        modelIdentifier: 'Mac15,6',
        operatingSystem: 'macos',
        osVersion: '26.0',
        supportFlags: [
          { code: 'unsupported_os_floor', minimumOSVersion: '27.0' },
        ],
        correlation: {
          status: 'uncorrelated',
          confidence: 'none',
          evidence: {
            basis: 'current-correlation-evaluation',
            tuple: 'unavailable',
          },
          evaluatedAt: readTimestamp,
        },
      },
    ],
  }
  const result = await createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async () => Response.json(response),
  }).getUncorrelatedMDMEnrolments()
  assert.equal(result[0]?.correlation.status, 'uncorrelated')

  await assert.rejects(
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () =>
        Response.json({
          enrolments: [
            {
              ...response.enrolments[0],
              correlation: {
                ...response.enrolments[0].correlation,
                status: 'high',
                confidence: 'high',
              },
            },
          ],
        }),
    }).getUncorrelatedMDMEnrolments(),
    (error: unknown) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
})

test('MDM enrolment list sends the closed state filter and refuses rows of another state', async () => {
  const listed = ownerReadResponseFixtures.getMDMEnrolments
  const row = listed.enrolments[0]!
  const cursor = '33333333-3333-4333-8333-333333333333'
  const requested: string[] = []
  const read = (
    query: Parameters<
      ReturnType<typeof createOwnerApiClient>['getMDMEnrolments']
    >[0],
    page: unknown,
  ) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async (input) => {
        requested.push(String(input))
        return Response.json(page)
      },
    }).getMDMEnrolments(query)
  const page = (state: string) => ({
    ...listed,
    enrolments: [{ ...row, state }],
  })

  // The default list sends no parameter at all.
  await read(undefined, listed)
  await read({ state: 'active' }, listed)
  await read({ cursor }, { ...listed, nextCursor: null })
  await read({ state: 'checked-out' }, page('checked-out'))
  await read({ state: 'disabled', cursor }, page('disabled'))
  await read({ state: 'retired' }, page('retired'))
  const all = await read({ state: 'all' }, page('checked-out'))
  assert.equal(all.enrolments[0]?.state, 'checked-out')
  assert.deepEqual(
    requested.map((url) => url.replace(/^.*?(?=\/api\/)/, '')),
    [
      '/api/v1/mdm/enrolments',
      '/api/v1/mdm/enrolments',
      `/api/v1/mdm/enrolments?cursor=${cursor}`,
      '/api/v1/mdm/enrolments?state=checked-out',
      `/api/v1/mdm/enrolments?state=disabled&cursor=${cursor}`,
      '/api/v1/mdm/enrolments?state=retired',
      '/api/v1/mdm/enrolments?state=all',
    ],
  )

  // A server that ignored the filter is an invalid response.
  for (const [query, wrong] of [
    [undefined, 'checked-out'],
    [{ state: 'active' as const }, 'disabled'],
    [{ state: 'checked-out' as const }, 'active'],
    [{ state: 'disabled' as const }, 'checked-out'],
  ] as const)
    await assert.rejects(
      read(query, page(wrong)),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
})

test('MDM enrolment reads require an exact APNs observation and keep false distinct from null', async () => {
  const list = ownerReadResponseFixtures.getMDMEnrolments
  const detail = ownerReadResponseFixtures.getMDMEnrolment
  const row = list.enrolments[0]!
  const unobserved = {
    lastOutcome: null,
    lastOutcomeAt: null,
    contactAfterAcceptance: null,
  }
  const accepted = {
    lastOutcome: 'accepted',
    lastOutcomeAt: timestamp,
    contactAfterAcceptance: false,
  }
  const rejected = {
    lastOutcome: 'rejected',
    lastOutcomeAt: timestamp,
    contactAfterAcceptance: null,
  }
  for (const view of ['list', 'detail'] as const) {
    const read = async (apns: unknown) => {
      const client = createOwnerApiClient({
        cookies: () => csrfCookie,
        fetch: async () =>
          Response.json(
            view === 'list'
              ? { ...list, enrolments: [{ ...row, apns }] }
              : { ...detail, enrolment: { ...detail.enrolment, apns } },
          ),
      })
      return view === 'list'
        ? (await client.getMDMEnrolments()).enrolments[0]?.apns
        : (await client.getMDMEnrolment(detail.enrolment.enrolmentId)).enrolment
            .apns
    }
    for (const invalid of [
      undefined,
      null,
      {},
      { ...unobserved, lastOutcomeAt: timestamp },
      { ...accepted, lastOutcome: 'delivered' },
      { ...accepted, lastOutcomeAt: null },
      { ...accepted, lastOutcomeAt: '2026-08-08' },
      { ...accepted, contactAfterAcceptance: null },
      { ...accepted, contactAfterAcceptance: 'false' },
      { ...rejected, contactAfterAcceptance: false },
      { ...rejected, reasonClass: 'routing' },
    ]) {
      await assert.rejects(
        read(invalid),
        (error: unknown) =>
          error instanceof ConsoleAPIError &&
          error.cause.kind === 'invalid-response',
      )
    }
    for (const valid of [
      unobserved,
      accepted,
      { ...accepted, contactAfterAcceptance: true },
      rejected,
      { ...rejected, lastOutcome: 'certificate_alarm' },
    ]) {
      assert.deepEqual(await read(valid), valid)
    }
  }
})

test('the declaration drift read accepts only known verdicts and forward continuation', async () => {
  const cursor = '11111111-1111-4111-8111-111111111111'
  const item = {
    enrolmentId: '22222222-2222-4222-8222-222222222222',
    channel: 'device',
    verdict: 'drifting',
    assignedCount: 1,
    lastReportAt: null,
  }
  const page = {
    readAt: timestamp,
    items: [item],
    nextCursor: item.enrolmentId,
  }
  const read = (value: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async (input, init) => {
        assert.equal(
          String(input),
          `/api/v1/mdm/declaration-drift?cursor=${cursor}`,
        )
        const headers = new Headers(init?.headers)
        assert.equal(headers.get('X-CSRF-Token'), 'csrf-token')
        assert.equal(headers.has('Content-Type'), false)
        return Response.json(value)
      },
    }).getMDMDeclarationDrift(cursor)

  assert.deepEqual(await read(page), page)
  for (const invalid of [
    { ...page, nextCursor: cursor },
    { ...page, items: [] },
    { ...page, items: [item, item] },
    { ...page, items: [{ ...item, enrolmentId: cursor }] },
    { ...page, items: [{ ...item, verdict: 'unknown' }] },
    { ...page, items: [{ ...item, channel: 'other' }] },
  ]) {
    await assert.rejects(
      read(invalid),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

test('refused re-enrolments preserve real targets, timed holds and sparse continuation without accepting raw audit data', async () => {
  const fixture = ownerReadResponseFixtures.getMDMEnrolmentRebindRefusals
  const read = (value: unknown, cursor?: string) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async (input, init) => {
        assert.equal(
          String(input),
          '/api/v1/mdm/enrolment-rebind-refusals' +
            (cursor === undefined ? '' : `?cursor=${cursor}`),
        )
        assert.equal(
          new Headers(init?.headers).get('X-CSRF-Token'),
          'csrf-token',
        )
        assert.equal(new Headers(init?.headers).has('Content-Type'), false)
        return Response.json(value)
      },
    }).getMDMEnrolmentRebindRefusals(cursor)
  const accepted = await read(fixture)
  assert.equal(accepted.refusals[1]?.enrolmentId, null)
  const enrolmentId = '11111111-1111-4111-8111-111111111111'
  const requestId = '33333333-3333-4333-8333-333333333333'
  const pending = {
    subjectId: enrolmentId,
    subjectKind: 'enrolment',
    enrolmentId,
    reason: 'approval-required',
    requestId,
    approvalState: 'pending',
    lastRefusedAt: '2026-01-01T10:00:00Z',
    expiresAt: '2026-01-02T10:00:00Z',
    channelHold: null,
  }
  const second = {
    ...pending,
    requestId: '44444444-4444-4444-8444-444444444444',
  }
  const returns = await read({ refusals: [pending, second], nextCursor: null })
  assert.deepEqual(returns.refusals, [pending, second])
  await assert.rejects(read({ refusals: [pending, pending], nextCursor: null }))
  await createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async (input, init) => {
      assert.equal(
        String(input),
        `/api/v1/mdm/enrolment-rebind-requests/${requestId}/approve`,
      )
      assert.equal(init?.method, 'POST')
      assert.equal(new Headers(init?.headers).get('Idempotency-Key'), requestId)
      assert.equal(init?.body, JSON.stringify({ enrolmentId }))
      return Response.json(ownerReadResponseFixtures.approveMDMEnrolmentReturn)
    },
  }).approveMDMEnrolmentReturn(enrolmentId, requestId)
  await read({ refusals: [], nextCursor: 'b'.repeat(64) }, 'a'.repeat(64))
  for (const changed of [
    { ...fixture.refusals[1], subjectKind: 'unknown' },
    { ...fixture.refusals[1], enrolmentId: 'not-a-uuid' },
    { ...fixture.refusals[1], reason: 'raw-error' },
    { ...fixture.refusals[1], certificateSha256: 'private-digest' },
    { ...fixture.refusals[1], channelHold: { state: 'held', heldUntil: null } },
    {
      ...fixture.refusals[1],
      channelHold: { state: 'awaiting-token-update', heldUntil: null },
    },
    { ...fixture.refusals[0], enrolmentId: null },
  ])
    await assert.rejects(
      read({ ...fixture, refusals: [changed] }),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  await assert.rejects(
    read({ refusals: [], nextCursor: 'a'.repeat(64) }, 'a'.repeat(64)),
  )
})

test('re-enrolment approval rejects invalid receipts and refused requests', async () => {
  const receipt = ownerReadResponseFixtures.approveMDMEnrolmentReturn
  const enrolmentId = '11111111-1111-4111-8111-111111111111'
  const approve = (status: number, body: unknown) =>
    lifecycleClient(status, body).client.approveMDMEnrolmentReturn(
      enrolmentId,
      receipt.requestId,
    )
  for (const invalid of [
    { ...receipt, requestId: enrolmentId },
    { ...receipt, schemaVersion: 2 },
    { schemaVersion: 1 },
    { ...receipt, unexpectedServerField: true },
  ]) {
    await assert.rejects(
      approve(200, invalid),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
  for (const status of [403, 409, 429]) {
    await assert.rejects(
      approve(status, receipt),
      (error: unknown) =>
        error instanceof OwnerApiError && error.status === status,
    )
  }
})

test('DeviceDetail reads reject responses for different resource coordinates', async () => {
  const otherDeviceID = '44444444-4444-4444-8444-444444444444'
  const otherObservationID = '55555555-5555-4555-8555-555555555555'
  const mismatches: Array<{
    readonly response: unknown
    readonly call: (
      client: ReturnType<typeof createOwnerApiClient>,
    ) => Promise<unknown>
  }> = [
    {
      response: { ...deviceDetailResponses.facts, deviceId: otherDeviceID },
      call: (client) => client.getDeviceFacts(deviceID),
    },
    {
      response: {
        ...ownerDeviceFixture,
        id: otherDeviceID,
        livenessEvaluation,
      },
      call: (client) => client.getDevice(ownerDeviceFixture.id),
    },
    {
      response: { ...deviceDetailResponses.inventory, deviceId: otherDeviceID },
      call: (client) => client.getHomebrewInventory(deviceID),
    },
    {
      response: {
        ...deviceDetailResponses.compliance,
        deviceId: otherDeviceID,
      },
      call: (client) => client.getHomebrewCompliance(deviceID),
    },
    {
      response: { ...deviceDetailResponses.history, deviceId: otherDeviceID },
      call: (client) => client.getHomebrewInventoryHistory(deviceID),
    },
    {
      response: { ...deviceDetailResponses.diff, deviceId: otherDeviceID },
      call: (client) =>
        client.getHomebrewInventoryHistoryDiff(
          deviceID,
          observationID,
          executionID,
        ),
    },
    {
      response: {
        ...deviceDetailResponses.diff,
        fromObservationId: otherObservationID,
      },
      call: (client) =>
        client.getHomebrewInventoryHistoryDiff(
          deviceID,
          observationID,
          executionID,
        ),
    },
    {
      response: {
        ...deviceDetailResponses.diff,
        toObservationId: otherObservationID,
      },
      call: (client) =>
        client.getHomebrewInventoryHistoryDiff(
          deviceID,
          observationID,
          executionID,
        ),
    },
    {
      response: { ...deviceDetailResponses.current, kind: 'cask' },
      call: (client) =>
        client.getPackageCurrentDevices('formula', 'homebrew/core/tree'),
    },
    {
      response: {
        ...deviceDetailResponses.current,
        identity: 'homebrew/core/jq',
      },
      call: (client) =>
        client.getPackageCurrentDevices('formula', 'homebrew/core/tree'),
    },
    {
      response: { ...deviceDetailResponses.packageHistory, kind: 'cask' },
      call: (client) =>
        client.getPackageHistory('formula', 'homebrew/core/tree'),
    },
    {
      response: {
        ...deviceDetailResponses.packageHistory,
        identity: 'homebrew/core/jq',
      },
      call: (client) =>
        client.getPackageHistory('formula', 'homebrew/core/tree'),
    },
    {
      response: {
        ...deviceDetailResponses.complianceHistory,
        deviceId: otherDeviceID,
      },
      call: (client) => client.getHomebrewComplianceHistory(deviceID),
    },
    {
      response: { ...deviceDetailResponses.timeline, deviceId: otherDeviceID },
      call: (client) => client.getDeviceTimeline(deviceID),
    },
  ]

  for (const { response, call } of mismatches) {
    await assert.rejects(
      call(
        createOwnerApiClient({
          cookies: () => csrfCookie,
          fetch: async () => Response.json(response),
        }),
      ),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

test('console workspace reads reject malformed successful envelopes', async () => {
  const listDevice = ownerDeviceFixture
  const device = { ...listDevice, livenessEvaluation }
  await assert.rejects(
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () =>
        Response.json({ ...device, endpointUpdateVariant: 'future' }),
    }).getDevice(ownerDeviceFixture.id),
    (error: unknown) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
  const policy = {
    policy: {
      id: observationID,
      revision: 1,
      activatedAt: timestamp,
      activatedByOwnerUserId: executionID,
      administratorContact: { email: 'it-support@example.com' },
      formulae: {
        admission: 'allowlist',
        allowed: ['homebrew/core/tree'],
        required: [],
        prohibited: [],
      },
      casks: {
        admission: 'allowlist',
        allowed: [],
        required: [],
        prohibited: [],
      },
      forbiddenLicences: ['GPL-3.0-only'],
      forbiddenPackages: [
        { kind: 'formula', identity: 'homebrew/core/example' },
      ],
      allowedTaps: ['homebrew/core'],
      tapTrustTerms: [],
    },
  }
  const oidc = {
    connection: {
      issuer: 'https://identity.example.test',
      clientId: 'client',
      redirectUri: 'https://console.example.test/callback',
      jitEnabled: false,
      revision: 1,
      secretReferenceConfigured: true,
    },
  }
  const quota = {
    items: [
      { surface: 'oidc-authorization', state: 'available', retryAt: null },
    ],
    usage: [
      {
        scope: 'account-email-sends',
        consumption: 1,
        ceiling: 2,
        windowEndsAt: null,
      },
    ],
  }
  const retentionPolicy = {
    rawEvidenceRetentionDays: 30,
    historyRetentionDays: 0,
    maintenanceCadenceSeconds: 3600,
    maintenanceBatchSize: 1000,
    revision: 1,
  }
  const retention = { policy: retentionPolicy }
  const preview = {
    policy: retentionPolicy,
    items: [
      {
        retentionClass: 'raw-inventory-evidence',
        cutoffAt: timestamp,
        affectedCount: 1,
      },
    ],
  }
  const reads: Array<{
    readonly response: unknown
    readonly malformed: unknown
    readonly call: (
      client: ReturnType<typeof createOwnerApiClient>,
    ) => Promise<unknown>
  }> = [
    {
      response: { items: [listDevice], nextCursor: null, livenessEvaluation },
      malformed: { items: [{}], nextCursor: null, livenessEvaluation },
      call: (client) => client.listDevices(),
    },
    {
      response: device,
      malformed: { ...device, authorityStatus: 'unknown' },
      call: (client) => client.getDevice(ownerDeviceFixture.id),
    },
    {
      response: policy,
      malformed: {
        policy: {
          ...policy.policy,
          administratorContact: { email: 'it-support@example.com', name: 'IT' },
        },
      },
      call: (client) => client.getPolicy(),
    },
    {
      response: oidc,
      malformed: { connection: { ...oidc.connection, revision: 0 } },
      call: (client) => client.getOIDCConnection(),
    },
    {
      response: quota,
      malformed: { ...quota, usage: [{ ...quota.usage[0], consumption: -1 }] },
      call: (client) => client.getAdmissionQuota(),
    },
    {
      response: retention,
      malformed: { policy: { ...retentionPolicy, maintenanceBatchSize: -1 } },
      call: (client) => client.getRetentionPolicy(),
    },
    {
      response: preview,
      malformed: {
        ...preview,
        items: [{ ...preview.items[0], cutoffAt: 'never' }],
      },
      call: (client) => client.getRetentionPreview(),
    },
  ]
  for (const { response, malformed, call } of reads) {
    await call(
      createOwnerApiClient({
        cookies: () => csrfCookie,
        fetch: async () => Response.json(response),
      }),
    )
    await assert.rejects(
      call(
        createOwnerApiClient({
          cookies: () => csrfCookie,
          fetch: async () => Response.json(malformed),
        }),
      ),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

test('device summaries accept only the closed stored platform discriminator', async () => {
  const summary = {
    ...ownerDeviceFixture,
    name: 'Platform endpoint',
    livenessEvaluation,
  } as const

  // A Linux summary has no build and always names its distribution.
  const linux = {
    ...summary,
    platform: 'linux',
    facts: {
      ...ownerDeviceFixture.facts,
      osVersion: '13',
      osBuild: '',
      distributionId: 'debian',
    },
  }
  for (const response of [{ ...summary, platform: 'macos' }, linux]) {
    const parsed = await createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () => Response.json(response),
    }).getDevice(ownerDeviceFixture.id)
    assert.equal(parsed.platform, response.platform)
  }

  const malformed = [
    { ...summary, platform: 'linux' },
    { ...linux, platform: 'macos' },
    (() => {
      const { platform: _platform, ...withoutPlatform } = summary
      return withoutPlatform
    })(),
    { ...summary, platform: 'windows' },
    { ...summary, unexpected: true },
  ]
  for (const response of malformed) {
    await assert.rejects(
      createOwnerApiClient({
        cookies: () => csrfCookie,
        fetch: async () => Response.json(response),
      }).getDevice(ownerDeviceFixture.id),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

test('retired device details bind retirement to revoked authority at the same timestamp', async () => {
  const retiredAt = '2026-08-08T09:00:00Z'
  const retired = {
    ...ownerDeviceFixture,
    name: 'Retired Mac',
    authorityStatus: 'revoked',
    liveness: null,
    createdAt: '2026-08-01T10:00:00Z',
    revokedAt: retiredAt,
    retiredAt,
    retiredByOwnerUserId: executionID,
    livenessEvaluation,
  }
  await createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async () => Response.json(retired),
  }).getDevice(ownerDeviceFixture.id)
  await assert.rejects(
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () =>
        Response.json({ ...retired, revokedAt: '2026-08-08T08:59:59Z' }),
    }).getDevice(ownerDeviceFixture.id),
    (error: unknown) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
})

test('device workspace keeps a trusted selection when inventory has not reported yet', async () => {
  const device = {
    ...ownerDeviceFixture,
    name: 'Fresh Mac',
    lastSeenAt: '2026-08-05T18:00:00Z',
    createdAt: '2026-08-05T18:00:00Z',
    enrollmentApprovalSource: 'interactive' as const,
    approvingOwnerUserId: '22222222-2222-4222-8222-222222222222',
    endpointUpdateVariant: 'production' as const,
  }
  const compliance = {
    deviceId: device.id,
    status: 'not-evaluated' as const,
    firstViolationAt: null,
    lastViolationAt: null,
    latestExecutionId: null,
    latestOutcome: null,
  }
  const workspace = await loadDeviceWorkspace(
    {
      getDevice: async () => device,
      getHomebrewInventory: async () => {
        throw new OwnerApiError(404)
      },
      getHomebrewCompliance: async () => compliance,
      getHomebrewInventoryHistory: async () => ({
        deviceId: device.id,
        items: [],
        nextCursor: null,
      }),
      getHomebrewComplianceHistory: async () => ({
        deviceId: device.id,
        items: [],
        nextCursor: null,
      }),
      getDeviceTimeline: async () => ({
        deviceId: device.id,
        items: [],
        nextCursor: null,
      }),
    },
    device.id,
  )

  assert.equal(workspace.device, device)
  assert.equal(workspace.inventory, null)
  assert.equal(workspace.inventoryState, 'absent')
  assert.equal(workspace.compliance, compliance)
  assert.equal(workspace.complianceState, 'ready')
  assert.equal(workspace.complianceFailureStatus, null)
})

test('device workspace retains the bounded compliance failure status', async () => {
  const device = {
    ...ownerDeviceFixture,
    name: 'Mac',
    lastSeenAt: '2026-08-05T18:00:00Z',
    createdAt: '2026-08-05T18:00:00Z',
    endpointUpdateVariant: 'production' as const,
  }
  const workspace = await loadDeviceWorkspace(
    {
      getDevice: async () => device,
      getHomebrewInventory: async () => {
        throw new OwnerApiError(404)
      },
      getHomebrewCompliance: async () => {
        throw new OwnerApiError(503)
      },
      getHomebrewInventoryHistory: async () => ({
        deviceId: device.id,
        items: [],
        nextCursor: null,
      }),
      getHomebrewComplianceHistory: async () => ({
        deviceId: device.id,
        items: [],
        nextCursor: null,
      }),
      getDeviceTimeline: async () => ({
        deviceId: device.id,
        items: [],
        nextCursor: null,
      }),
    },
    device.id,
  )
  assert.equal(workspace.complianceState, 'failed')
  assert.equal(workspace.complianceFailureStatus, 503)
})

test('fleet-depth reads use the frozen history and timeline paths', async () => {
  const calls: Array<RequestInfo | URL> = []
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async (input) => {
      calls.push(input)
      return Response.json(deviceDetailResponseForPath(String(input)))
    },
  })
  const id = '11111111-1111-4111-8111-111111111111'
  const earlier = '22222222-2222-4222-8222-222222222222'
  const later = '33333333-3333-4333-8333-333333333333'
  await Promise.all([
    client.getHomebrewInventoryHistory(id),
    client.getHomebrewInventoryHistoryDiff(id, earlier, later, 'diff cursor'),
    client.getPackageCurrentDevices(
      'formula',
      'homebrew/core/tree',
      'current cursor',
    ),
    client.getPackageHistory('formula', 'homebrew/core/tree', 'history cursor'),
    client.getHomebrewComplianceHistory(id),
    client.getDeviceTimeline(id),
  ])
  assert.deepEqual(calls, [
    `/api/v1/devices/${id}/inventory/homebrew/history`,
    `/api/v1/devices/${id}/inventory/homebrew/history/diff?fromObservationId=${earlier}&toObservationId=${later}&cursor=diff+cursor`,
    '/api/v1/inventory/homebrew/packages?kind=formula&identity=homebrew%2Fcore%2Ftree&cursor=current+cursor',
    '/api/v1/inventory/homebrew/packages/history?kind=formula&identity=homebrew%2Fcore%2Ftree&cursor=history+cursor',
    `/api/v1/devices/${id}/compliance/homebrew/history`,
    `/api/v1/devices/${id}/timeline`,
  ])
})

test('device reads use the paired CSRF proof and exact cursor route', async () => {
  const calls: Array<[RequestInfo | URL, RequestInit | undefined]> = []
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async (input, init) => {
      calls.push([input, init])
      return Response.json({ items: [], nextCursor: null, livenessEvaluation })
    },
  })

  await client.listDevices('cursor/with punctuation')

  assert.equal(calls.length, 1)
  assert.equal(
    calls[0]?.[0],
    '/api/v1/devices?cursor=cursor%2Fwith%20punctuation',
  )
  assert.equal(calls[0]?.[1]?.credentials, 'same-origin')
  assert.equal(
    new Headers(calls[0]?.[1]?.headers).get('X-CSRF-Token'),
    'csrf-token',
  )
  assert.equal(new Headers(calls[0]?.[1]?.headers).has('Content-Type'), false)
})

test('device list queries omit empty controls instead of sending invalid markers', async () => {
  const calls: Array<RequestInfo | URL> = []
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async (input) => {
      calls.push(input)
      return Response.json({ items: [], nextCursor: null, livenessEvaluation })
    },
  })

  await client.listDevices({
    search: '',
    sort: 'createdAt',
    direction: 'desc',
    filters: { placement: '', license: '' },
  })

  await client.listDevices('')

  assert.equal(calls[0], '/api/v1/devices?sort=createdAt&direction=desc')
  assert.equal(calls[1], '/api/v1/devices')
})

test('device retirement sends one sorted exact list with a caller-retained idempotency key', async () => {
  const first = '11111111-1111-4111-8111-111111111111'
  const second = '22222222-2222-4222-8222-222222222222'
  const owner = '33333333-3333-4333-8333-333333333333'
  const calls: Array<[RequestInfo | URL, RequestInit | undefined]> = []
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async (input, init) => {
      calls.push([input, init])
      return Response.json({
        messageType: 'device-retirement-result',
        protocolVersion: 1,
        receipt: {
          schemaVersion: 1,
          retirementId: '44444444-4444-4444-8444-444444444444',
          retiredByOwnerUserId: owner,
          committedAt: 1786064400,
          publicState: 'retired',
          members: [
            { deviceId: first, authorityVersion: 2 },
            { deviceId: second, authorityVersion: 3 },
          ],
        },
      })
    },
  })

  const result = await client.retireDevices(
    [second, first],
    'stable-retirement-key',
  )
  assert.equal(result.receipt.members.length, 2)
  assert.equal(calls[0]?.[0], '/api/v1/device-retirements')
  assert.equal(calls[0]?.[1]?.method, 'POST')
  assert.equal(
    new Headers(calls[0]?.[1]?.headers).get('Idempotency-Key'),
    'stable-retirement-key',
  )
  assert.deepEqual(JSON.parse(String(calls[0]?.[1]?.body)), {
    deviceIds: [first, second],
  })
})

test('device retirement rejects dishonest receipts and non-canonical selections', async () => {
  const first = '11111111-1111-4111-8111-111111111111'
  const second = '22222222-2222-4222-8222-222222222222'
  const response = {
    messageType: 'device-retirement-result',
    protocolVersion: 1,
    receipt: {
      schemaVersion: 1,
      retirementId: '44444444-4444-4444-8444-444444444444',
      retiredByOwnerUserId: '33333333-3333-4333-8333-333333333333',
      committedAt: 1786064400,
      publicState: 'retired',
      members: [
        { deviceId: second, authorityVersion: 3 },
        { deviceId: first, authorityVersion: 2 },
      ],
    },
  }
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async () => Response.json(response),
  })
  await assert.rejects(
    client.retireDevices([second, first], 'stable-retirement-key'),
    (error: unknown) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
  await assert.rejects(
    client.retireDevices([first, first], 'stable-retirement-key'),
    (error: unknown) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
  await assert.rejects(
    client.retireDevices([first.toUpperCase()], 'stable-retirement-key'),
    (error: unknown) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
})

test('Homebrew compliance read uses its exact privacy-minimal route', async () => {
  const calls: Array<[RequestInfo | URL, RequestInit | undefined]> = []
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async (input, init) => {
      calls.push([input, init])
      return Response.json({
        deviceId: '11111111-1111-4111-8111-111111111111',
        status: 'non-compliant',
        firstViolationAt: '2026-08-05T12:00:00Z',
        lastViolationAt: '2026-08-05T12:00:00Z',
        latestExecutionId: '11111111-1111-4111-8111-111111111111',
        latestOutcome: 'containment-breach',
      })
    },
  })

  await client.getHomebrewCompliance('11111111-1111-4111-8111-111111111111')

  assert.equal(
    calls[0]?.[0],
    '/api/v1/devices/11111111-1111-4111-8111-111111111111/compliance/homebrew',
  )
  assert.equal(calls[0]?.[1]?.method, 'GET')
  assert.equal(calls[0]?.[1]?.credentials, 'same-origin')
  assert.equal(
    new Headers(calls[0]?.[1]?.headers).get('X-CSRF-Token'),
    'csrf-token',
  )
  assert.equal(new Headers(calls[0]?.[1]?.headers).has('Content-Type'), false)
})

test('Wave 4 reads leave Origin browser-owned while supplying the paired CSRF proof', async () => {
  const calls: Array<[RequestInfo | URL, RequestInit | undefined]> = []
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async (input, init) => {
      calls.push([input, init])
      return Response.json(
        input === '/api/v1/oidc/connection'
          ? { connection: null }
          : { items: [], usage: [] },
      )
    },
  })

  await client.getOIDCConnection()
  await client.getAdmissionQuota()

  for (const [, init] of calls) {
    const headers = new Headers(init?.headers)
    assert.equal(headers.get('X-CSRF-Token'), 'csrf-token')
    assert.equal(headers.has('Origin'), false)
    assert.equal(headers.has('Content-Type'), false)
  }
})

test('policy activation sends the administrator contact and an idempotency key', async () => {
  const calls: Array<[RequestInfo | URL, RequestInit | undefined]> = []
  const request: PolicyActivationRequest = {
    expectedRevision: 0,
    formulae: { admission: 'open', allowed: [], required: [], prohibited: [] },
    casks: {
      admission: 'allowlist',
      allowed: ['homebrew/cask/example'],
      required: [],
      prohibited: [],
    },
    administratorContact: { email: 'it-support@example.com' },
  }
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    idempotencyKey: () => 'activation-key',
    fetch: async (input, init) => {
      calls.push([input, init])
      return Response.json({
        status: 'activated',
        receipt: {
          policyId: '11111111-1111-4111-8111-111111111111',
          revision: 1,
          activatedAt: '2026-08-04T12:00:00Z',
          activatedByOwnerUserId: '22222222-2222-4222-8222-222222222222',
        },
      })
    },
  })

  await client.activatePolicy(request)

  assert.equal(calls[0]?.[0], '/api/v1/policy/activate')
  assert.equal(calls[0]?.[1]?.method, 'POST')
  assert.equal(
    new Headers(calls[0]?.[1]?.headers).get('Content-Type'),
    'application/json',
  )
  assert.equal(
    new Headers(calls[0]?.[1]?.headers).get('Idempotency-Key'),
    'activation-key',
  )
  assert.deepEqual(JSON.parse(String(calls[0]?.[1]?.body)), request)
})

test('missing CSRF proof and fixed server failures do not expose response content', async () => {
  const missingCSRF = createOwnerApiClient({ cookies: () => '' })
  await assert.rejects(missingCSRF.getPolicy(), OwnerApiError)

  const failedRequest = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async () => Response.json({ error: 'forbidden' }, { status: 403 }),
  })
  await assert.rejects(failedRequest.getPolicy(), OwnerApiError)
})

test('Owner API requests preserve AbortError cancellation', async () => {
  const cancellation = new DOMException('superseded', 'AbortError')
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async () => {
      throw cancellation
    },
  })

  await assert.rejects(
    client.getPolicy(),
    (error: unknown) => error === cancellation,
  )
})

test('Owner API failures preserve safe server cause, retry policy, and request id', async () => {
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async () =>
      Response.json(
        {
          error: 'forbidden',
          cause: 'This session is not permitted to perform this action.',
          retryable: false,
          requestId: 'owner-request-1',
        },
        { status: 403, headers: { 'X-Request-ID': 'header-request-1' } },
      ),
  })

  await assert.rejects(
    client.getPolicy(),
    (error: unknown) =>
      error instanceof OwnerApiError &&
      error.status === 403 &&
      error.failure instanceof ConsoleAPIError &&
      error.failure.cause.kind === 'http-status' &&
      error.failure.cause.code === 'forbidden' &&
      error.failure.cause.retryable === false &&
      error.failure.cause.requestId === 'owner-request-1',
  )
})

test('missing session proof and HTTP 401 invalidate the shared Owner session', async () => {
  let invalidations = 0
  const missingCSRF = createOwnerApiClient({
    cookies: () => '',
    onUnauthenticated: () => {
      invalidations += 1
    },
  })
  await assert.rejects(missingCSRF.getPolicy(), OwnerApiError)

  const expired = createOwnerApiClient({
    cookies: () => csrfCookie,
    onUnauthenticated: () => {
      invalidations += 1
    },
    fetch: async () =>
      Response.json({ error: 'unauthenticated' }, { status: 401 }),
  })
  await assert.rejects(expired.getPolicy(), OwnerApiError)

  assert.equal(invalidations, 2)
})

test('an owner read answered 401 reports the session signal by default', async () => {
  const { subscribeUnauthenticated } =
    await import('../src/lib/session-signal.ts')
  let reports = 0
  const unsubscribe = subscribeUnauthenticated(() => {
    reports += 1
  })
  try {
    const expired = createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () =>
        Response.json({ error: 'unauthenticated' }, { status: 401 }),
    })
    await assert.rejects(expired.getPolicy(), OwnerApiError)
    assert.equal(reports, 1)

    const forbidden = createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () => Response.json({ error: 'forbidden' }, { status: 403 }),
    })
    await assert.rejects(forbidden.getPolicy(), OwnerApiError)
    assert.equal(reports, 1, 'a 403 never reports the session signal')
  } finally {
    unsubscribe()
  }
})

test('quota visibility keeps its fixed Owner route and retired auth mutations are absent', async () => {
  const calls: Array<[RequestInfo | URL, RequestInit | undefined]> = []
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async (input, init) => {
      calls.push([input, init])
      return Response.json({
        items: [
          { surface: 'oidc-authorization', state: 'available', retryAt: null },
        ],
        usage: [],
      })
    },
  })

  for (const retired of [
    'configureOIDCConnection',
    'rotateOIDCConnection',
    'createInvitation',
    'resendInvitation',
  ]) {
    assert.equal(retired in client, false, retired)
  }

  await client.getAdmissionQuota()

  assert.equal(calls[0]?.[0], '/api/v1/admission/quotas')
  assert.equal(calls[0]?.[1]?.method, 'GET')
  assert.equal(new Headers(calls[0]?.[1]?.headers).has('Content-Type'), false)
})

test('retention controls use one revisioned Owner resource and exact idempotency', async () => {
  const calls: Array<[RequestInfo | URL, RequestInit | undefined]> = []
  const update: RetentionPolicyUpdateRequest = {
    expectedRevision: 3,
    rawEvidenceRetentionDays: 45,
    historyRetentionDays: 730,
    maintenanceCadenceSeconds: 1800,
    maintenanceBatchSize: 250,
  }
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    idempotencyKey: () => 'retention-policy-key',
    fetch: async (input, init) => {
      calls.push([input, init])
      if (calls.length === 1) {
        return Response.json({
          policy: {
            rawEvidenceRetentionDays: update.rawEvidenceRetentionDays,
            historyRetentionDays: update.historyRetentionDays,
            maintenanceCadenceSeconds: update.maintenanceCadenceSeconds,
            maintenanceBatchSize: update.maintenanceBatchSize,
            revision: update.expectedRevision,
          },
        })
      }
      return Response.json({
        status: 'updated',
        policy: {
          rawEvidenceRetentionDays: update.rawEvidenceRetentionDays,
          historyRetentionDays: update.historyRetentionDays,
          maintenanceCadenceSeconds: update.maintenanceCadenceSeconds,
          maintenanceBatchSize: update.maintenanceBatchSize,
          revision: update.expectedRevision + 1,
        },
      })
    },
  })

  await client.getRetentionPolicy()
  await client.updateRetentionPolicy(update)

  assert.equal(calls[0]?.[0], '/api/v1/retention/policy')
  assert.equal(calls[0]?.[1]?.method, 'GET')
  assert.equal(new Headers(calls[0]?.[1]?.headers).has('Content-Type'), false)
  assert.equal(calls[1]?.[0], '/api/v1/retention/policy')
  assert.equal(calls[1]?.[1]?.method, 'POST')
  assert.equal(
    new Headers(calls[1]?.[1]?.headers).get('Idempotency-Key'),
    'retention-policy-key',
  )
  assert.deepEqual(JSON.parse(String(calls[1]?.[1]?.body)), update)
})

test('governance reads use aggregate quota consumption and the read-only retention preview routes', async () => {
  const calls: Array<[RequestInfo | URL, RequestInit | undefined]> = []
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async (input, init) => {
      calls.push([input, init])
      return Response.json(
        input === '/api/v1/admission/quotas'
          ? {
              items: [],
              usage: [
                {
                  scope: 'account-email-sends',
                  consumption: 1,
                  ceiling: 2,
                  windowEndsAt: null,
                },
              ],
            }
          : {
              policy: {
                rawEvidenceRetentionDays: 30,
                historyRetentionDays: 0,
                maintenanceCadenceSeconds: 3600,
                maintenanceBatchSize: 1000,
                revision: 1,
              },
              items: [
                {
                  retentionClass: 'raw-inventory-evidence',
                  cutoffAt: '2026-08-07T00:00:00Z',
                  affectedCount: 1,
                },
              ],
            },
      )
    },
  })

  const [quota, preview] = await Promise.all([
    client.getAdmissionQuota(),
    client.getRetentionPreview(),
  ])

  assert.equal(calls[0]?.[0], '/api/v1/admission/quotas')
  assert.equal(calls[1]?.[0], '/api/v1/retention/preview')
  for (const [, init] of calls) {
    assert.equal(init?.method, 'GET')
    assert.equal(new Headers(init?.headers).get('X-CSRF-Token'), 'csrf-token')
    assert.equal(new Headers(init?.headers).has('Content-Type'), false)
  }
  assert.equal(quota.usage[0]?.scope, 'account-email-sends')
  assert.equal(preview.items[0]?.retentionClass, 'raw-inventory-evidence')
})

test('maintenance health uses its fixed Owner route and accepts the configured ADE outcome', async () => {
  const calls: Array<[RequestInfo | URL, RequestInit | undefined]> = []
  const health = {
    domains: [
      {
        domain: 'external_device_metadata',
        receiptState: 'absent',
        lastCompletedAt: null,
        cursorState: 'uninitialized',
        leaseState: 'none',
        dueState: 'unknown',
        lastErrorClass: 'none',
        lastErrorAt: null,
        backlogState: 'unknown',
      },
      {
        domain: 'invitation',
        receiptState: 'absent',
        lastCompletedAt: null,
        cursorState: 'uninitialized',
        leaseState: 'none',
        dueState: 'unknown',
        lastErrorClass: 'none',
        lastErrorAt: null,
        backlogState: 'unknown',
      },
      {
        domain: 'quota',
        receiptState: 'recorded',
        lastCompletedAt: '2026-08-09T01:02:03Z',
        cursorState: 'scheduled',
        leaseState: 'none',
        dueState: 'scheduled',
        lastErrorClass: 'none',
        lastErrorAt: null,
        backlogState: 'not-indicated',
      },
      {
        domain: 'retention',
        receiptState: 'recorded',
        lastCompletedAt: '2026-08-09T01:02:03.123456789Z',
        cursorState: 'run-attached',
        leaseState: 'active',
        dueState: 'due',
        lastErrorClass: 'task-failed',
        lastErrorAt: '2026-08-09T01:03:04Z',
        backlogState: 'possible',
      },
      {
        domain: 'transient',
        receiptState: 'absent',
        lastCompletedAt: null,
        cursorState: 'run-attached',
        leaseState: 'expired',
        dueState: 'overdue',
        lastErrorClass: 'run-interrupted',
        lastErrorAt: '2026-08-09T01:04:05Z',
        backlogState: 'unknown',
      },
    ],
  } as const
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async (input, init) => {
      calls.push([input, init])
      return Response.json(health)
    },
  })

  const result = await client.getMaintenanceHealth()

  assert.equal(calls[0]?.[0], '/api/v1/maintenance/health')
  assert.equal(calls[0]?.[1]?.method, 'GET')
  assert.equal(
    new Headers(calls[0]?.[1]?.headers).get('X-CSRF-Token'),
    'csrf-token',
  )
  assert.equal(new Headers(calls[0]?.[1]?.headers).has('Content-Type'), false)
  assert.deepEqual(result, health)
  const configuredADE = {
    domains: [
      ...health.domains,
      {
        ...health.domains[2],
        domain: 'ade_device_sync',
        lastErrorClass: 'task-failed',
        lastErrorAt: '2026-08-09T01:03:04Z',
      },
    ],
  }
  const configuredClient = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async () => Response.json(configuredADE),
  })
  assert.deepEqual(await configuredClient.getMaintenanceHealth(), configuredADE)
  // The OIDC-only composition has no invitation job, with or without ADE sync.
  const servedViews: ReadonlyArray<{
    readonly domains: ReadonlyArray<{ readonly domain: string }>
  }> = [health, configuredADE]
  for (const served of servedViews) {
    const withoutInvitation = {
      domains: served.domains.filter((item) => item.domain !== 'invitation'),
    }
    assert.equal(withoutInvitation.domains.length, served.domains.length - 1)
    const client = createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () => Response.json(withoutInvitation),
    })
    assert.deepEqual(await client.getMaintenanceHealth(), withoutInvitation)
    const incomplete = createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () =>
        Response.json({
          domains: withoutInvitation.domains.filter(
            (item) => item.domain !== 'quota',
          ),
        }),
    })
    await assert.rejects(
      incomplete.getMaintenanceHealth(),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

test('maintenance health rejects unknown, extra, incomplete, duplicate, unsorted, and non-UTC fields', async () => {
  const health = {
    domains: [
      {
        domain: 'external_device_metadata',
        receiptState: 'absent',
        lastCompletedAt: null,
        cursorState: 'uninitialized',
        leaseState: 'none',
        dueState: 'unknown',
        lastErrorClass: 'none',
        lastErrorAt: null,
        backlogState: 'unknown',
      },
      {
        domain: 'invitation',
        receiptState: 'absent',
        lastCompletedAt: null,
        cursorState: 'uninitialized',
        leaseState: 'none',
        dueState: 'unknown',
        lastErrorClass: 'none',
        lastErrorAt: null,
        backlogState: 'unknown',
      },
      {
        domain: 'quota',
        receiptState: 'recorded',
        lastCompletedAt: '2026-08-09T01:02:03Z',
        cursorState: 'scheduled',
        leaseState: 'none',
        dueState: 'scheduled',
        lastErrorClass: 'none',
        lastErrorAt: null,
        backlogState: 'not-indicated',
      },
      {
        domain: 'retention',
        receiptState: 'recorded',
        lastCompletedAt: '2026-08-09T01:02:03Z',
        cursorState: 'run-attached',
        leaseState: 'active',
        dueState: 'due',
        lastErrorClass: 'task-failed',
        lastErrorAt: '2026-08-09T01:03:04Z',
        backlogState: 'possible',
      },
      {
        domain: 'transient',
        receiptState: 'absent',
        lastCompletedAt: null,
        cursorState: 'run-attached',
        leaseState: 'expired',
        dueState: 'overdue',
        lastErrorClass: 'run-interrupted',
        lastErrorAt: '2026-08-09T01:04:05Z',
        backlogState: 'unknown',
      },
    ],
  }
  const malformed = [
    { ...health, unexpected: true },
    { domains: health.domains.slice(0, 3) },
    {
      domains: [
        health.domains[1],
        health.domains[0],
        health.domains[2],
        health.domains[3],
      ],
    },
    {
      domains: [
        health.domains[0],
        { ...health.domains[1], domain: 'invitation' },
        health.domains[2],
        health.domains[3],
      ],
    },
    {
      domains: [
        health.domains[0],
        { ...health.domains[1], domain: 'future' },
        health.domains[2],
        health.domains[3],
      ],
    },
    {
      domains: [
        { ...health.domains[0], receiptState: 'future' },
        health.domains[1],
        health.domains[2],
        health.domains[3],
      ],
    },
    {
      domains: [
        { ...health.domains[0], extra: true },
        health.domains[1],
        health.domains[2],
        health.domains[3],
      ],
    },
    {
      domains: [
        health.domains[0],
        { ...health.domains[1], lastCompletedAt: '2026-08-09T01:02:03+00:00' },
        health.domains[2],
        health.domains[3],
      ],
    },
    {
      domains: [
        health.domains[0],
        { ...health.domains[1], lastCompletedAt: '2026-02-31T01:02:03Z' },
        health.domains[2],
        health.domains[3],
      ],
    },
    {
      domains: [
        {
          ...health.domains[0],
          lastErrorClass: 'none',
          lastErrorAt: '2026-08-09T01:02:03Z',
        },
        health.domains[1],
        health.domains[2],
        health.domains[3],
      ],
    },
    {
      domains: [
        health.domains[0],
        {
          ...health.domains[1],
          receiptState: 'recorded',
          lastCompletedAt: null,
        },
        health.domains[2],
        health.domains[3],
      ],
    },
    {
      domains: [
        { ...health.domains[0], backlogState: 'possible' },
        health.domains[1],
        health.domains[2],
        health.domains[3],
      ],
    },
    {
      domains: [
        health.domains[0],
        { ...health.domains[1], backlogState: 'unknown' },
        health.domains[2],
        health.domains[3],
      ],
    },
    {
      domains: [
        health.domains[0],
        health.domains[1],
        health.domains[2],
        { ...health.domains[3], cursorState: 'scheduled' },
      ],
    },
    {
      domains: [
        { ...health.domains[0], dueState: 'due' },
        health.domains[1],
        health.domains[2],
        health.domains[3],
      ],
    },
  ]

  for (const response of malformed) {
    await assert.rejects(
      createOwnerApiClient({
        cookies: () => csrfCookie,
        fetch: async () => Response.json(response),
      }).getMaintenanceHealth(),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

test('failed retention update reloads the canonical same-revision policy', async () => {
  const rejectedDraft: RetentionPolicyUpdateRequest = {
    expectedRevision: 3,
    rawEvidenceRetentionDays: 45,
    historyRetentionDays: 730,
    maintenanceCadenceSeconds: 1800,
    maintenanceBatchSize: 250,
  }
  const canonicalPolicy = {
    rawEvidenceRetentionDays: 30,
    historyRetentionDays: 0,
    maintenanceCadenceSeconds: 3600,
    maintenanceBatchSize: 1000,
    revision: 3,
  }
  let requestCount = 0
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async () => {
      requestCount += 1
      return requestCount === 1
        ? Response.json({ error: 'unavailable' }, { status: 503 })
        : Response.json({ policy: canonicalPolicy })
    },
  })

  const outcome = await reconcileRetentionPolicyUpdate(client, rejectedDraft)

  assert.deepEqual(outcome, { status: 'failed', canonicalPolicy })
  assert.equal(requestCount, 2)
})

test('failed retention policy reload returns no stale policy', async () => {
  const rejectedDraft: RetentionPolicyUpdateRequest = {
    expectedRevision: 3,
    rawEvidenceRetentionDays: 45,
    historyRetentionDays: 730,
    maintenanceCadenceSeconds: 1800,
    maintenanceBatchSize: 250,
  }
  let requestCount = 0
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async () => {
      requestCount += 1
      return Response.json({ error: 'unavailable' }, { status: 503 })
    },
  })

  const outcome = await reconcileRetentionPolicyUpdate(client, rejectedDraft)

  assert.deepEqual(outcome, { status: 'failed', canonicalPolicy: null })
  assert.equal(requestCount, 2)
})

test('MDM inventory sends one object and accepts the queued response', async () => {
  const enrolmentId = '11111111-1111-4111-8111-111111111111'
  const commandUuid = '22222222-2222-4222-8222-222222222222'
  let sent: unknown
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async (_url, options) => {
      sent = JSON.parse(String(options?.body))
      return Response.json(
        {
          commandUuid,
          requestType: 'DeviceInformation',
          expiresAt: '2026-10-20T12:00:00Z',
        },
        { status: 202 },
      )
    },
  })
  const queued = await client.refreshMDMInventory(enrolmentId)
  assert.deepEqual(sent, { enrolmentId, requestType: 'RefreshInventory' })
  assert.equal(queued, commandUuid)
})

test('MDM enrolment profile issuance names the platform and strictly parses the one-time delivery', async () => {
  const issued = (platform: string) => ({
    schemaVersion: 1,
    delivery: 'issued',
    platform,
    receipt: {
      issuanceId: '44444444-4444-4444-8444-444444444444',
      issuedByOwnerUserId: '33333333-3333-4333-8333-333333333333',
      issuedAt: '2026-10-17T12:00:00Z',
      expiresAt: '2026-10-17T12:15:00Z',
      profileUuid: '55555555-5555-4555-8555-555555555555',
      mdmUuid: '66666666-6666-4666-8666-666666666666',
      scepUuid: '77777777-7777-4777-8777-777777777777',
      profileSha256: 'a'.repeat(64),
      accessRights: 8191,
    },
    profile: 'c2lnbmVk',
  })
  const sent: { url: string; method: string; body: unknown; key: string }[] = []
  const clientFor = (status: number, body: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async (url, options) => {
        sent.push({
          url: String(url),
          method: String(options?.method),
          body: JSON.parse(String(options?.body)),
          key: new Headers(options?.headers).get('Idempotency-Key') ?? '',
        })
        return Response.json(body, { status })
      },
    })
  for (const platform of ['macOS', 'iOS'] as const) {
    const result = await clientFor(
      201,
      issued(platform),
    ).issueMDMEnrolmentProfile(platform)
    assert.equal(result.platform, platform)
    assert.equal(result.profile, 'c2lnbmVk')
  }
  assert.deepEqual(
    sent.map(({ url, method, body }) => ({ url, method, body })),
    [
      {
        url: '/api/v1/mdm/enrolment-profiles',
        method: 'POST',
        body: { platform: 'macOS' },
      },
      {
        url: '/api/v1/mdm/enrolment-profiles',
        method: 'POST',
        body: { platform: 'iOS' },
      },
    ],
  )
  assert.ok(sent.every(({ key }) => key.length >= 16))
  assert.notEqual(sent[0]!.key, sent[1]!.key)

  const good = issued('macOS')
  for (const invalid of [
    { ...good, platform: 'iOS' },
    { ...good, platform: 'macos' },
    { ...good, delivery: 'not-reissued' },
    { ...good, profile: null },
    { ...good, profile: '' },
    { ...good, profile: 'c2lnbmVk\n' },
    { ...good, profile: 'c2lnbmV' },
    { ...good, unexpected: true },
    { ...good, receipt: { ...good.receipt, accessRights: 1 } },
    { ...good, receipt: { ...good.receipt, extra: 1 } },
    { ...good, receipt: { ...good.receipt, issuanceId: 'not-a-uuid' } },
    { ...good, receipt: { ...good.receipt, profileSha256: 'A'.repeat(64) } },
  ]) {
    await assert.rejects(
      clientFor(201, invalid).issueMDMEnrolmentProfile('macOS'),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
      JSON.stringify(invalid).slice(0, 80),
    )
  }
  for (const status of [200, 400, 403, 409, 503]) {
    await assert.rejects(
      clientFor(status, good).issueMDMEnrolmentProfile('macOS'),
      (error: unknown) => error instanceof OwnerApiError,
      String(status),
    )
  }
})

test('issued MDM enrolment profiles are strictly parsed with their issuing credential', async () => {
  const row = {
    issuanceId: '44444444-4444-4444-8444-444444444444',
    issuedAt: '2026-10-17T12:00:00Z',
    expiresAt: '2026-10-17T12:15:00Z',
    state: 'unused',
    issuedByOwnerUserId: '33333333-3333-4333-8333-333333333333',
    issuedByOwnerName: null,
    credential: { id: '55555555-5555-4555-8555-555555555555', name: 'builder' },
  }
  const sent: { url: string; method: string | undefined }[] = []
  const clientFor = (body: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async (url, options) => {
        sent.push({ url: String(url), method: options?.method })
        return Response.json(body)
      },
    })
  const good = {
    schemaVersion: 1,
    profiles: [row, { ...row, credential: null, issuedByOwnerName: 'Owner' }],
  }
  const profiles = await clientFor(good).getMDMIssuedEnrolmentProfiles()
  assert.equal(profiles[0]!.credential?.name, 'builder')
  assert.equal(profiles[1]!.credential, null)
  assert.equal(sent[0]!.url, '/api/v1/mdm/enrolment-profiles')
  assert.notEqual(sent[0]!.method, 'POST')
  for (const invalid of [
    { ...row, state: 'lost' },
    { ...row, issuanceId: 'not-a-uuid' },
    { ...row, issuedAt: 'today' },
    { ...row, issuedByOwnerName: 1 },
    { ...row, credential: { id: 'x', name: 'builder' } },
    { ...row, credential: { ...row.credential, secret: 'bmdm_' } },
    { ...row, profile: 'c2lnbmVk' },
  ]) {
    await assert.rejects(
      clientFor({
        schemaVersion: 1,
        profiles: [invalid],
      }).getMDMIssuedEnrolmentProfiles(),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
      JSON.stringify(invalid),
    )
  }
})

const lifecycleEnrolmentId = '22222222-2222-4222-8222-222222222222'
const lifecycleUserEnrolmentId = '22222222-2222-4222-8222-333333333333'
const lifecycleKey = '0f7b9d0a-6e6f-4f4e-9c55-7f1f0d8f2a11'

function lifecycleClient(status: number, body: unknown) {
  const sent: {
    url: string
    method: string
    body: unknown
    key: string | null
    csrf: string | null
    contentType: string | null
  }[] = []
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async (url, options) => {
      const headers = new Headers(options?.headers)
      sent.push({
        url: String(url),
        method: String(options?.method),
        body: JSON.parse(String(options?.body)),
        key: headers.get('Idempotency-Key'),
        csrf: headers.get('X-CSRF-Token'),
        contentType: headers.get('Content-Type'),
      })
      return Response.json(body, { status })
    },
  })
  return { client, sent }
}

test('MDM first-enrolment hold end posts the issuance with the caller key and strictly parses the receipt', async () => {
  const issuanceId = '55555555-5555-4555-8555-555555555555'
  const ended = {
    schemaVersion: 1,
    receipt: {
      holdEndId: '66666666-6666-4666-8666-666666666666',
      endedByOwnerUserId: '33333333-3333-4333-8333-333333333333',
      endedAt: '2026-10-25T09:00:00.123456Z',
      targetIssuanceId: issuanceId,
      identityCount: 1,
      publicState: 'ended',
    },
  }
  const { client, sent } = lifecycleClient(200, ended)
  const result = await client.endMDMEnrolmentHold(issuanceId, lifecycleKey)
  assert.equal(result.receipt.identityCount, 1)
  assert.deepEqual(sent, [
    {
      url: '/api/v1/mdm/enrolment-hold-ends',
      method: 'POST',
      body: { issuanceId },
      key: lifecycleKey,
      csrf: csrfCookie.split('=')[1],
      contentType: 'application/json',
    },
  ])
  for (const invalid of [
    { ...ended, schemaVersion: 2 },
    { ...ended, unexpected: true },
    { ...ended, receipt: { ...ended.receipt, extra: 1 } },
    { ...ended, receipt: { ...ended.receipt, holdEndId: 'nope' } },
    {
      ...ended,
      receipt: { ...ended.receipt, targetIssuanceId: lifecycleEnrolmentId },
    },
    { ...ended, receipt: { ...ended.receipt, identityCount: 0 } },
    { ...ended, receipt: { ...ended.receipt, identityCount: 1025 } },
    { ...ended, receipt: { ...ended.receipt, publicState: 'released' } },
    {
      ...ended,
      receipt: { ...ended.receipt, endedAt: '2026-10-25T09:00:00+01:00' },
    },
  ]) {
    await assert.rejects(
      lifecycleClient(200, invalid).client.endMDMEnrolmentHold(
        issuanceId,
        lifecycleKey,
      ),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
      JSON.stringify(invalid).slice(0, 100),
    )
  }
  await assert.rejects(
    lifecycleClient(200, ended).client.endMDMEnrolmentHold(
      'not-a-uuid',
      lifecycleKey,
    ),
    (error: unknown) => error instanceof ConsoleAPIError,
  )
})

test('MDM channel release posts the enrolment with the caller key and strictly parses the receipt', async () => {
  const released = {
    schemaVersion: 1,
    receipt: {
      releaseId: '44444444-4444-4444-8444-444444444444',
      releasedByOwnerUserId: '33333333-3333-4333-8333-333333333333',
      releasedAt: '2026-10-25T09:00:00.123456Z',
      targetEnrolmentId: lifecycleEnrolmentId,
      enrolmentCount: 2,
      publicState: 'released',
    },
  }
  const { client, sent } = lifecycleClient(200, released)
  const result = await client.releaseMDMEnrolmentChannel(
    lifecycleEnrolmentId,
    lifecycleKey,
  )
  assert.equal(result.receipt.enrolmentCount, 2)
  assert.deepEqual(sent, [
    {
      url: '/api/v1/mdm/enrolment-channel-releases',
      method: 'POST',
      body: { enrolmentId: lifecycleEnrolmentId },
      key: lifecycleKey,
      csrf: csrfCookie.split('=')[1],
      contentType: 'application/json',
    },
  ])

  for (const invalid of [
    { ...released, schemaVersion: 2 },
    { ...released, unexpected: true },
    { ...released, receipt: { ...released.receipt, extra: 1 } },
    { ...released, receipt: { ...released.receipt, releaseId: 'nope' } },
    {
      ...released,
      receipt: {
        ...released.receipt,
        targetEnrolmentId: lifecycleUserEnrolmentId,
      },
    },
    { ...released, receipt: { ...released.receipt, enrolmentCount: 0 } },
    { ...released, receipt: { ...released.receipt, enrolmentCount: 1025 } },
    { ...released, receipt: { ...released.receipt, publicState: 'retired' } },
    {
      ...released,
      receipt: { ...released.receipt, releasedAt: '2026-10-25T09:00:00+01:00' },
    },
  ]) {
    await assert.rejects(
      lifecycleClient(200, invalid).client.releaseMDMEnrolmentChannel(
        lifecycleEnrolmentId,
        lifecycleKey,
      ),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
      JSON.stringify(invalid).slice(0, 100),
    )
  }
  for (const status of [201, 400, 401, 403, 409, 503]) {
    await assert.rejects(
      lifecycleClient(status, released).client.releaseMDMEnrolmentChannel(
        lifecycleEnrolmentId,
        lifecycleKey,
      ),
      (error: unknown) =>
        error instanceof OwnerApiError &&
        (status === 201 || error.status === status),
      String(status),
    )
  }
})

test('MDM enrolment retirement posts the enrolment with the caller key and strictly parses the receipt', async () => {
  const retired = {
    schemaVersion: 1,
    receipt: {
      retirementId: '55555555-5555-4555-8555-555555555555',
      retiredByOwnerUserId: '33333333-3333-4333-8333-333333333333',
      retiredAt: '2026-10-25T09:00:00Z',
      targetEnrolmentId: lifecycleEnrolmentId,
      enrolmentIds: [lifecycleEnrolmentId, lifecycleUserEnrolmentId],
      publicState: 'retired',
      identityDisposition: 'retired-enrolment-denied',
      identityCount: 1,
      lineageCount: 1,
      parkedCommandCount: 0,
    },
  }
  const { client, sent } = lifecycleClient(200, retired)
  const result = await client.retireMDMEnrolment(
    lifecycleEnrolmentId,
    lifecycleKey,
  )
  assert.deepEqual(result.receipt.enrolmentIds, retired.receipt.enrolmentIds)
  assert.deepEqual(
    sent.map(({ url, method, body, key }) => ({ url, method, body, key })),
    [
      {
        url: '/api/v1/mdm/enrolment-retirements',
        method: 'POST',
        body: { enrolmentId: lifecycleEnrolmentId },
        key: lifecycleKey,
      },
    ],
  )

  for (const invalid of [
    { ...retired, schemaVersion: 2 },
    { ...retired, unexpected: true },
    { ...retired, receipt: { ...retired.receipt, extra: 1 } },
    {
      ...retired,
      receipt: {
        ...retired.receipt,
        targetEnrolmentId: lifecycleUserEnrolmentId,
      },
    },
    { ...retired, receipt: { ...retired.receipt, enrolmentIds: [] } },
    {
      ...retired,
      receipt: { ...retired.receipt, enrolmentIds: [lifecycleUserEnrolmentId] },
    },
    {
      ...retired,
      receipt: {
        ...retired.receipt,
        enrolmentIds: [lifecycleUserEnrolmentId, lifecycleEnrolmentId],
      },
    },
    {
      ...retired,
      receipt: {
        ...retired.receipt,
        enrolmentIds: [lifecycleEnrolmentId, lifecycleEnrolmentId],
      },
    },
    { ...retired, receipt: { ...retired.receipt, publicState: 'released' } },
    {
      ...retired,
      receipt: { ...retired.receipt, identityDisposition: 'revoked' },
    },
    { ...retired, receipt: { ...retired.receipt, identityCount: 0 } },
    { ...retired, receipt: { ...retired.receipt, lineageCount: 4097 } },
    { ...retired, receipt: { ...retired.receipt, parkedCommandCount: -1 } },
    { ...retired, receipt: { ...retired.receipt, retiredAt: 'yesterday' } },
  ]) {
    await assert.rejects(
      lifecycleClient(200, invalid).client.retireMDMEnrolment(
        lifecycleEnrolmentId,
        lifecycleKey,
      ),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
      JSON.stringify(invalid).slice(0, 100),
    )
  }
  for (const status of [201, 400, 401, 403, 409, 503]) {
    await assert.rejects(
      lifecycleClient(status, retired).client.retireMDMEnrolment(
        lifecycleEnrolmentId,
        lifecycleKey,
      ),
      (error: unknown) =>
        error instanceof OwnerApiError &&
        (status === 201 || error.status === status),
      String(status),
    )
  }
})

test('MDM lifecycle calls refuse a malformed enrolment ID or Idempotency-Key before any request', async () => {
  const { client, sent } = lifecycleClient(200, {})
  for (const call of [
    client.releaseMDMEnrolmentChannel,
    client.retireMDMEnrolment,
  ]) {
    for (const [id, key] of [
      ['not-a-uuid', lifecycleKey],
      [lifecycleEnrolmentId, 'short'],
      [lifecycleEnrolmentId, 'has a space in the key'],
      [lifecycleEnrolmentId, 'has,a,comma,in,the,key'],
      [lifecycleEnrolmentId, 'k'.repeat(129)],
    ] as const)
      await assert.rejects(
        call(id, key),
        (error: unknown) =>
          error instanceof ConsoleAPIError &&
          error.cause.kind === 'invalid-response',
        `${id} ${key}`,
      )
  }
  assert.deepEqual(sent, [])
})

const inactiveOwner = '33333333-3333-4333-8333-333333333333'
const inactiveGroupA = '66666666-6666-4666-8666-666666666666'
const inactiveGroupB = '77777777-7777-4777-8777-777777777777'

function inactiveClient(status: number, body: unknown) {
  const sent: {
    url: string
    method: string
    body: unknown
    key: string | null
    csrf: string | null
    contentType: string | null
  }[] = []
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async (url, options) => {
      const headers = new Headers(options?.headers)
      sent.push({
        url: String(url),
        method: String(options?.method),
        body:
          options?.body === undefined
            ? undefined
            : JSON.parse(String(options.body)),
        key: headers.get('Idempotency-Key'),
        csrf: headers.get('X-CSRF-Token'),
        contentType: headers.get('Content-Type'),
      })
      return Response.json(body, { status })
    },
  })
  return { client, sent }
}

test('inactive retirement settings are read and saved through exact-key parsers', async () => {
  const settings = {
    schemaVersion: 1,
    settings: {
      thresholdDays: 30,
      excludedGroupIds: [inactiveGroupA, inactiveGroupB],
      revision: 2,
      updatedAt: '2026-10-30T09:00:00.123456Z',
      updatedByOwnerUserId: inactiveOwner,
    },
    minimumDays: 7,
    maximumDays: 365,
  }
  const read = inactiveClient(200, settings)
  assert.deepEqual(
    await read.client.getMDMInactiveRetirementSettings(),
    settings,
  )
  const saved = inactiveClient(200, settings)
  await saved.client.updateMDMInactiveRetirementSettings({
    thresholdDays: 30,
    excludedGroupIds: [inactiveGroupA, inactiveGroupB],
    expectedRevision: 2,
  })
  assert.deepEqual(
    [...read.sent, ...saved.sent].map(({ url, method, body, key, csrf }) => ({
      url,
      method,
      body,
      key,
      csrf,
    })),
    [
      {
        url: '/api/v1/mdm/inactive-retirement/settings',
        method: 'GET',
        body: undefined,
        key: null,
        csrf: csrfCookie.split('=')[1],
      },
      {
        url: '/api/v1/mdm/inactive-retirement/settings',
        method: 'PUT',
        body: {
          thresholdDays: 30,
          excludedGroupIds: [inactiveGroupA, inactiveGroupB],
          expectedRevision: 2,
        },
        // The settings update is replace-with-revision: it carries no Idempotency-Key.
        key: null,
        csrf: csrfCookie.split('=')[1],
      },
    ],
  )
  const never = {
    ...settings.settings,
    revision: 0,
    updatedAt: null,
    updatedByOwnerUserId: null,
    excludedGroupIds: [],
    thresholdDays: 0,
  }
  assert.equal(
    (
      await inactiveClient(200, {
        ...settings,
        settings: never,
      }).client.getMDMInactiveRetirementSettings()
    ).settings.revision,
    0,
  )

  for (const invalid of [
    { ...settings, schemaVersion: 2 },
    { ...settings, unexpected: true },
    { ...settings, minimumDays: 0 },
    { ...settings, minimumDays: 400 },
    { ...settings, settings: { ...settings.settings, extra: 1 } },
    { ...settings, settings: { ...settings.settings, thresholdDays: 3 } },
    { ...settings, settings: { ...settings.settings, thresholdDays: 366 } },
    { ...settings, settings: { ...settings.settings, thresholdDays: -1 } },
    {
      ...settings,
      settings: {
        ...settings.settings,
        excludedGroupIds: [inactiveGroupB, inactiveGroupA],
      },
    },
    {
      ...settings,
      settings: {
        ...settings.settings,
        excludedGroupIds: [inactiveGroupA, inactiveGroupA],
      },
    },
    {
      ...settings,
      settings: { ...settings.settings, excludedGroupIds: ['nope'] },
    },
    { ...settings, settings: { ...settings.settings, updatedAt: null } },
    { ...settings, settings: { ...never, updatedAt: '2026-10-30T09:00:00Z' } },
    {
      ...settings,
      settings: {
        ...settings.settings,
        updatedAt: '2026-10-30T09:00:00+01:00',
      },
    },
  ]) {
    await assert.rejects(
      inactiveClient(200, invalid).client.getMDMInactiveRetirementSettings(),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
      JSON.stringify(invalid).slice(0, 120),
    )
  }
  for (const status of [201, 400, 401, 403, 409, 503]) {
    await assert.rejects(
      inactiveClient(
        status,
        settings,
      ).client.updateMDMInactiveRetirementSettings({
        thresholdDays: 30,
        excludedGroupIds: [],
        expectedRevision: 2,
      }),
      (error: unknown) =>
        error instanceof OwnerApiError &&
        (status === 201 || error.status === status),
      String(status),
    )
  }
})

test('inactive retirement candidates are read through an exact-key parser', async () => {
  const candidate = {
    enrolmentId: lifecycleEnrolmentId,
    platform: 'macos',
    lastSeenAt: '2026-07-01T09:00:00Z',
    inactiveDays: 121,
  }
  const list = {
    schemaVersion: 1,
    enabled: true,
    thresholdDays: 30,
    evaluatedAt: '2026-10-30T09:00:00Z',
    cutoff: '2026-09-30T09:00:00Z',
    candidates: [
      candidate,
      { ...candidate, enrolmentId: lifecycleUserEnrolmentId, platform: null },
    ],
    truncated: false,
    withheldUnprovenMembership: 2,
  }
  const { client, sent } = inactiveClient(200, list)
  assert.deepEqual(await client.getMDMInactiveRetirementCandidates(), list)
  assert.deepEqual(
    sent.map(({ url, method, key }) => ({ url, method, key })),
    [
      {
        url: '/api/v1/mdm/inactive-retirement/candidates',
        method: 'GET',
        key: null,
      },
    ],
  )
  const off = {
    ...list,
    enabled: false,
    thresholdDays: 0,
    cutoff: null,
    candidates: [],
  }
  assert.equal(
    (await inactiveClient(200, off).client.getMDMInactiveRetirementCandidates())
      .enabled,
    false,
  )

  for (const invalid of [
    { ...list, schemaVersion: 2 },
    { ...list, unexpected: true },
    { ...list, candidates: [{ ...candidate, extra: 1 }] },
    { ...list, candidates: [{ ...candidate, enrolmentId: 'nope' }] },
    { ...list, candidates: [{ ...candidate, platform: 3 }] },
    { ...list, candidates: [{ ...candidate, inactiveDays: -1 }] },
    { ...list, candidates: [{ ...candidate, lastSeenAt: 'yesterday' }] },
    { ...list, candidates: [candidate, candidate] },
    { ...list, cutoff: null },
    { ...list, thresholdDays: 0 },
    { ...off, candidates: [candidate] },
    { ...off, cutoff: '2026-09-30T09:00:00Z' },
    { ...list, withheldUnprovenMembership: -1 },
    { ...list, truncated: 'no' },
  ]) {
    await assert.rejects(
      inactiveClient(200, invalid).client.getMDMInactiveRetirementCandidates(),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
      JSON.stringify(invalid).slice(0, 120),
    )
  }
})

test('inactive retirement confirmation posts the selection with the caller key and parses every outcome', async () => {
  const receipt = {
    retirementId: '55555555-5555-4555-8555-555555555555',
    retiredByOwnerUserId: inactiveOwner,
    retiredAt: '2026-10-30T09:00:00Z',
    targetEnrolmentId: lifecycleEnrolmentId,
    enrolmentIds: [lifecycleEnrolmentId],
    publicState: 'retired',
    identityDisposition: 'retired-enrolment-denied',
    identityCount: 1,
    lineageCount: 1,
    parkedCommandCount: 0,
  }
  const result = {
    schemaVersion: 1,
    evaluatedAt: '2026-10-30T09:00:00Z',
    outcomes: [
      { enrolmentId: lifecycleEnrolmentId, outcome: 'retired', receipt },
      {
        enrolmentId: lifecycleUserEnrolmentId,
        outcome: 'skipped',
        reason: 'checked-in-since',
      },
    ],
  }
  const ids = [lifecycleEnrolmentId, lifecycleUserEnrolmentId]
  const { client, sent } = inactiveClient(200, result)
  assert.deepEqual(
    await client.retireMDMInactiveEnrolments(ids, lifecycleKey),
    result,
  )
  assert.deepEqual(
    sent.map(({ url, method, body, key, csrf, contentType }) => ({
      url,
      method,
      body,
      key,
      csrf,
      contentType,
    })),
    [
      {
        url: '/api/v1/mdm/inactive-retirement/retirements',
        method: 'POST',
        body: { enrolmentIds: ids },
        key: lifecycleKey,
        csrf: csrfCookie.split('=')[1],
        contentType: 'application/json',
      },
    ],
  )
  const halted = {
    ...result,
    halted: 'unavailable',
    outcomes: [
      {
        enrolmentId: lifecycleEnrolmentId,
        outcome: 'not-attempted',
        reason: 'unavailable',
      },
      result.outcomes[1],
    ],
  }
  assert.equal(
    (
      await inactiveClient(200, halted).client.retireMDMInactiveEnrolments(
        ids,
        lifecycleKey,
      )
    ).halted,
    'unavailable',
  )

  for (const invalid of [
    { ...result, schemaVersion: 2 },
    { ...result, unexpected: true },
    { ...result, halted: '' },
    { ...result, outcomes: [result.outcomes[0]] },
    { ...result, outcomes: [result.outcomes[0], result.outcomes[0]] },
    {
      ...result,
      outcomes: [
        result.outcomes[0],
        { ...result.outcomes[1], enrolmentId: inactiveGroupA },
      ],
    },
    {
      ...result,
      outcomes: [{ ...result.outcomes[0], extra: 1 }, result.outcomes[1]],
    },
    {
      ...result,
      outcomes: [
        { enrolmentId: lifecycleEnrolmentId, outcome: 'retired' },
        result.outcomes[1],
      ],
    },
    {
      ...result,
      outcomes: [
        {
          ...result.outcomes[0],
          receipt: { ...receipt, targetEnrolmentId: lifecycleUserEnrolmentId },
        },
        result.outcomes[1],
      ],
    },
    {
      ...result,
      outcomes: [
        { ...result.outcomes[0], receipt: { ...receipt, extra: 1 } },
        result.outcomes[1],
      ],
    },
    {
      ...result,
      outcomes: [result.outcomes[0], { ...result.outcomes[1], receipt }],
    },
    {
      ...result,
      outcomes: [
        result.outcomes[0],
        { ...result.outcomes[1], outcome: 'deleted' },
      ],
    },
    {
      ...result,
      outcomes: [result.outcomes[0], { ...result.outcomes[1], reason: '' }],
    },
  ]) {
    await assert.rejects(
      inactiveClient(200, invalid).client.retireMDMInactiveEnrolments(
        ids,
        lifecycleKey,
      ),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
      JSON.stringify(invalid).slice(0, 120),
    )
  }
  for (const status of [201, 400, 401, 403, 409, 503]) {
    await assert.rejects(
      inactiveClient(status, result).client.retireMDMInactiveEnrolments(
        ids,
        lifecycleKey,
      ),
      (error: unknown) =>
        error instanceof OwnerApiError &&
        (status === 201 || error.status === status),
      String(status),
    )
  }
  // A malformed selection or key is refused before any request.
  const refused = inactiveClient(200, result)
  for (const [selection, key] of [
    [[], lifecycleKey],
    [['not-a-uuid'], lifecycleKey],
    [ids, 'short'],
    [ids, 'has a space in the key'],
  ] as const)
    await assert.rejects(
      refused.client.retireMDMInactiveEnrolments(selection, key),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  assert.deepEqual(refused.sent, [])
})

test('MDM enrolment Return to Service choices use the closed opt-in contract', async () => {
  const detail = ownerReadResponseFixtures.getMDMEnrolment
  const { enrolmentId } = detail.enrolment
  const profile = {
    id: '55555555-5555-4555-8555-555555555555',
    name: 'Setup network',
  }
  const qualified = {
    action: 'return-to-service',
    available: true,
    reason: null,
    wifiProfiles: [profile],
  }
  const refused = {
    action: 'return-to-service',
    available: false,
    reason: 'No eligible stored Wi-Fi profile is available.',
  }
  const withAction = (action: {
    action: string
    [field: string]: unknown
  }) => ({
    ...detail,
    enrolment: { ...detail.enrolment, supervised: true },
    actions: detail.actions.map((item) =>
      item.action === action.action ? action : item,
    ),
  })
  const read = (body: unknown, withChoices: boolean) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async (input, init) => {
        assert.equal(String(input), `/api/v1/mdm/enrolments/${enrolmentId}`)
        assert.equal(init?.method, 'GET')
        assert.equal(
          new Headers(init?.headers).get('Prefer'),
          withChoices ? 'return-to-service-choices' : null,
        )
        return Response.json(body)
      },
    }).getMDMEnrolment(
      enrolmentId,
      withChoices ? { returnToServiceChoices: true } : undefined,
    )
  for (const [action, withChoices] of [
    [qualified, true],
    [refused, true],
    [refused, false],
  ] as const) {
    const result = await read(withAction(action), withChoices)
    assert.deepEqual(
      result.actions.find((item) => item.action === 'return-to-service'),
      action,
    )
  }

  const isInvalidResponse = (error: unknown) =>
    error instanceof ConsoleAPIError && error.cause.kind === 'invalid-response'
  await assert.rejects(
    read(withAction(qualified), false),
    isInvalidResponse,
    'ordinary detail must not carry the choices',
  )
  for (const [label, action] of [
    ['choices on another action', { ...qualified, action: 'inventory' }],
    [
      'choices on an unavailable action',
      { ...refused, wifiProfiles: [profile] },
    ],
    ['unknown action field', { ...qualified, extra: true }],
    ['non-list choices', { ...qualified, wifiProfiles: profile }],
    [
      'extra profile field',
      { ...qualified, wifiProfiles: [{ ...profile, payload: {} }] },
    ],
    [
      'missing display name',
      { ...qualified, wifiProfiles: [{ id: profile.id }] },
    ],
    [
      'blank display name',
      { ...qualified, wifiProfiles: [{ ...profile, name: ' ' }] },
    ],
    [
      'invalid profile ID',
      { ...qualified, wifiProfiles: [{ ...profile, id: 'not-an-id' }] },
    ],
    [
      'duplicate profile ID',
      {
        ...qualified,
        wifiProfiles: [profile, { ...profile, name: 'Another name' }],
      },
    ],
  ] as const) {
    await assert.rejects(
      read(withAction(action), true),
      isInvalidResponse,
      label,
    )
  }
})

test('MDM enrolment reads acknowledged storage as non-negative gigabytes', async () => {
  const detail = ownerReadResponseFixtures.getMDMEnrolment
  const read = (name: string, value: unknown, kind = 'gigabytes') =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () =>
        Response.json({
          ...detail,
          inventory: {
            status: 'observed',
            items: [
              {
                name,
                kind,
                state: 'reported',
                value,
                observedAt: '2026-10-13T11:00:00Z',
              },
            ],
          },
        }),
    }).getMDMEnrolment(detail.enrolment.enrolmentId)
  assert.equal(
    (await read('AvailableDeviceCapacity', 0)).inventory.items[0]?.value,
    0,
  )
  assert.equal(
    (await read('DeviceCapacity', 128.25)).inventory.items[0]?.value,
    128.25,
  )
  await assert.rejects(read('AvailableDeviceCapacity', '0'))
  await assert.rejects(read('AvailableDeviceCapacity', -1))
  await assert.rejects(read('DeviceCapacity', '128.25', 'string'))
  await assert.rejects(read('OSVersion', 128.25))
})

// #1597 AC4: the enrolment detail carries the device's certificates with their
// expiry state, and the parser refuses a certificate whose state and validity
// disagree.
test('MDM enrolment parser carries device certificates and rejects contradictions', async () => {
  const detail = ownerReadResponseFixtures.getMDMEnrolment
  const clientFor = (body: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () => Response.json(body),
    })
  const read = await clientFor(detail).getMDMEnrolment(
    detail.enrolment.enrolmentId,
  )
  assert.equal(read.certificates.status, 'observed')
  assert.deepEqual(
    read.certificates.items.map((item) => item.expiry),
    ['expired', 'expiring', 'valid', 'unknown'],
  )
  const unavailable = {
    status: 'unavailable',
    expiryWarningSeconds: 2592000,
    evaluatedAt: null,
    truncated: false,
    items: [],
  }
  assert.equal(
    (
      await clientFor({ ...detail, certificates: unavailable }).getMDMEnrolment(
        detail.enrolment.enrolmentId,
      )
    ).certificates.status,
    'unavailable',
  )
  const [expired, , , unreadable] = detail.certificates.items
  const withItems = (items: unknown[]) => ({
    ...detail,
    certificates: { ...detail.certificates, items },
  })
  const { certificates: _omitted, ...withoutCertificates } = detail
  for (const invalid of [
    withoutCertificates,
    { ...detail, certificates: { ...unavailable, items: [expired] } },
    { ...detail, certificates: { ...unavailable, truncated: true } },
    { ...detail, certificates: { ...detail.certificates, truncated: 'yes' } },
    {
      ...detail,
      certificates: (({ truncated: _flag, ...rest }) => rest)(
        detail.certificates,
      ),
    },
    {
      ...detail,
      certificates: { ...unavailable, evaluatedAt: '2026-10-13T10:00:00Z' },
    },
    {
      ...detail,
      certificates: { ...detail.certificates, expiryWarningSeconds: 0 },
    },
    withItems([{ ...expired, notAfter: null }]),
    withItems([{ ...expired, expiry: 'unknown' }]),
    withItems([{ ...unreadable, expiry: 'valid' }]),
    withItems([{ ...unreadable, notAfter: '2027-01-01T00:00:00Z' }]),
    withItems([{ ...expired, source: 'agent' }]),
    withItems([{ ...expired, data: 'MIIB' }]),
    withItems([expired, expired]),
  ]) {
    await assert.rejects(
      clientFor(invalid).getMDMEnrolment(detail.enrolment.enrolmentId),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

test('an enrolment issued through the portal keeps its custodian in the console read', async () => {
  const detail = ownerReadResponseFixtures.getMDMEnrolment
  const enrolledBy = {
    provider: 'https://identity.example.test',
    subjectId: 'fixture-subject',
    userName: 'fixture-staff',
    signedInAt: '2031-02-03T04:05:06Z',
  }
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async () => Response.json({ ...detail, enrolledBy }),
  })
  const result = await client.getMDMEnrolment(detail.enrolment.enrolmentId)
  assert.deepEqual(result.enrolledBy, enrolledBy)
})

test('MDM enrolment parser accepts the FileVault reveal locator only on a Mac and the reveal client sends the closed bodies', async () => {
  const detail = ownerReadResponseFixtures.getMDMEnrolment
  const mac = {
    ...detail,
    enrolment: { ...detail.enrolment, platform: 'macos', modelFamily: 'Mac' },
    installedApplications: null,
  }
  const clientFor = (body: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () => Response.json(body),
    })
  const absent = await clientFor(mac).getMDMEnrolment(mac.enrolment.enrolmentId)
  assert.equal(absent.fileVaultReveal, undefined)
  const located = await clientFor({
    ...mac,
    fileVaultReveal: { deviceChannelId: 'synthetic-channel' },
  }).getMDMEnrolment(mac.enrolment.enrolmentId)
  assert.deepEqual(located.fileVaultReveal, {
    deviceChannelId: 'synthetic-channel',
  })
  for (const invalid of [
    { ...detail, fileVaultReveal: { deviceChannelId: 'synthetic-channel' } },
    { ...mac, fileVaultReveal: null },
    { ...mac, fileVaultReveal: { deviceChannelId: '' } },
    { ...mac, fileVaultReveal: { deviceChannelId: 'x'.repeat(256) } },
    { ...mac, fileVaultReveal: { deviceChannelId: 'a', extra: true } },
  ]) {
    await assert.rejects(
      clientFor(invalid).getMDMEnrolment(mac.enrolment.enrolmentId),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
  const sent: { url: string; headers: Headers; body: unknown }[] = []
  const reveal = {
    deviceChannelId: 'synthetic-channel',
    recoveryKey: 'TEST-FIXT-URE0-0000-0000-0001',
    prkGeneration: 1,
    escrowedAt: timestamp,
    state: 'escrowed_verified',
    previousRecoveryKey: null,
    previousGeneration: null,
  }
  const revealClient = (answer: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async (input, init) => {
        sent.push({
          url: String(input),
          headers: new Headers(init?.headers),
          body: JSON.parse(String(init?.body)),
        })
        return Response.json(answer)
      },
    })
  const shown = await revealClient(reveal).revealFileVaultRecoveryKeyInWindow(
    'synthetic-channel',
    'device_recovery',
  )
  assert.equal(shown.recoveryKey, reveal.recoveryKey)
  // A queued or unanswered rotation keeps the current key revealable (#340).
  const pending = await revealClient({
    ...reveal,
    state: 'rotation_pending',
  }).revealFileVaultRecoveryKeyInWindow('synthetic-channel', 'device_recovery')
  assert.equal(pending.state, 'rotation_pending')
  sent.pop()
  assert.deepEqual(
    sent.map(({ url, body }) => ({ url, body })),
    [
      {
        url: '/api/v1/mdm/filevault/devices/synthetic-channel/recovery-key/reveal',
        body: { reasonCode: 'device_recovery' },
      },
    ],
  )
  for (const request of sent)
    assert.equal(request.headers.get('Idempotency-Key'), null)
  // Only a current-key success for the requested channel parses.
  for (const invalid of [
    { ...reveal, deviceChannelId: 'other-channel' },
    { ...reveal, recoveryKey: 'not-a-recovery-key' },
    { ...reveal, prkGeneration: 0 },
    { ...reveal, state: 'rotation_awaiting_confirmation' },
    { ...reveal, state: 'rotation_unknown_outcome' },
    { ...reveal, previousRecoveryKey: reveal.recoveryKey },
    { ...reveal, previousGeneration: 1 },
    { ...reveal, extra: true },
  ]) {
    await assert.rejects(
      revealClient(invalid).revealFileVaultRecoveryKeyInWindow(
        'synthetic-channel',
        'device_recovery',
      ),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

// The serving router mounts no per-reveal passkey challenge (#1668 AC3): a
// FileVault or Activation Lock reveal runs on the session's shared step-up
// window alone, so the console client has no way to ask for one.
test('the Owner API client has no per-reveal FileVault or Activation Lock challenge', () => {
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async () => {
      throw new Error('no request expected')
    },
  })
  for (const method of [
    'beginActivationLockReveal',
    'beginFileVaultRecoveryKeyReveal',
  ])
    assert.equal(method in client, false, method)
  const source = readFileSync(
    new URL('../src/admin-api.ts', import.meta.url),
    'utf8',
  )
  assert.equal(source.includes('/reveal-challenge'), false)
})

test('MDM enrolment parser carries an iPhone installed-application list and rejects contradictions', async () => {
  const detail = ownerReadResponseFixtures.getMDMEnrolment
  const clientFor = (body: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () => Response.json(body),
    })
  const read = await clientFor(detail).getMDMEnrolment(
    detail.enrolment.enrolmentId,
  )
  assert.equal(read.installedApplications?.status, 'observed')
  assert.equal(read.installedApplications?.items.length, 2)
  assert.equal(
    read.installedApplications?.items[1]?.Identifier,
    'com.example.unmanaged',
  )
  assert.equal(read.installedApplications?.items[1]?.AppStoreVendable, true)
  const apps = detail.installedApplications as unknown as Record<
    string,
    unknown
  >
  const items = apps.items as Record<string, unknown>[]
  for (const invalid of [
    { ...detail, installedApplications: { ...apps, extra: true } },
    { ...detail, installedApplications: { ...apps, status: 'partial' } },
    { ...detail, installedApplications: { ...apps, observedCount: 1 } },
    {
      ...detail,
      installedApplications: { ...apps, items: [items[0], items[0]] },
    },
    {
      ...detail,
      installedApplications: {
        ...apps,
        items: [{ ...items[0], Unknown: 1 }, items[1]],
      },
    },
    {
      ...detail,
      installedApplications: {
        ...apps,
        items: [{ ...items[0], Identifier: '' }, items[1]],
      },
    },
    {
      ...detail,
      installedApplications: {
        ...apps,
        items: [{ ...items[0], DynamicSize: '1' }, items[1]],
      },
    },
    {
      ...detail,
      installedApplications: {
        ...apps,
        items: [{ Name: 'No identifier' }, items[1]],
      },
    },
    {
      ...detail,
      installedApplications: { ...apps, status: 'invalid' },
    },
    {
      ...detail,
      installedApplications: {
        status: 'unavailable',
        observedAt: apps.observedAt,
        observedCount: 0,
        items: [],
      },
    },
    // An iPhone always carries the field; any other platform never does.
    { ...detail, installedApplications: null },
    {
      ...detail,
      enrolment: { ...detail.enrolment, platform: 'macos', modelFamily: 'Mac' },
    },
  ]) {
    await assert.rejects(
      clientFor(invalid).getMDMEnrolment(detail.enrolment.enrolmentId),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
  const invalidList = await clientFor({
    ...detail,
    installedApplications: {
      ...apps,
      status: 'invalid',
      observedCount: 3000,
      items: [],
    },
  }).getMDMEnrolment(detail.enrolment.enrolmentId)
  assert.equal(invalidList.installedApplications?.status, 'invalid')
  const unavailable = await clientFor({
    ...detail,
    installedApplications: {
      status: 'unavailable',
      observedAt: null,
      observedCount: 0,
      items: [],
    },
  }).getMDMEnrolment(detail.enrolment.enrolmentId)
  assert.equal(unavailable.installedApplications?.status, 'unavailable')
})

test('MDM enrolment parser preserves false facts and rejects identity, privacy and availability contradictions', async () => {
  const detail = ownerReadResponseFixtures.getMDMEnrolment
  const clientFor = (body: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () => Response.json(body),
    })
  const read = await clientFor(detail).getMDMEnrolment(
    detail.enrolment.enrolmentId,
  )
  assert.equal(read.inventory.items[0]?.value, false)
  assert.deepEqual(read.channelHold, { state: 'held', heldUntil: null })
  // Ownership is a closed boolean: a User Enrollment device reports true.
  assert.equal(read.personallyOwned, false)
  assert.equal(
    (
      await clientFor({
        ...detail,
        enrolment: { ...detail.enrolment, correlation: 'not-applicable' },
        personallyOwned: true,
      }).getMDMEnrolment(detail.enrolment.enrolmentId)
    ).personallyOwned,
    true,
  )
  // A disabled enrolment may be waiting out the timed hold; a retired one has
  // none and a checked-out one is open.
  const disabled = {
    ...detail,
    enrolment: { ...detail.enrolment, state: 'disabled' },
    actions: detail.actions.map((item) => ({
      ...item,
      available: false,
      reason: 'Enrolment is disabled.',
    })),
  }
  for (const valid of [
    {
      ...disabled,
      channelHold: {
        state: 'awaiting-token-update',
        heldUntil: '2026-10-25T16:15:00Z',
      },
    },
    {
      ...disabled,
      enrolment: { ...detail.enrolment, state: 'retired' },
      channelHold: null,
    },
    {
      ...disabled,
      enrolment: { ...detail.enrolment, state: 'checked-out' },
      channelHold: { state: 'open', heldUntil: null },
    },
  ])
    assert.deepEqual(
      (await clientFor(valid).getMDMEnrolment(detail.enrolment.enrolmentId))
        .channelHold,
      valid.channelHold,
    )
  for (const invalid of [
    { ...detail, deviceChannelId: 'private-channel' },
    {
      ...detail,
      enrolment: {
        ...detail.enrolment,
        enrolmentId: '22222222-2222-4222-8222-222222222222',
      },
    },
    { ...detail, enrolment: { ...detail.enrolment, state: 'retired' } },
    {
      ...detail,
      inventory: {
        ...detail.inventory,
        items: [{ ...detail.inventory.items[0], value: null }],
      },
    },
    Object.fromEntries(
      Object.entries(detail).filter(([key]) => key !== 'personallyOwned'),
    ),
    { ...detail, personallyOwned: 'true' },
    // Ownership and the not-applicable correlation always agree.
    { ...detail, personallyOwned: true },
    {
      ...detail,
      enrolment: { ...detail.enrolment, correlation: 'not-applicable' },
    },
    { ...detail, personallyOwned: null },
    // The channel hold is closed and must agree with the enrolment state.
    Object.fromEntries(
      Object.entries(detail).filter(([key]) => key !== 'channelHold'),
    ),
    { ...detail, channelHold: null },
    {
      ...detail,
      channelHold: { state: 'held', heldUntil: '2026-10-25T16:15:00Z' },
    },
    { ...detail, channelHold: { state: 'held', heldUntil: null, extra: true } },
    { ...detail, channelHold: { state: 'released', heldUntil: null } },
    {
      ...detail,
      channelHold: {
        state: 'awaiting-token-update',
        heldUntil: '2026-10-25T16:15:00Z',
      },
    },
    {
      ...disabled,
      channelHold: { state: 'awaiting-token-update', heldUntil: null },
    },
    {
      ...disabled,
      enrolment: { ...detail.enrolment, state: 'checked-out' },
      channelHold: { state: 'held', heldUntil: null },
    },
    {
      ...disabled,
      enrolment: { ...detail.enrolment, state: 'retired' },
      channelHold: { state: 'open', heldUntil: null },
    },
  ]) {
    await assert.rejects(
      clientFor(invalid).getMDMEnrolment(detail.enrolment.enrolmentId),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

// BMC-0355: the Activation Lock client keeps each route's header contract (the
// reveal routes refuse an Idempotency-Key; the policy requires one), parses
// strictly, and surfaces the clone-flagged refusal code to the console.
test('Activation Lock client keeps the reveal and policy wire contracts', async () => {
  const enrolment = '22222222-2222-4222-8222-222222222222'
  const base = `/api/v1/mdm/enrolments/${enrolment}/activation-lock`
  const calls: {
    path: string
    method: string
    headers: Headers
    body: unknown
  }[] = []
  const answers = new Map<string, () => Response>()
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async (input, init) => {
      const path = String(input)
      calls.push({
        path,
        method: init?.method ?? 'GET',
        headers: new Headers(init?.headers),
        body:
          init?.body === undefined ? undefined : JSON.parse(String(init.body)),
      })
      const answer = answers.get(path)
      assert.ok(answer, `unexpected ${path}`)
      return answer()
    },
  })
  const status = {
    enrolmentId: enrolment,
    custody: 'escrowed',
    platform: 'ios',
    windowStartedAt: '2026-10-20T10:00:00Z',
    windowEndsAt: '2026-11-04T10:00:00Z',
    lastRequestedAt: '2026-10-20T10:05:00Z',
    missedAt: null,
    escrowedAt: '2026-10-20T10:06:00Z',
    escrowCurrent: true,
    activationLockEnabled: false,
    activationLockObservedAt: '2026-10-21T09:00:00Z',
    macObservation: null,
  }
  answers.set(base, () => Response.json(status))
  assert.deepEqual(await client.getMDMActivationLock(enrolment), status)
  const mac = {
    ...status,
    platform: null, // No custody row is needed to read the device's lock status.
    activationLockEnabled: null,
    activationLockObservedAt: null,
    macObservation: {
      state: 'unlocked',
      source: 'apple-business',
      observedAt: '2026-10-21T09:00:00Z',
    },
  }
  answers.set(base, () => Response.json(mac))
  assert.deepEqual(await client.getMDMActivationLock(enrolment), mac)
  const unknown = {
    ...mac,
    macObservation: { state: 'unknown', source: null, observedAt: null },
  }
  answers.set(base, () => Response.json(unknown))
  assert.deepEqual(await client.getMDMActivationLock(enrolment), unknown)
  for (const macObservation of [
    { ...mac.macObservation, source: null },
    { ...mac.macObservation, state: 'unknown' },
    { ...mac.macObservation, orgDeviceId: 'fixture-org-device' },
  ]) {
    answers.set(base, () => Response.json({ ...mac, macObservation }))
    await assert.rejects(
      client.getMDMActivationLock(enrolment),
      ConsoleAPIError,
    )
  }
  answers.set(base, () => Response.json({ ...status, bypassCode: 'x' }))
  await assert.rejects(client.getMDMActivationLock(enrolment), ConsoleAPIError)
  answers.set(base, () => Response.json({ ...status, escrowedAt: null }))
  await assert.rejects(client.getMDMActivationLock(enrolment), ConsoleAPIError)

  const reveal = {
    enrolmentId: enrolment,
    bypassCode: 'FIXTURE-CODE-0001',
    escrowedAt: '2026-10-20T10:06:00Z',
    escrowCurrent: true,
  }
  answers.set(`${base}/bypass-code/reveal`, () => Response.json(reveal))
  // A reveal on the step-up window carries the closed reason and nothing else.
  assert.deepEqual(
    await client.revealActivationLockBypassCodeInWindow(
      enrolment,
      'security_investigation',
    ),
    reveal,
  )
  const windowCall = calls.at(-1)!
  assert.equal(windowCall.path, `${base}/bypass-code/reveal`)
  assert.equal(windowCall.method, 'POST')
  assert.equal(windowCall.headers.get('X-CSRF-Token'), 'csrf-token')
  assert.equal(windowCall.headers.has('Idempotency-Key'), false)
  assert.deepEqual(windowCall.body, { reasonCode: 'security_investigation' })
  await assert.rejects(
    client.revealActivationLockBypassCodeInWindow('not-an-id', 'other'),
    ConsoleAPIError,
  )
  answers.set(`${base}/bypass-code/reveal`, () =>
    Response.json(
      {
        error: 'credential-flagged',
        cause: 'flagged',
        retryable: false,
        requestId: 'r-1',
      },
      { status: 403 },
    ),
  )
  await assert.rejects(
    client.revealActivationLockBypassCodeInWindow(enrolment, 'device_recovery'),
    (error: unknown) =>
      error instanceof OwnerApiError &&
      error.status === 403 &&
      error.failure?.cause.kind === 'http-status' &&
      error.failure.cause.code === 'credential-flagged',
  )

  answers.set(`${base}/policy`, () =>
    Response.json(
      {
        enrolmentId: enrolment,
        commandUuid: '44444444-4444-4444-8444-444444444444',
        allowedWhileSupervised: true,
        state: 'queued',
        requestedAt: '2026-10-21T09:00:00Z',
      },
      { status: 202 },
    ),
  )
  await client.setActivationLockPolicy(enrolment, true, 'policy-key-000000001')
  const policy = calls.at(-1)!
  assert.equal(policy.headers.get('Idempotency-Key'), 'policy-key-000000001')
  assert.deepEqual(policy.body, { allowedWhileSupervised: true })
  await assert.rejects(
    client.setActivationLockPolicy(enrolment, false, 'policy-key-000000002'),
    ConsoleAPIError,
  )
})

// BMC-0445: the Recovery Lock client keeps each route's header contract (every
// GET carries the CSRF token; a change needs an Idempotency-Key; the reveal
// refuses one), parses by exact key, and never echoes a password into an error.
test('Recovery Lock client keeps the change and reveal wire contracts and parses exactly', async () => {
  const enrolment = '22222222-2222-4222-8222-222222222222'
  const credential = '55555555-5555-4555-8555-555555555555'
  const base = `/api/v1/mdm/enrolments/${enrolment}/recovery-lock`
  const calls: {
    path: string
    method: string
    headers: Headers
    body: unknown
  }[] = []
  const answers = new Map<string, () => Response>()
  const client = createOwnerApiClient({
    cookies: () => csrfCookie,
    fetch: async (input, init) => {
      const path = String(input)
      calls.push({
        path,
        method: init?.method ?? 'GET',
        headers: new Headers(init?.headers),
        body:
          init?.body === undefined ? undefined : JSON.parse(String(init.body)),
      })
      const answer = answers.get(path)
      assert.ok(answer, `unexpected ${path}`)
      return answer()
    },
  })
  const status = {
    enrolmentId: enrolment,
    support: 'supported',
    reason: null,
    enabled: true,
    observedAt: '2026-10-21T09:00:00Z',
    readiness: { credential: 'stale', ready: false },
    credentials: [
      {
        credentialId: credential,
        operation: 'set',
        state: 'retiring',
        generationCurrent: false,
        revealable: true,
        requestedAt: '2026-10-20T10:00:00Z',
        resolvedAt: '2026-10-20T10:05:00Z',
      },
    ],
  }
  answers.set(base, () => Response.json(status))
  assert.deepEqual(await client.getMDMRecoveryLock(enrolment), status)
  const read = calls.at(-1)!
  assert.equal(read.method, 'GET')
  assert.equal(read.headers.get('X-CSRF-Token'), 'csrf-token')
  assert.equal(read.headers.has('Idempotency-Key'), false)
  // Every unknown key, nested ones included, refuses the whole response.
  for (const broken of [
    { ...status, password: 'x' },
    { ...status, readiness: { ...status.readiness, extra: true } },
    {
      ...status,
      credentials: [{ ...status.credentials[0], password: 'x' }],
    },
    { ...status, support: 'maybe' },
    { ...status, readiness: { credential: 'ready', ready: false } },
    { ...status, enrolmentId: '33333333-3333-4333-8333-333333333333' },
    { ...status, enabled: null },
    {
      ...status,
      credentials: [{ ...status.credentials[0], state: 'adopted' }],
    },
    {
      ...status,
      credentials: [{ ...status.credentials[0], operation: 'verify' }],
    },
  ]) {
    answers.set(base, () => Response.json(broken))
    await assert.rejects(client.getMDMRecoveryLock(enrolment), ConsoleAPIError)
  }
  answers.set(base, () => Response.json({ ...status, credentials: [] }))
  await client.getMDMRecoveryLock('not-a-uuid').then(
    () => assert.fail('a non-canonical id must be refused'),
    (error: unknown) => assert.ok(error instanceof ConsoleAPIError),
  )

  const receipt = (operation: string, state: string, id = credential) => ({
    enrolmentId: enrolment,
    credentialId: id,
    commandUuid: '44444444-4444-4444-8444-444444444444',
    operation,
    state,
    requestedAt: '2026-10-21T09:00:00Z',
  })
  answers.set(`${base}/changes`, () =>
    Response.json(receipt('set', 'pending'), { status: 202 }),
  )
  assert.deepEqual(
    await client.requestMDMRecoveryLockChange(
      enrolment,
      { operation: 'set' },
      'change-key-0000001',
    ),
    receipt('set', 'pending'),
  )
  const change = calls.at(-1)!
  assert.equal(change.method, 'POST')
  assert.equal(change.headers.get('Idempotency-Key'), 'change-key-0000001')
  assert.equal(change.headers.get('X-CSRF-Token'), 'csrf-token')
  assert.deepEqual(change.body, { operation: 'set' })
  answers.set(`${base}/changes`, () =>
    Response.json(receipt('adopt', 'verifying', credential), { status: 202 }),
  )
  await client.requestMDMRecoveryLockChange(
    enrolment,
    { operation: 'adopt', credentialId: credential },
    'change-key-0000002',
  )
  assert.deepEqual(calls.at(-1)!.body, {
    operation: 'adopt',
    credentialId: credential,
  })
  // A receipt for another operation, or a state the operation cannot start in,
  // is not an accepted change.
  for (const wrong of [
    receipt('rotate', 'pending'),
    receipt('adopt', 'pending'),
    { ...receipt('adopt', 'verifying'), extra: 1 },
    { ...receipt('adopt', 'verifying'), commandUuid: 'nope' },
  ]) {
    answers.set(`${base}/changes`, () => Response.json(wrong, { status: 202 }))
    await assert.rejects(
      client.requestMDMRecoveryLockChange(
        enrolment,
        { operation: 'adopt', credentialId: credential },
        'change-key-0000003',
      ),
      ConsoleAPIError,
    )
  }
  answers.set(`${base}/changes`, () =>
    Response.json(receipt('set', 'pending'), { status: 200 }),
  )
  await assert.rejects(
    client.requestMDMRecoveryLockChange(
      enrolment,
      { operation: 'set' },
      'change-key-0000004',
    ),
    OwnerApiError,
  )

  const fixturePassword = 'FIXTURE-RL-0001-0002-0003'
  answers.set(`${base}/reveal`, () =>
    Response.json({
      enrolmentId: enrolment,
      credentialId: credential,
      password: fixturePassword,
      state: 'retiring',
      generationCurrent: false,
    }),
  )
  const revealed = await client.revealMDMRecoveryLockPassword(
    enrolment,
    credential,
    'device_recovery',
  )
  assert.equal(revealed.password, fixturePassword)
  const reveal = calls.at(-1)!
  assert.equal(reveal.method, 'POST')
  assert.equal(reveal.headers.has('Idempotency-Key'), false)
  assert.equal(reveal.headers.get('X-CSRF-Token'), 'csrf-token')
  assert.deepEqual(reveal.body, {
    credentialId: credential,
    reasonCode: 'device_recovery',
  })
  // A malformed reveal is refused without describing, logging or throwing the
  // password it carried.
  const diagnostics: unknown[][] = []
  const originalError = console.error
  console.error = (...values: unknown[]) => diagnostics.push(values)
  try {
    for (const broken of [
      {
        enrolmentId: enrolment,
        credentialId: credential,
        password: fixturePassword,
        state: 'current',
      },
      {
        enrolmentId: enrolment,
        credentialId: credential,
        password: fixturePassword,
        state: 'superseded',
        generationCurrent: true,
      },
      {
        enrolmentId: enrolment,
        credentialId: credential,
        password: '',
        state: 'current',
        generationCurrent: true,
      },
      {
        enrolmentId: enrolment,
        credentialId: credential,
        password: fixturePassword,
        state: 'current',
        generationCurrent: true,
        note: fixturePassword,
      },
    ]) {
      answers.set(`${base}/reveal`, () => Response.json(broken))
      await assert.rejects(
        client.revealMDMRecoveryLockPassword(
          enrolment,
          credential,
          'device_recovery',
        ),
        (error: unknown) =>
          error instanceof ConsoleAPIError &&
          !JSON.stringify(error).includes(fixturePassword) &&
          !String(error.message).includes(fixturePassword),
      )
    }
  } finally {
    console.error = originalError
  }
  assert.equal(JSON.stringify(diagnostics).includes(fixturePassword), false)
  answers.set(`${base}/reveal`, () =>
    Response.json({ error: 'forbidden' }, { status: 403 }),
  )
  await assert.rejects(
    client.revealMDMRecoveryLockPassword(enrolment, credential, 'other'),
    (error: unknown) => error instanceof OwnerApiError && error.status === 403,
  )
})

test('managed administrator reads list every version and profile, and a policy save carries its revision', async () => {
  const enrolment = '11111111-1111-4111-8111-111111111111'
  const version = (n: number, state: string) => ({
    credentialId: `${String(n).padStart(8, '0')}-2222-4222-8222-222222222222`,
    operation: n === 0 ? 'create' : 'rotate',
    state,
    generationCurrent: true,
    revealable: state !== 'failed',
    requestedAt: '2026-11-01T00:00:00Z',
    resolvedAt: '2026-11-01T00:01:00Z',
  })
  const failed = Array.from({ length: 20 }, (_, i) => version(i + 2, 'failed'))
  const status = (credentials: unknown[], current: string | null) => ({
    enrolmentId: enrolment,
    account: null,
    currentCredentialId: current,
    rotationDueAt: null,
    rotationDue: false,
    rotationBlockedReason: null,
    credentials,
  })
  const read = (value: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () => Response.json(value),
    }).getMDMLocalAdmin(enrolment)
  const current = version(1, 'current')
  // More than 20 versions: the current one and the creation stay readable.
  const listed = await read(
    status(
      [...failed, current, version(0, 'superseded')],
      current.credentialId,
    ),
  )
  assert.equal(listed.credentials.length, 22)
  // A status naming a current version it does not list is refused.
  await assert.rejects(
    read(status(failed, current.credentialId)),
    ConsoleAPIError,
  )

  const profile = (revision: number, conflicts: number) => ({
    serverId: 'ade-server',
    profileUuid: `P${revision}`,
    profileName: 'Synthetic',
    awaitDeviceConfigured: true,
    policy:
      revision === 0
        ? null
        : {
            adminShortName: 'fleetadmin',
            adminFullName: null,
            adminHidden: true,
            primaryAccount: 'standard',
            rotationIntervalDays: 30,
          },
    revision,
    updatedAt: revision === 0 ? null : '2026-11-01T00:00:00Z',
    lateReleaseCount: 0,
    conflicts: Array.from({ length: conflicts }, (_, i) => ({
      enrolmentId: `${String(i).padStart(8, '0')}-3333-4333-8333-333333333333`,
      reason: 'short-name-exists',
    })),
  })
  const policies = (value: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () => Response.json(value),
    }).getMDMLocalAdminPolicies()
  const many = await policies({
    profiles: [
      profile(3, 101),
      ...Array.from({ length: 256 }, () => profile(0, 0)),
    ],
  })
  assert.equal(many.length, 257)
  assert.equal(many[0]!.conflicts.length, 101)
  assert.equal(many[0]!.revision, 3)
  assert.equal(many[0]!.lateReleaseCount, 0)
  assert.equal(
    (
      await policies({ profiles: [{ ...profile(3, 0), lateReleaseCount: 4 }] })
    )[0]!.lateReleaseCount,
    4,
  )
  for (const bad of [-1, 1.5, '2', null, undefined]) {
    await assert.rejects(
      policies({ profiles: [{ ...profile(3, 0), lateReleaseCount: bad }] }),
      ConsoleAPIError,
    )
  }
  await assert.rejects(
    policies({ profiles: [{ ...profile(0, 0), lateReleaseCount: 1 }] }),
    ConsoleAPIError,
  )
  await assert.rejects(
    policies({ profiles: [{ ...profile(0, 0), revision: 2 }] }),
    ConsoleAPIError,
  )

  let sent: Record<string, unknown> | null = null
  const save = (answer: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async (_input, init) => {
        sent = JSON.parse(String(init?.body))
        return Response.json(answer)
      },
    }).saveMDMLocalAdminPolicy({
      serverId: 'ade-server',
      profileUuid: 'P3',
      adminShortName: 'fleetadmin',
      adminFullName: null,
      adminHidden: true,
      primaryAccount: 'standard',
      rotationIntervalDays: 30,
      expectedRevision: 3,
    })
  const saved = await save({ ...profile(4, 0), profileUuid: 'P3' })
  assert.equal(saved.revision, 4)
  assert.equal(sent!.expectedRevision, 3)
  // An answer that is not the next revision is not the save that was sent.
  await assert.rejects(
    save({ ...profile(3, 0), profileUuid: 'P3' }),
    ConsoleAPIError,
  )
})

test('package adoption reads refuse an adopted install with an installer or a conflict without a reason', async () => {
  const adopted = {
    kind: 'formula',
    identity: 'homebrew/core/jq',
    state: 'adopted',
    conflict: null,
    minimumVersion: null,
    observedVersions: ['1.7.1'],
    observedTaps: ['homebrew/core'],
    installExecutionId: null,
    effectiveRevision: 3,
    decidedAt: '2026-11-26T10:00:00Z',
    confirmedAt: '2026-11-26T10:00:00Z',
    stale: false,
  }
  const read = (items: readonly unknown[]) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () => Response.json({ deviceId: deviceID, items }),
    }).getPackageAdoption(deviceID)
  const page = await read([
    adopted,
    {
      ...adopted,
      identity: 'homebrew/core/wget',
      state: 'conflict',
      conflict: 'wrong-tap',
      observedTaps: ['other/tools'],
    },
  ])
  assert.deepEqual(
    page.items.map((item) => item.state),
    ['adopted', 'conflict'],
  )
  for (const malformed of [
    { ...adopted, installExecutionId: '11111111-1111-4111-8111-111111111111' },
    { ...adopted, state: 'conflict' },
    { ...adopted, conflict: 'wrong-tap' },
    { ...adopted, state: 'reinstalled' },
  ]) {
    await assert.rejects(
      read([malformed]),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
  await assert.rejects(
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () =>
        Response.json({
          deviceId: '22222222-2222-4222-8222-222222222222',
          items: [],
        }),
    }).getPackageAdoption(deviceID),
    (error: unknown) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
})

const settingsActionNames = [
  'device-name',
  'time-zone',
  'wallpaper',
  'data-roaming',
  'personal-hotspot',
  'bluetooth',
  'refresh-cellular-plans',
  'clear-restrictions-password',
] as const

test('MDM enrolment parser accepts the Shared iPad actions only as whole shapes', async () => {
  const detail = ownerReadResponseFixtures.getMDMEnrolment
  const clientFor = (body: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () => Response.json(body),
    })
  const offer = (names: readonly string[]) =>
    names.map((action) => ({ action, available: true, reason: null }))
  const items = settingsActionNames.slice(0, 6)
  const sharedItems = [
    'shared-device-configuration',
    'app-analytics',
    'diagnostic-submission',
  ]
  for (const names of [
    [...settingsActionNames, ...sharedItems, 'log-out-user', 'delete-user'],
    [...items, ...sharedItems],
  ]) {
    const actions = offer(names)
    const read = await clientFor({
      ...detail,
      enrolment: { ...detail.enrolment, modelFamily: 'iPad' },
      settingsCommands: { actions },
    }).getMDMEnrolment(detail.enrolment.enrolmentId)
    assert.deepEqual(read.settingsCommands?.actions, actions)
  }
  for (const names of [
    // A partial set of Shared iPad actions is not one of the served shapes.
    [...settingsActionNames, 'shared-device-configuration'],
    [...settingsActionNames, 'log-out-user', 'delete-user'],
    [...items, 'shared-device-configuration', 'app-analytics'],
    // LogOutUser and DeleteUser are Owner commands, never in the item shape.
    [...items, 'log-out-user'],
    [...items, 'delete-user'],
  ]) {
    await assert.rejects(
      clientFor({
        ...detail,
        settingsCommands: { actions: offer(names) },
      }).getMDMEnrolment(detail.enrolment.enrolmentId),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

test('MDM enrolment parser carries the iOS Settings actions and rejects contradictions', async () => {
  const detail = ownerReadResponseFixtures.getMDMEnrolment
  const clientFor = (body: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () => Response.json(body),
    })
  const actions = settingsActionNames.map((action, index) =>
    index === 0
      ? {
          action,
          available: false,
          reason: 'Requires a supervised iPhone or iPad.',
        }
      : { action, available: true, reason: null },
  )
  const read = await clientFor({
    ...detail,
    settingsCommands: { actions },
  }).getMDMEnrolment(detail.enrolment.enrolmentId)
  assert.deepEqual(read.settingsCommands?.actions, actions)
  assert.equal(
    (await clientFor(detail).getMDMEnrolment(detail.enrolment.enrolmentId))
      .settingsCommands,
    null,
  )
  for (const invalid of [
    { ...detail, settingsCommands: { actions, extra: true } },
    { ...detail, settingsCommands: { actions: actions.slice(1) } },
    {
      ...detail,
      settingsCommands: { actions: [...actions.slice(1), actions[1]] },
    },
    {
      ...detail,
      settingsCommands: {
        actions: [
          { action: 'voice-roaming', available: true, reason: null },
          ...actions.slice(1),
        ],
      },
    },
    {
      ...detail,
      settingsCommands: {
        actions: [{ ...actions[0], available: true }, ...actions.slice(1)],
      },
    },
    // Only an iPhone or iPad lists Settings actions.
    {
      ...detail,
      enrolment: { ...detail.enrolment, platform: 'macos', modelFamily: 'Mac' },
      installedApplications: null,
      settingsCommands: { actions },
    },
    // An inactive enrolment never offers an available action.
    {
      ...detail,
      enrolment: { ...detail.enrolment, state: 'disabled' },
      settingsCommands: { actions },
    },
  ]) {
    await assert.rejects(
      clientFor(invalid).getMDMEnrolment(detail.enrolment.enrolmentId),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

test('Settings command client sends the closed request and checks the value-free receipt', async () => {
  const enrolmentId = '11111111-1111-4111-8111-111111111111'
  const receipt = (command: string, item: string | null) => ({
    enrolmentId,
    commandUuid: '88888888-8888-4888-8888-888888888888',
    command,
    item,
    state: 'queued',
    requestedAt: '2026-11-26T10:00:00Z',
  })
  const sent: { url: string; body: unknown; key: string | null }[] = []
  const clientFor = (reply: unknown, status = 202) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async (input, init) => {
        sent.push({
          url: String(input),
          body: JSON.parse(String(init?.body)),
          key: new Headers(init?.headers).get('Idempotency-Key'),
        })
        return Response.json(reply, { status })
      },
    })
  await clientFor(receipt('Settings', 'DeviceName')).queueSettingsCommand(
    enrolmentId,
    { command: 'Settings', item: 'DeviceName', deviceName: 'Lab iPhone' },
    'settings-key-0000000001',
  )
  await clientFor(receipt('RefreshCellularPlans', null)).queueSettingsCommand(
    enrolmentId,
    {
      command: 'RefreshCellularPlans',
      esimServerUrl: 'https://carrier.example.test/esim',
    },
    'settings-key-0000000002',
  )
  assert.deepEqual(sent, [
    {
      url: `/api/v1/mdm/enrolments/${enrolmentId}/settings-commands`,
      body: {
        command: 'Settings',
        item: 'DeviceName',
        deviceName: 'Lab iPhone',
      },
      key: 'settings-key-0000000001',
    },
    {
      url: `/api/v1/mdm/enrolments/${enrolmentId}/settings-commands`,
      body: {
        command: 'RefreshCellularPlans',
        esimServerUrl: 'https://carrier.example.test/esim',
      },
      key: 'settings-key-0000000002',
    },
  ])
  // A receipt for another item, a Settings receipt without its item, or one
  // carrying a value is not a confirmation.
  for (const [reply, request] of [
    [
      receipt('Settings', 'TimeZone'),
      { command: 'Settings', item: 'DeviceName', deviceName: 'Lab' },
    ],
    [
      receipt('Settings', null),
      { command: 'Settings', item: 'DeviceName', deviceName: 'Lab' },
    ],
    [
      receipt('ClearRestrictionsPassword', 'DataRoaming'),
      { command: 'ClearRestrictionsPassword', confirmation: 'x' },
    ],
    [
      { ...receipt('Settings', 'DeviceName'), deviceName: 'Lab' },
      { command: 'Settings', item: 'DeviceName', deviceName: 'Lab' },
    ],
  ] as const) {
    await assert.rejects(
      clientFor(reply).queueSettingsCommand(
        enrolmentId,
        request,
        'settings-key-0000000003',
      ),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
  await assert.rejects(
    clientFor({}, 400).queueSettingsCommand(
      enrolmentId,
      { command: 'ClearRestrictionsPassword', confirmation: 'wrong' },
      'settings-key-0000000004',
    ),
    (error: unknown) => error instanceof OwnerApiError && error.status === 400,
  )
})

test('getMDMEnrolment eligibility view requests ?view=eligibility and parses strict eligibility fields', async () => {
  const detail = ownerReadResponseFixtures.getMDMEnrolment
  const eligibility = {
    enrolment: detail.enrolment,
    actions: detail.actions,
    lostMode: detail.lostMode,
  }
  const seen: { url: string; prefer: string | null }[] = []
  const clientFor = (value: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async (input, init) => {
        seen.push({
          url: String(input),
          prefer: new Headers(init?.headers).get('Prefer'),
        })
        return Response.json(value)
      },
    })
  const parsed = await clientFor(eligibility).getMDMEnrolment(
    detail.enrolment.enrolmentId,
    { view: 'eligibility' },
  )
  assert.deepEqual(parsed, eligibility)
  assert.deepEqual(seen, [
    {
      url: `/api/v1/mdm/enrolments/${detail.enrolment.enrolmentId}?view=eligibility`,
      prefer: null,
    },
  ])
  const verified = {
    ...eligibility,
    enrolment: {
      ...detail.enrolment,
      platform: 'macos',
      modelFamily: 'Mac',
      correlation: 'verified',
    },
    lostMode: null,
    verifiedAgentDeviceId: ownerReadResponseFixtures.getDevice.id,
  }
  assert.deepEqual(
    await clientFor(verified).getMDMEnrolment(detail.enrolment.enrolmentId, {
      view: 'eligibility',
    }),
    verified,
  )
  for (const invalid of [
    { ...eligibility, verifiedAgentDeviceId: verified.verifiedAgentDeviceId },
    { ...verified, verifiedAgentDeviceId: 'bad-id' },
    { ...verified, enrolment: { ...verified.enrolment, correlation: 'high' } },
    { ...verified, unexpectedServerField: true },
    detail,
    { ...eligibility, unexpectedServerField: true },
    { enrolment: detail.enrolment, actions: detail.actions },
  ]) {
    await assert.rejects(
      clientFor(invalid).getMDMEnrolment(detail.enrolment.enrolmentId, {
        view: 'eligibility',
      }),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

test('Homebrew breach review accepts previous predictions and refuses ambiguous membership results', async () => {
  const read = (smartGroupChanges: unknown) =>
    createOwnerApiClient({
      cookies: () => csrfCookie,
      fetch: async () =>
        Response.json({
          executionId: deviceID,
          outcome: 'containment-breach',
          acceptedAt: '2026-10-28T10:00:00Z',
          operation: 'install',
          targetKind: 'formula',
          targetIdentity: 'fixture',
          inventoryCollectedAt: null,
          changes: [],
          statusAfterClearance: 'not-evaluated',
          smartGroupChanges,
        }),
    }).reviewHomebrewBreach(deviceID)
  const group = { groupId: deviceID, groupName: 'Directory team' }
  for (const change of ['join', 'leave', 'unavailable']) {
    const changes = [{ ...group, change }]
    assert.deepEqual((await read(changes)).smartGroupChanges, changes)
  }
  assert.deepEqual((await read([])).smartGroupChanges, [])
  for (const invalid of [
    null,
    undefined,
    [group],
    [{ ...group, change: 'ignored' }],
    [{ ...group, change: 'unavailable', raw: true }],
  ]) {
    await assert.rejects(
      read(invalid),
      (error: unknown) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})
