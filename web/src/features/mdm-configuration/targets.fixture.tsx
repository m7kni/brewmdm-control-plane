import { createRoot } from 'react-dom/client'
import { createMemoryRouter, Link, Outlet, RouterProvider } from 'react-router'
import { UnsavedChangesGuard } from '../../components/unsaved-changes-guard'
import { InstalledApplications } from '../mdm-enrolments/installed-applications'
import { CapabilityProvider } from '../../auth/CapabilityContext'
import { createAuthClient, humanRoles } from '../../auth-client'
import type { MDMFleetEnrolment } from '../../admin-api'
import withdrawalPreviewRequest from './withdrawal-preview-request.fixture.json' with { type: 'json' }
import declarationResponse from '../mdm-declarations/server-response.fixture.json'
import libraryResponse from './library.fixture.json'
import pppcDescriptor from '../../../e2e/fixtures/pppc-editor-descriptor.json'

const id = (n: number) =>
  `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`
const date = '2026-01-01T00:00:00Z'
const identifier = 'example.test.targets'
const profile = {
  family: 'profile',
  class: 'profile',
  schema: 'loginwindow',
  payloadType: 'com.apple.loginwindow',
  title: 'Login Window',
  help: '',
  support: [{ OS: 'macOS', Introduced: '10.7', DeviceChannel: true }],
  fieldCount: 0,
}
const declaration = {
  ...profile,
  family: 'declaration',
  class: 'configuration',
  schema: 'safari.settings',
  payloadType: 'com.apple.configuration.safari.settings',
  title: 'Safari settings',
  support: [],
}
const envelope = { format: 'brewmdm.mdm-builder/v1', appleRevision: 'fixture' }
const managedApp = {
  ...declaration,
  schema: 'app.managed',
  payloadType: 'com.apple.configuration.app.managed',
  title: 'Managed app',
}
const credential = {
  ...declaration,
  class: 'asset',
  schema: 'credential.scep',
  payloadType: 'com.apple.asset.credential.scep',
  title: 'SCEP credential',
}
const appSettings = {
  ...declaration,
  schema: 'app.settings',
  payloadType: 'com.apple.configuration.app.settings',
  support: [
    {
      OS: 'iOS',
      Introduced: '27.0',
      AllowedEnrollments: ['supervised'],
      AllowedScopes: ['system'],
    },
  ],
}
const blockGroup = {
  id: id(7),
  name: 'Fixture group',
  kind: 'static',
  currentRevision: 1,
  ownership: null,
  description: null,
  memberCount: 5,
  endpointCount: 0,
  createdAt: date,
  updatedAt: date,
}
const blockRequirements = appSettings.support
const blockDevice = { enrolmentId: id(2) }
const fixtureMode = location.search.slice(1)
const booleanWriter = fixtureMode === 'optional-booleans'
const booleanReader = fixtureMode === 'optional-booleans-reader'
const intent = fixtureMode.startsWith('intent-')
  ? fixtureMode.slice('intent-'.length)
  : ''
const walk = fixtureMode === 'walk' || intent !== ''
const deferBlockSave =
  fixtureMode === 'block-session-replaced' ||
  fixtureMode === 'block-cookie-replaced'
const blockMode =
  fixtureMode === 'block-app' ||
  fixtureMode === 'block-app-fleet' ||
  fixtureMode === 'block-viewer' ||
  deferBlockSave
let blockUserId = id(50)
const blockCapabilities = [
  'fleet.read',
  'operations.read',
  'operations.create',
  'device-groups.read',
] as const
let blockIdentifier: string | undefined
let activationAttempted = false
const enrolments = (
  [
    {
      enrolmentId: id(1),
      platform: 'macos',
      modelFamily: 'Mac',
      deviceName: 'Fixture workbench',
      serialNumber: 'FIXTURE-MAC-SERIAL',
    },
    {
      enrolmentId: id(2),
      platform: 'ios',
      modelFamily: 'iPad',
      serialNumber: null,
    },
  ] as const
).map((enrolment): MDMFleetEnrolment => ({
  ...enrolment,
  osVersion: null,
  state: 'active',
  correlation: 'uncorrelated',
  lastSeenAt: date,
  createdAt: date,
  apns: {
    lastOutcome: null,
    lastOutcomeAt: null,
    contactAfterAcceptance: null,
  },
  enrolmentType: 'device',
  supervised: true,
  ade: false,
  bootstrapEscrow: 'absent',
}))
const assignments = [id(3), id(4)].map((enrolmentId) => ({
  enrolmentId,
  assignedAt: date,
  ownership: 'direct',
}))
const source = id(5)
const profileRevisionIds = [source, id(36), id(37), id(38), id(39), id(40)]
const profileUUIDs = (contents: string) =>
  [...contents.matchAll(/<key>PayloadUUID<\/key><string>([^<]+)/gu)].map(
    (match) => match[1],
  )
let groupProfileSource = source
let groupProfileRevision = 1
let competingRevision = false
const failedDeliveryKeys = new Map<string, string>()
const profileDeliveryAttempts: string[] = []
let lostReplacement: {
  readonly key: string
  readonly path: string
  readonly body: string
  readonly receipt: {
    readonly profileId: string
    readonly revision: number
    readonly previousProfileId: string
    readonly reinstall: false
    readonly workloads: readonly string[]
    readonly standingAssignments: readonly string[]
  }
} | null = null
let libraryReads = 0
let currentGroupProfile = ''
const revision = id(6)
const newPath = '/library/configuration/new'
const libraryPath = '/library?search=Fixture+profile'
const editPath = `/library/configuration/declaration/${source}/edit`
const sessionIdentity = {}
const namedAssignment = fixtureMode === 'named-assignment'
const allDevicesScenario = fixtureMode === 'all-devices' || namedAssignment
const startersAnomalyScenario = fixtureMode === 'starters-anomaly'
const pickerRetry = fixtureMode === 'picker-retry'
const startersScenario =
  fixtureMode === 'starters' ||
  fixtureMode === 'firewall-targets' ||
  booleanWriter ||
  booleanReader ||
  startersAnomalyScenario ||
  pickerRetry
let typesFailed = false
let enrolmentsFailed = false
let anomalyResolved = false
const directProfileRetry = fixtureMode === 'direct-profile-retry'
const blockedDirect = fixtureMode === 'blocked-direct'
const profileRevisions =
  blockedDirect || fixtureMode === 'profile-revisions' || directProfileRetry
const groupOnly =
  fixtureMode === 'group-only' ||
  fixtureMode === 'no-group-read' ||
  profileRevisions
const previewRetry = fixtureMode === 'preview-retry'
let previewAttempts = 0
let publicationAttempts = 0
const directTargets: unknown[] = []
const retryEvidence = document.documentElement.dataset
if (allDevicesScenario || previewRetry || groupOnly)
  retryEvidence.publicationAttempts = '0'
if (startersScenario) {
  retryEvidence.declarationWrites = '0'
  retryEvidence.profileWrites = '0'
  retryEvidence.fileVaultWrites = '0'
  if (startersAnomalyScenario) retryEvidence.anomalyResolves = '0'
}
const starterMacSupport = [
  {
    OS: 'macOS',
    Introduced: '13.0',
    DeviceChannel: true,
    UserChannel: false,
    UserEnrollmentMode: 'forbidden',
    RequiresADE: false,
  },
]
const starterTypes = [
  {
    family: 'profile',
    class: 'profile',
    schema: 'com.apple.MCX.FileVault2',
    payloadType: 'com.apple.MCX.FileVault2',
    title: 'FDE FileVault',
    help: '',
    support: starterMacSupport,
    fieldCount: 3,
  },
  {
    family: 'profile',
    class: 'profile',
    schema: 'com.apple.security.firewall',
    payloadType: 'com.apple.security.firewall',
    title: 'Firewall',
    help: '',
    support: starterMacSupport,
    fieldCount: 5,
  },
  {
    family: 'profile',
    class: 'profile',
    schema: 'com.apple.systempolicy.control',
    payloadType: 'com.apple.systempolicy.control',
    title: 'System Policy Control',
    help: '',
    support: starterMacSupport,
    fieldCount: 2,
  },
  {
    family: 'declaration',
    class: 'configuration',
    schema: 'passcode.settings',
    payloadType: 'com.apple.configuration.passcode.settings',
    title: 'Passcode:Settings',
    help: '',
    support: [
      {
        OS: 'macOS',
        Introduced: '13.0',
        AllowedEnrollments: ['supervised', 'local'],
        AllowedScopes: ['system', 'user'],
      },
    ],
    fieldCount: 6,
  },
]
const privacyType = {
  ...starterTypes[0]!,
  schema: pppcDescriptor.payloadType,
  payloadType: pppcDescriptor.payloadType,
  title: 'Fixture privacy preferences',
  fieldCount: 0,
}
const starterField = (
  wireKey: string,
  valueType: string,
  extra: Record<string, unknown> = {},
) => ({
  path: wireKey,
  wireKey,
  title: wireKey,
  help: '',
  valueType,
  required: false,
  support: starterMacSupport,
  ...extra,
})
const withdrawalFixture = fixtureMode.startsWith('withdraw')
const deadlineScenario = fixtureMode === 'withdraw-deadline'
const withdrawalKind = deadlineScenario ? 'declaration' : 'profile'
const withdrawalReference = deadlineScenario ? source : identifier
const withdrawalKey = deadlineScenario ? 'declarationId' : 'payloadIdentifier'
const deadlineExtensions = [1, 2].map((device) => ({
  enrolmentId: id(device),
  version: '27.1',
  beforeDeadline: '2026-12-01T18:00:00',
  afterDeadline: '2026-12-20T18:00:00',
}))
const group = { id: id(13), name: 'Pilot ring', memberCount: 1 }
const builtIn = {
  id: 'all-macos-devices',
  name: 'All devices (macOS)',
  memberCount: null,
}
let previewed: unknown[] = []
let assigned: unknown[] = allDevicesScenario
  ? [
      {
        id: id(14),
        kind: 'profile',
        sourceId: source,
        revision: '',
        roles: [],
        includeGroups: [builtIn.id],
        excludeGroups: [],
        exceptions: {},
      },
    ]
  : []
// A new profile must not claim an identifier the library already lists.
let profilePublished =
  fixtureMode === 'profile' || allDevicesScenario || withdrawalFixture
let withdrawn = false
let archived = false
let withdrawalPosts = 0
let archiveDeletes = 0
let exactPreviews = 0
let cohortPreviews = 0
const setToken = () => exactPreviews.toString(16).padStart(64, '0')
const cohortPreviewId = () => id(40 + cohortPreviews)
const manyDevices = fixtureMode === 'withdraw-many'
const withdrawalDevices = manyDevices ? 5000 : 2
const counts =
  deadlineScenario || manyDevices
    ? { direct: withdrawalDevices, layer: 0, cohort: 0 }
    : { direct: 1, layer: 1, cohort: 1 }

document.cookie = '__Host-brewmdm-csrf=fixture-csrf; Path=/; Secure'
// Only synthetic responses. Never fall through to network fetch.
window.fetch = async (input, init) => {
  const url = new URL(String(input), window.location.href)
  const headers = new Headers(init?.headers)
  switch (url.pathname) {
    case '/api/v1/session':
      if (!blockMode) break
      return Response.json({
        authenticated: true,
        userId: blockUserId,
        displayName: null,
        role: 'custom',
        ownerAuthority: false,
        scope: 'general',
        capabilities: blockCapabilities,
        idleExpiresAt: date,
        absoluteExpiresAt: date,
      })
    case '/api/v1/mdm/configuration-withdrawals/preview': {
      if (
        !withdrawalFixture ||
        init?.method !== 'GET' ||
        headers.get('X-CSRF-Token') !== 'fixture-csrf' ||
        headers.has('Content-Type') ||
        headers.has('Idempotency-Key') ||
        url.searchParams.size !== 1 ||
        url.searchParams.get(withdrawalKey) !== withdrawalReference
      )
        break
      exactPreviews += 1
      if (fixtureMode === 'withdraw-failed')
        return new Response(null, { status: 503 })
      const empty = withdrawn || fixtureMode === 'withdraw-empty'
      return Response.json({
        configurationKind: withdrawalKind,
        configuration: withdrawalReference,
        devices: empty ? 0 : withdrawalDevices,
        targets: empty ? { direct: 0, layer: 0, cohort: 0 } : counts,
        setToken: setToken(),
        updateDeadlines: !empty && deadlineScenario ? deadlineExtensions : [],
      })
    }
    case '/api/v1/mdm/configuration-withdrawals': {
      if (!withdrawalFixture || typeof init?.body !== 'string') break
      withdrawalPosts += 1
      document.documentElement.dataset.withdrawalPosts = String(withdrawalPosts)
      const body = JSON.parse(init.body)
      if (
        exactPreviews !== withdrawalPosts + 1 ||
        cohortPreviews === 0 ||
        init.method !== 'POST' ||
        headers.get('X-CSRF-Token') !== 'fixture-csrf' ||
        headers.get('Content-Type') !== 'application/json' ||
        (headers.get('Idempotency-Key')?.length ?? 0) < 16 ||
        Object.keys(body).length !== (deadlineScenario ? 4 : 3) ||
        body[withdrawalKey] !== withdrawalReference ||
        body.previewId !== cohortPreviewId() ||
        body.setToken !== setToken()
      )
        break
      if (deadlineScenario) {
        // Go's WithdrawalDeadlineFingerprint for declaration 5, preview 42,
        // and the second exact target read. The first preview was cancelled.
        const mutationFingerprint =
          '910b190040bb0e32ae144508dc116a5c728e05767be75916e2d2d4e7a6cefee6'
        const acks = body.deadlineAcknowledgements
        if (!Array.isArray(acks) || acks.length !== deadlineExtensions.length)
          break
        if (
          !deadlineExtensions.every((extension, index) => {
            const ack = acks[index]
            return (
              ack !== null &&
              typeof ack === 'object' &&
              Object.keys(ack).length === 6 &&
              ack.enrolmentId === extension.enrolmentId &&
              ack.version === extension.version &&
              ack.beforeDeadline === extension.beforeDeadline &&
              ack.afterDeadline === extension.afterDeadline &&
              ack.reason ===
                ['Pilot maintenance', 'Second maintenance'][index] &&
              ack.mutationFingerprint === mutationFingerprint
            )
          })
        )
          break
      }
      if (fixtureMode === 'withdraw-stale' && withdrawalPosts === 1)
        return Response.json(
          { error: 'withdrawal-preview-stale' },
          { status: 409 },
        )
      withdrawn = true
      return Response.json({
        receiptId: id(32),
        configurationKind: withdrawalKind,
        configuration: withdrawalReference,
        previewId: cohortPreviewId(),
        publicationId: id(33),
        previewedDevices: withdrawalDevices,
        withdrawn: counts,
        withdrawnAt: date,
        targetOutcomes:
          deadlineScenario || manyDevices
            ? Array.from({ length: withdrawalDevices }, (_, index) => ({
                kind: 'direct',
                targetId: id(index + 1),
              }))
            : [
                { kind: 'direct', targetId: id(1) },
                { kind: 'layer', targetId: id(34) },
                { kind: 'cohort', targetId: id(2), workloadId: id(35) },
              ],
      })
    }
    case `/api/v1/mdm/builder/library/profile/${source}`:
      if (fixtureMode !== 'withdraw-archive') break
      archiveDeletes += 1
      document.documentElement.dataset.archiveDeletes = String(archiveDeletes)
      if (
        !withdrawn ||
        init?.method !== 'DELETE' ||
        init.body !== undefined ||
        headers.get('X-CSRF-Token') !== 'fixture-csrf' ||
        headers.has('Content-Type')
      )
        break
      archived = true
      return new Response(null, { status: 204 })
    case `/api/v1/mdm/builder/profile-drafts/${source}`:
      if (fixtureMode !== 'withdraw-copy' || init?.method !== 'GET') break
      return Response.json({
        kind: 'sysext',
        name: 'Fixture profile',
        payload: {
          AllowedSystemExtensions: { TEAMFIXTURE: ['app.example.extension'] },
        },
      })
    case '/api/v1/mdm/builder/library':
      if (profileRevisions && url.searchParams.has('configurationId')) {
        retryEvidence.libraryRead =
          url.searchParams.get('configurationId') ?? ''
        retryEvidence.libraryReads = String(++libraryReads)
        return Response.json({
          ...libraryResponse,
          items: [
            {
              ...libraryResponse.items[0],
              id: groupProfileSource,
              revisionId: groupProfileSource,
              revisionCount: groupProfileRevision,
              libraryRevision: groupProfileRevision,
              identifier,
              payloadTypes: [profile.payloadType],
            },
          ],
        })
      }
      if (walk && !profilePublished) return Response.json(libraryResponse)
      if (!profilePublished || archived)
        return Response.json({ status: 'empty', readAt: date, items: [] })
      return Response.json({
        status: 'complete',
        readAt: date,
        items: [
          {
            ...libraryResponse.items[0],
            id: source,
            revisionId: source,
            name: deadlineScenario
              ? 'Fixture update policy'
              : 'Fixture profile',
            ...(deadlineScenario
              ? {
                  kind: 'declaration',
                  class: 'configuration',
                  type: 'com.apple.configuration.softwareupdate.enforcement.specific',
                  payloadTypes: [],
                }
              : {}),
            ...(fixtureMode === 'withdraw-copy'
              ? { editorKind: 'sysext' }
              : {}),
            identifier,
            targets: {
              total: withdrawn ? 0 : deadlineScenario ? 2 : 1,
              ok: 0,
              warn: withdrawn ? 0 : deadlineScenario ? 2 : 1,
              fail: 0,
              withdrawing: 0,
              unactivated: 0,
            },
            layerAssignments: deadlineScenario
              ? null
              : { groups: 0, devices: 0, groupNames: [] },
          },
        ],
      })
    case '/api/v1/mdm/builder/types':
      if (pickerRetry && !typesFailed) {
        typesFailed = true
        return new Response(null, { status: 503 })
      }
      return Response.json({
        ...envelope,
        types: intent
          ? [profile, declaration, managedApp, credential]
          : startersScenario
            ? [...starterTypes, privacyType, profile, declaration]
            : [profile, declaration],
      })
    case `/api/v1/mdm/builder/types/profile/${privacyType.schema}`:
      if (!startersScenario) break
      return Response.json({
        ...envelope,
        type: { ...privacyType, fields: [] },
      })
    case '/api/v1/mdm/profile-editors/pppc/schema':
      if (!pickerRetry || url.searchParams.get('enrolmentId') !== id(11)) break
      return Response.json({
        ...pppcDescriptor,
        target: {
          OS: 'macOS',
          OSVersion: '27.1',
          Channel: 'device',
          Enrollment: 'supervised',
          Scope: 'system',
        },
        fields: pppcDescriptor.fields.map((field) => ({
          ...field,
          available: true,
        })),
      })
    case '/api/v1/mdm/builder/types/profile/com.apple.MCX.FileVault2':
      if (!startersScenario) break
      return Response.json({
        ...envelope,
        type: {
          ...starterTypes[0]!,
          fields: [
            starterField('Enable', 'string', {
              required: true,
              range: ['On', 'Off'],
            }),
            starterField('Defer', 'boolean', { default: 'false' }),
            starterField('UseRecoveryKey', 'boolean', { default: 'true' }),
          ],
        },
      })
    case '/api/v1/mdm/builder/types/profile/com.apple.security.firewall':
      if (!startersScenario) break
      return Response.json({
        ...envelope,
        type: {
          ...starterTypes[1]!,
          fields: [
            starterField('EnableFirewall', 'boolean', { required: true }),
            starterField('EnableStealthMode', 'boolean'),
            starterField('BlockAllIncoming', 'boolean'),
            starterField('AllowSigned', 'boolean', { default: 'true' }),
            starterField('AllowSignedApp', 'boolean', { default: 'true' }),
          ],
        },
      })
    case '/api/v1/mdm/builder/types/profile/com.apple.systempolicy.control':
      if (!startersScenario) break
      return Response.json({
        ...envelope,
        type: {
          ...starterTypes[2]!,
          fields: [
            starterField('EnableAssessment', 'boolean'),
            starterField('AllowIdentifiedDevelopers', 'boolean'),
          ],
        },
      })
    case '/api/v1/mdm/builder/types/declaration/passcode.settings':
      if (!startersScenario) break
      return Response.json({
        ...envelope,
        type: {
          ...starterTypes[3]!,
          fields: [
            starterField('RequirePasscode', 'boolean', { default: 'false' }),
            starterField('MinimumLength', 'integer', {
              default: '0',
              minimum: '0',
              maximum: '16',
            }),
            starterField('MaximumInactivityInMinutes', 'integer', {
              minimum: '0',
              maximum: '15',
            }),
            starterField('RequireComplexPasscode', 'boolean', {
              default: 'false',
            }),
            starterField('MaximumPasscodeAgeInDays', 'integer', {
              minimum: '0',
              maximum: '730',
            }),
            starterField('MaximumFailedAttempts', 'integer', {
              default: '11',
              minimum: '2',
              maximum: '11',
            }),
          ],
        },
      })
    case '/api/v1/mdm/profile-editors/filevault/schema': {
      if (!startersScenario) break
      const support = [
        {
          OS: 'macOS',
          Introduced: '10.13',
          Deprecated: '',
          Removed: '',
          DeviceChannel: true,
          UserChannel: false,
          UserEnrollmentMode: 'forbidden',
          AllowedEnrollments: null,
          AllowedScopes: null,
          AccessRight: '',
          Supervised: null,
          RequiresADE: false,
          SharedIPadMode: '',
          SharedIPadDeviceChannel: null,
          SharedIPadUserChannel: null,
          SharedIPadAllowedScopes: null,
        },
      ]
      return Response.json({
        appleRevision: 'a'.repeat(40),
        target: {
          OS: 'macOS',
          OSVersion: '27.0',
          Channel: 'device',
          Enrollment: 'device',
          Scope: 'system',
        },
        payloadTypes: [
          'com.apple.security.pkcs1',
          'com.apple.security.FDERecoveryKeyEscrow',
          'com.apple.MCX.FileVault2',
        ],
        mode: ['enforce', 'escrow_only', 'exclude'],
        fields: [
          {
            inputKey: 'location',
            payloadType: 'com.apple.security.FDERecoveryKeyEscrow',
            path: 'Location',
            wireKey: 'Location',
            title: 'Location',
            help: 'Escrow location description.',
            valueType: 'string',
            required: true,
            support,
            available: true,
          },
          {
            inputKey: 'deferForceAtUserLoginMaxBypassAttempts',
            payloadType: 'com.apple.MCX.FileVault2',
            path: 'DeferForceAtUserLoginMaxBypassAttempts',
            wireKey: 'DeferForceAtUserLoginMaxBypassAttempts',
            title: 'DeferForceAtUserLoginMaxBypassAttempts',
            help: 'Maximum login bypass attempts.',
            valueType: 'integer',
            required: false,
            minimum: '-1',
            maximum: '9999',
            support,
            available: true,
          },
          {
            inputKey: 'deferDontAskAtUserLogout',
            payloadType: 'com.apple.MCX.FileVault2',
            path: 'DeferDontAskAtUserLogout',
            wireKey: 'DeferDontAskAtUserLogout',
            title: 'DeferDontAskAtUserLogout',
            help: 'Do not prompt at logout.',
            valueType: 'boolean',
            required: false,
            default: 'false',
            support,
            available: true,
          },
          {
            inputKey: 'showRecoveryKey',
            payloadType: 'com.apple.MCX.FileVault2',
            path: 'ShowRecoveryKey',
            wireKey: 'ShowRecoveryKey',
            title: 'ShowRecoveryKey',
            help: 'Show personal recovery key.',
            valueType: 'boolean',
            required: false,
            default: 'true',
            support,
            available: true,
          },
        ],
      })
    }
    case `/api/v1/mdm/filevault/enrolments/${id(1)}/anomalies`:
    case `/api/v1/mdm/filevault/enrolments/${id(11)}/anomalies`:
      if (!startersScenario) break
      return Response.json({
        deviceChannelId: 'channel-1',
        heldCount: startersAnomalyScenario && !anomalyResolved ? 2 : 0,
        anomalyAuditIds:
          startersAnomalyScenario && !anomalyResolved ? [id(70)] : [],
      })
    case `/api/v1/mdm/filevault/devices/channel-1/anomalies/${id(70)}/resolve`:
      if (!startersAnomalyScenario || init?.method !== 'POST') break
      anomalyResolved = true
      retryEvidence.anomalyResolves = String(
        Number(retryEvidence.anomalyResolves ?? 0) + 1,
      )
      return Response.json({ heldCount: 0, openCount: 0, shredded: 2 })
    case '/api/v1/mdm/profile-editors/filevault': {
      if (!startersScenario || init?.method !== 'POST') break
      const req = JSON.parse(String(init.body)) as {
        enrolmentId: string
        displayName: string
        profileIdentifier: string
        payload: Record<string, unknown>
      }
      retryEvidence.fileVaultWrites = String(
        Number(retryEvidence.fileVaultWrites ?? 0) + 1,
      )
      retryEvidence.lastFileVault = String(init.body)
      const docId = id(60)
      return Response.json(
        {
          document: {
            id: docId,
            revisionId: id(61),
            profileId: id(62),
            enrolmentId: req.enrolmentId,
            displayName: req.displayName,
            profileIdentifier: req.profileIdentifier,
            profileUuid: id(63),
            escrowUuid: id(64),
            certificateUuid: id(65),
            enableUuid: id(66),
            escrowEpoch: 1,
            payload: req.payload,
            rotationIntervalMonths: null,
          },
          assignment: {
            id: id(67),
            profileId: id(62),
            profileIdentifier: req.profileIdentifier,
            profileUuid: id(63),
            displayName: req.displayName,
            payloadTypes: [
              'com.apple.security.pkcs1',
              'com.apple.security.FDERecoveryKeyEscrow',
              'com.apple.MCX.FileVault2',
            ],
            commandUuid: null,
            source: 'editor_filevault',
            requestedAt: date,
            documentId: docId,
          },
        },
        { status: 202 },
      )
    }
    case '/api/v1/mdm/builder/types/profile/loginwindow':
      return Response.json({ ...envelope, type: { ...profile, fields: [] } })
    case '/api/v1/mdm/builder/types/declaration/safari.settings':
      return Response.json({
        ...envelope,
        type: { ...declaration, fields: [] },
      })
    case '/api/v1/mdm/builder/types/declaration/app.managed':
      return Response.json({ ...envelope, type: { ...managedApp, fields: [] } })
    case '/api/v1/mdm/builder/types/declaration/credential.scep':
      return Response.json({ ...envelope, type: { ...credential, fields: [] } })
    case '/api/v1/mdm/builder/types/declaration/app.settings':
      return Response.json({
        ...envelope,
        type: {
          ...appSettings,
          fields: [
            { path: 'Allowed', wireKey: 'Allowed', valueType: 'dictionary' },
            {
              path: 'Allowed.DeniedApps',
              wireKey: 'DeniedApps',
              valueType: 'array',
            },
            {
              path: 'Allowed.DeniedApps.AppIdentifier',
              wireKey: 'AppIdentifier',
              valueType: 'string',
              arrayItem: true,
            },
          ].map((field) => ({
            ...field,
            support: blockRequirements,
            title: field.wireKey,
            help: '',
            required: field.arrayItem === true,
          })),
        },
      })
    case '/api/v1/device-groups':
      return Response.json({ items: [blockGroup], nextCursor: null })
    case `/api/v1/device-groups/${id(7)}`:
      return Response.json({
        result: {
          group: blockGroup,
          replayed: false,
          revision: {
            groupId: id(7),
            revision: 1,
            name: blockGroup.name,
            description: null,
            endpointIds: [],
            mdmMembers: [1, 2, 3, 4, 9].map((n) => ({
              enrolmentId: id(n),
              source: 'mdm',
            })),
            createdByUserId: id(8),
            createdAt: date,
            membershipDigest: 'A'.repeat(43),
          },
        },
      })
    case '/api/v1/mdm/enrolments': {
      if (pickerRetry) {
        if (!enrolmentsFailed) {
          enrolmentsFailed = true
          return new Response(null, { status: 503 })
        }
        if (url.searchParams.get('cursor') === id(3))
          return Response.json({
            enrolments: [{ ...enrolments[0]!, enrolmentId: id(11) }],
            nextCursor: null,
          })
        return Response.json({
          enrolments: [
            enrolments[1],
            {
              ...enrolments[0],
              enrolmentId: id(3),
              deviceName: 'Fixture user channel',
              enrolmentType: 'user',
              bootstrapEscrow: 'not-applicable',
              serialNumber: null,
            },
          ],
          nextCursor: id(3),
        })
      }
      const mobile = { ...enrolments[1]!, osVersion: '27.1' }
      return Response.json({
        enrolments: blockMode
          ? [
              enrolments[0],
              mobile,
              { ...mobile, enrolmentId: id(3), supervised: null },
              { ...mobile, enrolmentId: id(4), osVersion: '26.8' },
            ]
          : previewRetry
            ? [
                ...enrolments,
                {
                  ...enrolments[0]!,
                  enrolmentId: id(20),
                  deviceName: 'Fixture group workbench',
                  serialNumber: 'FIXTURE-GROUP-SERIAL',
                },
              ]
            : fixtureMode === 'firewall-targets'
              ? [
                  { ...enrolments[0], osVersion: '15.1' },
                  { ...mobile, modelFamily: 'iPhone' },
                  {
                    ...enrolments[0],
                    enrolmentId: id(33),
                    platform: null,
                    modelFamily: null,
                    deviceName: 'Unknown device',
                    serialNumber: null,
                  },
                ]
              : fixtureMode === 'two-macs' ||
                  fixtureMode === 'profile-revisions'
                ? [
                    enrolments[0],
                    {
                      ...enrolments[0],
                      enrolmentId: id(2),
                      deviceName: 'Second Mac',
                      serialNumber: null,
                      osVersion: '15.0',
                    },
                  ]
                : enrolments,
        nextCursor: null,
      })
    }
    case '/api/v1/mdm/cohorts/sources':
      return Response.json({
        asOf: date,
        complete: true,
        sources: [],
        devices: [],
        groups:
          walk || allDevicesScenario || previewRetry || groupOnly
            ? [builtIn, group]
            : [],
        workloads: assigned,
      })
    case '/api/v1/mdm/cohorts/previews': {
      if (init?.method === 'POST' && typeof init.body === 'string') {
        const { draft, workloads } = JSON.parse(init.body)
        if (draft) {
          if (
            draft.payloadType !== profile.payloadType ||
            Object.keys(draft).sort().join(',') !==
              'changed,identifier,keys,payloadType' ||
            workloads.length !== 1
          )
            break
          const targets = workloads[0].includeGroups.includes(builtIn.id)
            ? [
                {
                  id: id(2),
                  delta: 'unchanged',
                  reason: 'Requires a Mac device enrolment.',
                  overlaps: [],
                },
              ]
            : [
                {
                  id: id(1),
                  delta: 'add',
                  reason: '',
                  overlaps: ['LoginwindowText · Sign-in baseline'],
                },
              ]
          return Response.json({ targets, partial: false })
        }
      }
      if (
        (!groupOnly &&
          !allDevicesScenario &&
          !previewRetry &&
          !withdrawalFixture) ||
        init?.method !== 'POST' ||
        typeof init.body !== 'string'
      )
        break
      const { workloads } = JSON.parse(init.body)
      const workload = workloads[0]
      if (
        workloads.length !== 1 ||
        workload.sourceId !== (groupOnly ? groupProfileSource : source) ||
        workload.kind !== (deadlineScenario ? 'update-policy' : 'profile')
      )
        break
      if (withdrawalFixture) {
        // The Go withdrawal proof submits this request shape to Service.Preview.
        const expected = withdrawalPreviewRequest.workloads[0]!
        if (
          typeof workload.id !== 'string' ||
          !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u.test(workload.id) ||
          Object.keys(workload).length !== Object.keys(expected).length ||
          workload.sourceId !== expected.sourceId ||
          workload.revision !== expected.revision ||
          JSON.stringify(workload.roles) !== JSON.stringify(expected.roles) ||
          JSON.stringify(workload.includeGroups) !==
            JSON.stringify(expected.includeGroups) ||
          JSON.stringify(workload.excludeGroups) !==
            JSON.stringify(expected.excludeGroups) ||
          JSON.stringify(workload.exceptions) !==
            JSON.stringify(expected.exceptions)
        ) {
          return Response.json(
            { error: 'invalid-cohort-request' },
            { status: 400 },
          )
        }
        cohortPreviews += 1
        return Response.json({
          id: cohortPreviewId(),
          asOf: date,
          expiresAt: '2099-01-01T00:00:00Z',
          total: 0,
          publishable: true,
          counts: {
            included: 0,
            excluded: 0,
            unknown: 0,
            conflicting: 0,
            add: 0,
            change: 0,
            withdraw: 0,
            unchanged: 0,
          },
        })
      }
      if (
        JSON.stringify(workload.includeGroups) !==
          JSON.stringify([
            groupOnly || namedAssignment ? group.id : builtIn.id,
          ]) ||
        JSON.stringify(workload.excludeGroups) !==
          JSON.stringify(groupOnly || namedAssignment ? [] : [group.id])
      )
        break
      if (previewRetry) {
        retryEvidence.previewAttempts = String(++previewAttempts)
        if (previewAttempts === 1) return new Response(null, { status: 503 })
      }
      previewed = workloads
      if (blockedDirect)
        retryEvidence.previewCount = String(
          Number(retryEvidence.previewCount ?? 0) + 1,
        )
      if (groupOnly) retryEvidence.previewSource = workload.sourceId
      if (profileRevisions && assigned.length > 0)
        retryEvidence.reusedWorkload = String(
          workload.id === (assigned[0] as { id: string }).id,
        )
      return Response.json({
        id: id(14),
        asOf: date,
        expiresAt: '2099-01-01T00:01:00Z',
        total: 2,
        publishable: !blockedDirect,
        counts: {
          included: previewAttempts > 2 ? 0 : 1,
          excluded: blockedDirect ? 0 : previewAttempts > 2 ? 2 : 1,
          unknown: blockedDirect ? 1 : 0,
          conflicting: 0,
          add: previewAttempts > 2 ? 0 : 1,
          change: 0,
          withdraw: previewAttempts > 2 ? 1 : 0,
          unchanged: 1,
        },
      })
    }
    case `/api/v1/mdm/cohorts/previews/${id(14)}`:
      if ((!previewRetry && !groupOnly) || previewed.length !== 1) break
      return Response.json({
        items: [
          {
            enrolmentId: id(20),
            class: previewAttempts > 2 ? 'excluded' : 'included',
            delta: previewAttempts > 2 ? 'withdraw' : 'add',
          },
          {
            enrolmentId: id(1),
            class: blockedDirect ? 'unknown' : 'excluded',
            delta: 'unchanged',
          },
        ].map((row) => ({
          ...row,
          deviceId: row.enrolmentId,
          authenticationGeneration: id(30),
          workloadId: (previewed[0] as { id: string }).id,
          kind: 'profile',
          previousRevision: '',
          desiredRevision: groupOnly ? groupProfileSource : source,
          reasons: [],
          sources: [],
          observation: '',
          withdrawalMeaning: '',
          authorityCurrent: false,
        })),
        nextCursor: '',
        total: 2,
        asOf: date,
        complete: true,
      })
    case `/api/v1/mdm/cohorts/previews/${id(14)}/publish`:
      if (
        (allDevicesScenario || previewRetry || groupOnly) &&
        init?.method === 'POST'
      )
        retryEvidence.publicationAttempts = String(++publicationAttempts)
      if (
        (!groupOnly && !allDevicesScenario) ||
        init?.method !== 'POST' ||
        previewed.length !== 1
      )
        break
      assigned = previewed
      return Response.json({
        id: id(15),
        previewId: id(14),
        acceptedAt: date,
        status: 'accepted',
        asOf: date,
        complete: true,
        total: 2,
        materialised: 0,
        blocked: 0,
        superseded: 0,
        pending: 1,
        unchanged: 1,
        observed: 0,
        converged: 0,
        queued: 0,
        delivered: 0,
        deliveryUnknown: 0,
        deliveryFailed: 0,
        reconciledAt: null,
        observationUnknown: 2,
      })
    case `/api/v1/mdm/profiles/library/${source}/revisions`:
    case `/api/v1/mdm/profiles/library/${id(36)}/revisions`:
    case `/api/v1/mdm/profiles/library/${id(37)}/revisions`:
    case `/api/v1/mdm/profiles/library/${id(38)}/revisions`:
    case `/api/v1/mdm/profiles/library/${id(39)}/revisions`: {
      if (!groupOnly || init?.method !== 'POST') break
      const body = String(init.body)
      const key = headers.get('Idempotency-Key')
      if (lostReplacement !== null && lostReplacement.key === key) {
        if (
          lostReplacement.path !== url.pathname ||
          lostReplacement.body !== body
        )
          return Response.json({ error: 'invalid-state' }, { status: 409 })
        retryEvidence.retriedSameReplacement = 'true'
        return Response.json(lostReplacement.receipt, { status: 201 })
      }
      const { profile, expectedRevision, reinstall } = JSON.parse(body)
      const contents = atob(profile)
      const uuids = profileUUIDs(contents)
      const priorUUIDs = profileUUIDs(atob(currentGroupProfile))
      if (competingRevision || expectedRevision !== groupProfileRevision)
        return Response.json({ error: 'invalid-state' }, { status: 409 })
      if (
        url.pathname !==
          `/api/v1/mdm/profiles/library/${groupProfileSource}/revisions` ||
        reinstall !== false ||
        (groupProfileRevision === 1 &&
          !contents.includes('<string>Revised sign-in options</string>')) ||
        !contents.includes('<string>example.test.targets</string>') ||
        uuids.length !== 2 ||
        uuids.some((uuid, index) => uuid === priorUUIDs[index])
      )
        break
      const previousProfileId = groupProfileSource
      currentGroupProfile = profile
      groupProfileSource = profileRevisionIds[groupProfileRevision++]!
      retryEvidence.savedRevision = String(groupProfileRevision)
      const receipt = {
        profileId: groupProfileSource,
        revision: groupProfileRevision,
        previousProfileId,
        reinstall: false as const,
        workloads: [],
        standingAssignments: [],
      }
      if (directProfileRetry && groupProfileRevision === 2 && key !== null) {
        lostReplacement = { key, body, path: url.pathname, receipt }
        return Response.json({ error: 'unavailable' }, { status: 503 })
      }
      return Response.json(receipt, { status: 201 })
    }
    case '/api/v1/mdm/profiles':
      if (intent === 'import' && init?.method === 'POST') {
        retryEvidence.importBody = String(init.body)
        return Response.json(
          { error: 'invalid-request', cause: 'invalid-profile' },
          { status: 400 },
        )
      }
      if (booleanWriter && init?.method === 'POST') {
        const body = JSON.parse(String(init.body)) as {
          profile: string
          enrolmentId?: string
        }
        if (body.enrolmentId !== undefined) break
        retryEvidence.lastProfile = atob(body.profile)
        retryEvidence.profileWrites = '1'
        return Response.json({ profileId: source }, { status: 201 })
      }
      if (startersScenario && !booleanReader && init?.method === 'POST') {
        const body = JSON.parse(String(init.body)) as {
          enrolmentId?: string
          profile: string
        }
        const contents = atob(body.profile)
        if (contents.includes('com.apple.MCX.FileVault2'))
          return Response.json(
            {
              error: 'invalid-request',
              cause: 'invalid-profile',
              parameter: 'payloadType',
              payloadType: 'com.apple.MCX.FileVault2',
            },
            { status: 400 },
          )
        const match =
          /<key>PayloadIdentifier<\/key><string>([^<]+)<\/string>/u.exec(
            contents,
          )
        const profileIdentifier = match?.[1] ?? identifier
        retryEvidence.profileWrites = String(
          Number(retryEvidence.profileWrites ?? 0) + 1,
        )
        retryEvidence.lastProfile = JSON.stringify({
          enrolmentId: body.enrolmentId ?? null,
          contents,
        })
        return Response.json(
          {
            id: id(8),
            profileId: source,
            profileIdentifier,
            profileUuid: revision,
            displayName: 'Starter profile',
            commandUuid: null,
            source: 'raw_upload',
            requestedAt: date,
            payloadTypes: [],
          },
          { status: 202 },
        )
      }
      if (groupOnly && init?.method === 'POST') {
        const body = JSON.parse(String(init.body))
        retryEvidence.profileWrites = String(
          Number(retryEvidence.profileWrites ?? 0) + 1,
        )
        if ('enrolmentId' in body) {
          retryEvidence.directDelivery = 'true'
          if (profileRevisions) {
            if (currentGroupProfile === '') currentGroupProfile = body.profile
            const matches = body.profile === currentGroupProfile
            retryEvidence.directProfile = matches
              ? 'saved-revision'
              : 'different-bytes'
            if (!matches)
              return Response.json(
                { error: 'invalid-state', cause: 'profile-uuid-reused' },
                { status: 409 },
              )
            const attempt = `${groupProfileRevision}:${body.enrolmentId}`
            profileDeliveryAttempts.push(attempt)
            retryEvidence.directAttempts = JSON.stringify(
              profileDeliveryAttempts,
            )
            if (
              (directProfileRetry && groupProfileRevision === 1) ||
              ((groupProfileRevision === 2 || groupProfileRevision === 3) &&
                body.enrolmentId === id(2))
            ) {
              const key = headers.get('Idempotency-Key')
              const failedKey = failedDeliveryKeys.get(attempt)
              if (failedKey === undefined && key !== null) {
                failedDeliveryKeys.set(attempt, key)
                return Response.json({ error: 'unavailable' }, { status: 503 })
              }
              retryEvidence.retriedSameDelivery = String(key === failedKey)
            }
          }
        }
      }
      if (
        (walk || groupOnly) &&
        init?.method === 'POST' &&
        !JSON.parse(String(init.body)).enrolmentId
      ) {
        const body = JSON.parse(String(init.body))
        if (
          Object.keys(body).length !== 1 ||
          !atob(body.profile).includes('com.apple.loginwindow')
        )
          break
        profilePublished = true
        if (intent === 'profile') retryEvidence.unassignedProfile = 'true'
        if (groupOnly) {
          currentGroupProfile = body.profile
        }
        return Response.json({ profileId: source }, { status: 201 })
      }
      if (init?.method !== 'POST') break
      if (previewRetry) {
        directTargets.push(JSON.parse(String(init.body)).enrolmentId)
        retryEvidence.directTargets = JSON.stringify(directTargets)
      }
      profilePublished = true
      return Response.json(
        {
          id: id(8),
          profileId: profileRevisions ? groupProfileSource : source,
          profileIdentifier: identifier,
          profileUuid: profileRevisions
            ? profileUUIDs(atob(currentGroupProfile))[0]
            : revision,
          displayName: 'Fixture profile',
          commandUuid: null,
          source: 'raw_upload',
          requestedAt: date,
          payloadTypes: [profile.payloadType],
        },
        { status: 202 },
      )
    case `/api/v1/mdm/profiles/enrolments/${id(1)}`: {
      const receipt = {
        id: id(8),
        profileId: source,
        profileIdentifier: identifier,
        profileUuid: revision,
        displayName: 'Fixture profile',
        commandUuid: id(9),
        source: 'raw_upload',
        requestedAt: date,
        payloadTypes: [profile.payloadType],
        state: 'queued',
      }
      return Response.json({
        deliveries: [
          receipt,
          {
            ...receipt,
            id: id(10),
            profileId: id(11),
            state: 'acknowledged',
            status: 'Acknowledged',
          },
          { ...receipt, id: id(12), profileIdentifier: 'example.test.other' },
        ],
      })
    }
    case `/api/v1/mdm/profiles/enrolments/${id(2)}`:
      return Response.json({ deliveries: [] })
    case `/api/v1/mdm/profiles/enrolments/${id(3)}`:
      return new Response(null, { status: 503 })
    case `/api/v1/mdm/profile-targets/${source}`:
      return Response.json({
        profileId: source,
        profileIdentifier: identifier,
        readAt: date,
        items: [],
        nextCursor: null,
      })
    case `/api/v1/mdm/declarations/${source}/document`:
      return Response.json({
        declarationId: source,
        revisionId: revision,
        identifier,
        type: declaration.payloadType,
        payload: {},
      })
    case `/api/v1/mdm/declarations/${source}/assignments`:
      return Response.json({
        declarationId: source,
        readAt: date,
        items: assignments,
        nextCursor: null,
      })
    case '/api/v1/mdm/declarations':
      if (startersScenario && init?.method === 'POST') {
        const body = JSON.parse(String(init.body)) as {
          type: string
          identifier: string
          payload: string
          enrolmentIds: readonly string[]
        }
        retryEvidence.declarationWrites = String(
          Number(retryEvidence.declarationWrites ?? 0) + 1,
        )
        retryEvidence.lastDeclaration = JSON.stringify({
          type: body.type,
          identifier: body.identifier,
          payload: JSON.parse(atob(body.payload)),
          enrolmentIds: body.enrolmentIds,
        })
        return Response.json(
          { declarationId: source, state: 'saved' },
          { status: 201 },
        )
      }
      if (init?.method === 'POST' && blockMode) {
        const body = JSON.parse(String(init.body))
        const evidence = document.documentElement.dataset
        if (body.class === 'activation') evidence.blockActivation = 'sent'
        const payload = JSON.parse(atob(body.payload))
        const exactTargets =
          JSON.stringify(body.enrolmentIds) === JSON.stringify([id(2)])
        if (!exactTargets) return new Response(null, { status: 400 })
        if (
          body.class === 'configuration' &&
          body.type === appSettings.payloadType &&
          JSON.stringify(payload) ===
            JSON.stringify({
              Allowed: { DeniedApps: ['com.example.synthetic'] },
            })
        ) {
          if (blockIdentifier !== undefined)
            return new Response(null, { status: 409 })
          blockIdentifier = body.identifier
          const receipt = { declarationId: source, state: 'saved' }
          if (!deferBlockSave) return Response.json(receipt, { status: 201 })
          return new Promise<Response>((resolve) => {
            window.addEventListener(
              'fixture-release-block-save',
              () => {
                const response = Response.json(receipt, { status: 201 })
                response.json = async () => {
                  // The timer runs after the receipt's promise continuations.
                  setTimeout(() => {
                    evidence.blockReceipt = 'consumed'
                  }, 0)
                  return receipt
                }
                resolve(response)
              },
              { once: true },
            )
            evidence.blockReceipt = 'pending'
          })
        }
        if (
          body.class === 'activation' &&
          body.type === 'com.apple.activation.simple' &&
          blockIdentifier !== undefined &&
          JSON.stringify(payload) ===
            JSON.stringify({ StandardConfigurations: [blockIdentifier] })
        ) {
          if (!activationAttempted) {
            activationAttempted = true
            return new Response(null, { status: 503 })
          }
          return Response.json(
            { declarationId: revision, state: 'saved' },
            { status: 201 },
          )
        }
        return new Response(null, { status: 400 })
      }
      return Response.json({
        status: 'partial',
        readAt: date,
        items: [
          {
            id: source,
            identifier,
            class: 'configuration',
            type: declaration.payloadType,
            origin: declarationResponse.items[0]!.origin,
            revisionId: revision,
            configuredAt: date,
            assignmentsStatus: 'partial',
            assignments: [
              {
                ...assignments[0],
                channel: 'user',
                observationStatus: 'unavailable',
                lastReportAt: null,
                lastFullReportAt: null,
                manifestRecomputeFailedAt: null,
                evidenceDeviceId: null,
                deviceName: null,
                sentAt: null,
                sentRevisionId: null,
                reported: null,
              },
            ],
          },
        ],
      })
  }
  return new Response(null, { status: 404 })
}

// The builder's enrolment client captures fetch when the module loads.
const { ConfigurationBuilderPage, ConfigurationEditPage } =
  await import('./ConfigurationBuilderPage')
const { ConfigurationDetailPage } = await import('./ConfigurationDetailPage')
const { ConfigurationLibraryPage } = await import('./ConfigurationLibraryPage')
const childRoutes = [
  { path: '/library', Component: ConfigurationLibraryPage },
  {
    path: '/devices/enrolments/:enrolmentId',
    Component: () => (
      <InstalledApplications
        {...blockDevice}
        personallyOwned={false}
        applications={{
          status: 'observed',
          observedAt: date,
          observedCount: 1,
          items: [
            { Identifier: 'com.example.synthetic', Name: 'Synthetic app' },
          ],
        }}
      />
    ),
  },
  { path: newPath, Component: ConfigurationBuilderPage },
  {
    path: '/library/configuration/import',
    lazy: async () => ({
      Component: (await import('../mdm-profiles/MDMProfilesPage'))
        .MDMProfilesPage,
    }),
  },
  {
    path: '/library/configuration/:family/:configurationId',
    Component: ConfigurationDetailPage,
  },
  {
    path: '/library/configuration/:family/:configurationId/edit',
    Component: ConfigurationEditPage,
  },
]
const router = createMemoryRouter(
  startersAnomalyScenario || pickerRetry
    ? [
        {
          Component: () => (
            <>
              <nav aria-label="Fixture">
                <Link to="/library">Back to library</Link>
              </nav>
              <Outlet />
              <UnsavedChangesGuard />
            </>
          ),
          children: childRoutes,
        },
      ]
    : childRoutes,
  {
    initialEntries: [
      intent === 'app'
        ? newPath + '?type=' + managedApp.payloadType
        : intent === 'credential'
          ? newPath + '?type=com.apple.asset.credential.'
          : intent === 'profile' || intent === 'declaration'
            ? newPath + '?family=' + intent
            : fixtureMode === 'block-app-fleet'
              ? '/library/configuration/new?blockApp=com.example.synthetic'
              : blockMode
                ? `/devices/enrolments/${id(2)}?tab=software`
                : fixtureMode === 'edit'
                  ? editPath
                  : deadlineScenario || walk || booleanWriter || booleanReader
                    ? '/library'
                    : profilePublished
                      ? libraryPath
                      : newPath,
    ],
  },
)

// The memory router changes routes without changing the fixture document URL.
const syncRouterUrl = (location: {
  readonly pathname: string
  readonly search: string
  readonly hash: string
}) => {
  document.documentElement.dataset.routerUrl =
    location.pathname + location.search + location.hash
}
syncRouterUrl(router.state.location)
router.subscribe(({ location }) => syncRouterUrl(location))

const root = createRoot(document.getElementById('root')!)
function render(identity: object) {
  root.render(
    <CapabilityProvider
      role={
        booleanWriter
          ? humanRoles.Owner
          : booleanReader
            ? humanRoles.Auditor
            : walk || groupOnly
              ? humanRoles.Admin
              : 'custom'
      }
      ownerAuthority={(startersScenario && !booleanReader) || blockedDirect}
      capabilities={
        fixtureMode === 'block-app' ||
        fixtureMode === 'block-app-fleet' ||
        deferBlockSave
          ? blockCapabilities
          : walk || groupOnly || booleanWriter
            ? [
                ...(fixtureMode === 'group-only' || profileRevisions
                  ? ['device-groups.read' as const]
                  : []),
                'fleet.read',
                'operations.read',
                'operations.create',
                'software.manage',
              ]
            : allDevicesScenario ||
                (startersScenario && !booleanReader) ||
                (withdrawalFixture && fixtureMode !== 'withdraw-reader')
              ? ['fleet.read', 'operations.read', 'operations.create']
              : ['fleet.read', 'operations.read']
      }
      sessionIdentity={identity}
    >
      <RouterProvider router={router} />
    </CapabilityProvider>,
  )
}
if (profileRevisions)
  window.addEventListener('fixture-competing-revision', () => {
    competingRevision = true
  })

const sessionClient = createAuthClient({ bindSearchReads: true })
render(blockMode ? await sessionClient.getSession() : sessionIdentity)
if (fixtureMode === 'block-session-replaced') {
  window.addEventListener(
    'fixture-replace-block-session',
    () => {
      blockUserId = id(51)
      void sessionClient.getSession().then(render)
    },
    { once: true },
  )
}
