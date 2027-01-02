// Synthetic answers for the route walk: one record of every kind the
// console links to, so that every list has a link to follow.
import postureDeviceFixture from '../../src/features/mdm-posture/device.fixture.json' with { type: 'json' }
import postureFleetFixture from '../../src/features/mdm-posture/fleet.fixture.json' with { type: 'json' }
import cohortsChoicesFixture from '../../src/features/mdm-cohorts/choices.fixture.json' with { type: 'json' }
import libraryFixture from '../../src/features/mdm-configuration/library.fixture.json' with { type: 'json' }
import updateLatestViewFixture from '../../src/features/mdm-update-latest/view.fixture.json' with { type: 'json' }
import adeProfileFixture from '../../../internal/mdm/adeprofile/testdata/console/page.json' with { type: 'json' }
import patcherFixture from '../../e2e/fixtures/third-party-patcher.json' with { type: 'json' }
import packageCatalogueFixture from '../../../internal/httpapi/testdata/mdm-package-catalogue/catalogue.json' with { type: 'json' }
import preauthorisationsFixture from '../../../internal/httpapi/testdata/preauthorized-enrollment/list-mixed-states-multi-page.json' with { type: 'json' }
import roleCapabilities from '../../e2e/fixtures/role-capabilities.json' with { type: 'json' }
import managedRequestsFixture from '../../../internal/httpapi/testdata/mdm-package-catalogue/self-service-requests.json' with { type: 'json' }
import storeRequestsFixture from '../../../internal/httpapi/testdata/mdm-package-catalogue/self-service-store-requests.json' with { type: 'json' }
import {
  lifecycleDeadlineFixture,
  ownerReadResponseFixtures,
} from '../../e2e/fixtures/owner-device-fixture.ts'

const activationAt = '2026-08-08T10:10:00.000Z'
const userId = '33333333-3333-4333-8333-333333333333'
const device = ownerReadResponseFixtures.listDevices.items[0]
const owner = { userId }
const directoryStorage = {
  revision: 0,
  restartPending: false,
  location: 'directory',
  endpoint: '',
  region: '',
  bucket: '',
  prefix: '',
  accessKeyId: '',
}

const candidateGroupId = '11111111-1111-4111-8111-111111111111'
const candidateDeclarationId = '11111111-1111-4111-8111-111111111111'

const directoryUser = {
  id: '55555555-5555-4555-8555-555555555555',
  provider: 'https://issuer.example.test',
  subjectId: 'subject-0',
  userName: 'directory-0@example.test',
  displayName: 'Example Directory User',
  directoryActive: true,
  currentDevices: 0,
}

const wave = {
  id: '11111111-1111-4111-8111-111111111111',
  name: 'Pilot wave',
  note: null,
  plannedDeadline: null,
  revision: 1,
  createdAt: activationAt,
  updatedAt: activationAt,
  closedAt: null,
  deviceCount: 0,
  counts: { waiting: 0, moved: 0, failed: 0 },
  reasons: [],
  readiness: {
    items: [],
    schedulable: { available: 0, unavailable: 0, obstacles: [] },
  },
}

const section = { admission: 'open', allowed: [], required: [], prohibited: [] }
const noDevices = { available: 0, unavailable: 0, obstacles: [] }
const retentionClasses = [
  'raw-inventory-evidence',
  'command-output',
  'normalized-inventory-history',
  'audit-events',
  'transient-auth-device-state',
  'operation-delivery-attempts',
  'operations',
  'command-analytics',
  'endpoint-log-diagnostic',
  'endpoint-log-audit',
]

export function consoleAnswer(path, url) {
  if (path === '/api/v1/policy')
    return {
      policy: {
        id: '44444444-4444-4444-8444-444444444444',
        revision: 1,
        activatedAt: activationAt,
        activatedByOwnerUserId: userId,
        administratorContact: null,
        formulae: section,
        casks: section,
        forbiddenLicences: [],
        forbiddenPackages: [],
        allowedTaps: [],
        tapTrustTerms: [],
      },
    }
  if (
    path === '/api/v1/policy/revisions' ||
    path === '/api/v1/policy/revisions/1'
  ) {
    const change = { added: [], removed: [] }
    const changed = {
      admission: null,
      allowed: change,
      required: change,
      prohibited: change,
    }
    const revision = {
      id: '44444444-4444-4444-8444-444444444444',
      revision: 1,
      activatedAt: activationAt,
      activatedByOwnerUserId: userId,
      formulae: section,
      casks: section,
      comparedToRevision: 0,
      changes: { formulae: changed, casks: changed },
    }
    return path.endsWith('/1')
      ? revision
      : { items: [revision], nextCursor: null }
  }
  const assignments =
    /^\/api\/v1\/mdm\/declarations\/([^/]+)\/assignments$/.exec(path)
  if (assignments)
    return {
      declarationId: assignments[1],
      readAt: activationAt,
      items: [],
      nextCursor: null,
    }
  if (path === `/api/v1/devices/${device.id}/effective-policy`) {
    const source = {
      policyRevision: 1,
      selector: 'fleet',
      group: null,
      brewfiles: [],
    }
    return {
      deviceId: device.id,
      baselineRevision: 1,
      effectiveRevision: 1,
      lastAcknowledgedAt: activationAt,
      source,
      entries: [],
      tapTrust: {
        supported: true,
        unsupportedReason: null,
        delivered: false,
        taps: [],
        refused: [],
        report: null,
      },
    }
  }
  if (path === `/api/v1/devices/${device.id}/mdm`)
    return {
      deviceId: device.id,
      agent: null,
      mdm: {
        status: 'unavailable',
        modelIdentifier: null,
        operatingSystem: null,
        osVersion: null,
        supportFlags: [],
        profiles: { status: 'unavailable', items: [] },
        correlation: null,
        declarative: { status: 'unavailable', channels: [] },
        fileVault: null,
      },
    }
  if (path === `/api/v1/devices/${device.id}/mdm/security-baseline`)
    return { deviceId: device.id, status: 'unavailable', channels: [] }
  const declaration =
    /^\/api\/v1\/mdm\/builder\/declarations\/([^/]+)\/(revisions|dependencies)$/.exec(
      path,
    )
  if (declaration)
    return declaration[2] === 'revisions'
      ? {
          status: 'complete',
          declaration: {
            id: declaration[1],
            identifier: 'com.example.screenshare.host',
            class: 'configuration',
            type: 'com.apple.configuration.screensharing.host.settings',
          },
          revisions: [],
        }
      : { declarationId: declaration[1], uses: [], usedBy: [] }
  // The check-in window puts activity strips, and their legend, on All devices.
  if (path === '/api/v1/devices') {
    const list = ownerReadResponseFixtures.listDevices
    // The last 168 whole hours up to the evaluation time.
    const hour = 3_600_000
    const start =
      (Math.floor(Date.parse(list.livenessEvaluation.evaluatedAt) / hour) -
        167) *
      hour
    return {
      ...list,
      checkInWindow: {
        startsAt: new Date(start).toISOString().replace('.000Z', 'Z'),
      },
    }
  }
  if (path === '/api/v1/admission/quotas') return { items: [], usage: [] }
  if (path === '/api/v1/policy/version-ceilings')
    return { revision: 0, ceilings: [], items: [], truncated: false }
  if (
    path ===
    '/api/v1/endpoint-update/releases/55555555-5555-4555-8555-555555555555'
  ) {
    const ring = {
      state: 'complete',
      counts: { assigned: 1, staged: 0, applied: 1, failed: 0 },
      failureRatio: { basisPoints: 0, limitBasisPoints: 1000, denominator: 1 },
      terminalFailureCauses: [],
      lastRefusalCauses: [],
      stuckCount: 0,
    }
    return {
      release: {
        id: '55555555-5555-4555-8555-555555555555',
        version: '1.2.3',
        endpointUpdateVariant: 'production',
        state: 'complete',
        createdAt: activationAt,
        rings: { canary: ring, early: ring, broad: ring },
        transitionHistory: [],
      },
    }
  }
  if (path === '/api/v1/governance/retention-policy')
    return {
      policy: {
        revision: 1,
        updatedAt: activationAt,
        items: retentionClasses.map((name) => ({
          class: name,
          displayName: name,
          retentionDays: 30,
          minimumDays: 1,
          maximumDays: 3650,
          auditFloorDays: 0,
          unboundedAllowed: false,
        })),
      },
      writeAvailable: false,
    }
  if (path === '/api/v1/diagnostics-levels')
    return {
      levels: { daemon: 'info', containment: 'info', rootHelper: 'info' },
      issuedAt: 1,
      expiresAt: 2,
      source: 'default',
    }
  if (path === '/api/v1/catalogue') return { items: [], nextCursor: null }
  if (path === '/api/v1/catalogue/requests')
    return {
      items: [],
      nextCursor: null,
      limits: {
        justificationUtf8BytesMaximum: 500,
        rejectionReasonUtf8BytesMaximum: 500,
      },
    }
  if (path === '/api/v1/vulnerabilities/packages')
    return { items: [], truncated: false }
  if (path === '/api/v1/vulnerabilities/trend') return { items: [] }
  if (path === '/api/v1/mdm/service-ca') return { state: 'unconfigured' }
  if (path === '/api/v1/mdm/ade/token-status')
    return { asOf: activationAt, token: null }
  if (path === '/api/v1/mdm/ade/minimum-os-refusals')
    return { configuredMinimumOS: '14.0', refusals: [] }
  if (path === '/api/v1/mdm/package-catalogue/definitions')
    return {
      admission: {
        state: 'unavailable',
        publisherTeams: [],
        maxPackageBytes: 0,
      },
      source: 'https://definitions.example.test',
      files: [],
      packages: [],
      truncated: false,
    }
  if (path === `/api/v1/devices/${device.id}/setup-progress`)
    return {
      enrolmentId: '77777777-7777-4777-8777-777777777777',
      generation: '88888888-8888-4888-8888-888888888888',
      generationStartedAt: activationAt,
      readAt: activationAt,
      lastContactAt: activationAt,
      agentLastContactAt: activationAt,
      agentRequired: true,
      homebrewSequence: null,
      tasks: ['enrolment', 'agent', 'policy', 'software'].map((task) => ({
        task,
        state: 'done',
        reason: 'enrolled',
        nextStep: 'none',
        evidencedAt: activationAt,
        source: 'management',
        software: null,
      })),
    }
  if (/^\/api\/v1\/posture\/devices\/[^/]+$/.test(path))
    return {
      ...postureDeviceFixture,
      device: {
        ...postureDeviceFixture.device,
        enrolmentId: path.split('/').at(-1),
      },
    }
  if (path.startsWith('/api/v1/mdm/profile-targets/')) {
    const profileId = path.split('/').at(-1)
    const profile = libraryFixture.items.find(
      (item) => item.kind === 'profile' && item.revisionId === profileId,
    )
    if (!profile) return undefined
    const filter = url?.searchParams.get('state') ?? null
    const cursor = url?.searchParams.get('cursor') ?? ''
    // The walk has current assignments but no command receipts. Number the
    // whole target set before filtering so each device keeps its identity.
    const { fail, warn, ok, withdrawing } = profile.targets
    const states = [
      ...Array(fail).fill('failed'),
      ...Array(warn).fill('pending'),
      ...Array(ok).fill('deployed'),
      ...Array(withdrawing).fill('withdrawing'),
    ]
    const matching =
      filter === null
        ? []
        : states
            .map((state, index) => ({
              enrolmentId: `11111111-1111-4111-8111-${String(index + 1).padStart(12, '0')}`,
              deviceName: `Studio Mac ${index + 1}`,
              state,
            }))
            .filter(
              (row) =>
                row.enrolmentId > cursor &&
                (filter === 'all' || row.state === filter),
            )
    const items = matching.slice(0, 20)
    return {
      profileId,
      profileIdentifier: profile.identifier,
      readAt: libraryFixture.readAt,
      items,
      nextCursor:
        items.length < matching.length ? items.at(-1).enrolmentId : null,
    }
  }
  if (path.startsWith('/api/v1/mdm/ade-devices/')) {
    const detail = ownerReadResponseFixtures['ade.detail']
    // The record id is the serial number in base64url.
    const id = path.split('/').at(-1)
    return {
      ...detail,
      device: {
        ...detail.device,
        id,
        serial: atob(id.replaceAll('-', '+').replaceAll('_', '/')),
      },
    }
  }
  if (
    path ===
    '/api/v1/device-groups/11111111-1111-4111-8111-111111111111/revisions/1'
  )
    return {
      revision: {
        groupId: '11111111-1111-4111-8111-111111111111',
        revision: 1,
        name: 'Canary endpoints',
        description: null,
        membershipDigest: 'A'.repeat(43),
        endpointIds: [],
        mdmMembers: [],
        createdByUserId: userId,
        createdAt: activationAt,
      },
    }
  if (path === '/api/v1/diagnostics-levels/overrides')
    return {
      groups: [],
      devices: [],
      nextGroupCursor: null,
      nextDeviceCursor: null,
    }
  if (path === '/api/v1/retention/policy')
    return ownerReadResponseFixtures.getRetentionPolicy
  if (path === '/api/v1/retention/preview')
    return ownerReadResponseFixtures.getRetentionPreview

  if (path === '/api/v1/mdm/self-service/requests')
    return {
      ...managedRequestsFixture,
      items: managedRequestsFixture.items.map((item) => ({
        ...item,
        deviceId: device.id,
      })),
    }
  if (path === '/api/v1/mdm/self-service/store-requests')
    return {
      ...storeRequestsFixture,
      items: storeRequestsFixture.items.map((item) => ({
        ...item,
        deviceId: device.id,
      })),
    }

  if (path === '/api/v1/directory-users/search')
    return { items: [directoryUser], nextCursor: null }
  if (path === `/api/v1/directory-users/${directoryUser.id}`)
    return { user: directoryUser, items: [], nextCursor: null }

  if (
    path === '/api/v1/settings/third-party-patcher/app-auto-patch/assignments'
  )
    return { optedIn: false, truncated: false, assignments: [], macs: [] }
  if (/^\/api\/v1\/mdm\/enrolments\/[^/]+\/app-auto-patch$/.test(path))
    return {
      enrolmentId: path.split('/')[5],
      deviceName: '',
      state: 'unassigned',
      contentSha256: '',
      rolloutState: '',
      rolloutReason: '',
      rolloutFailure: null,
      observedInstallation: '',
      installedBuild: '',
      installedRelease: '',
      patcherLeftBehind: false,
      definitionFiles: '',
      definitionFilesObservedAt: null,
      definitionFilesCurrent: false,
      titles: [],
      lastReportAt: null,
    }
  if (path === '/api/v1/mdm/fleet-certificates')
    return { thresholdDays: 14, items: [], nextCursor: null }
  if (/^\/api\/v1\/device-groups\/[^/]+\/agent-rollout$/.test(path))
    return {
      groupId: path.split('/')[4],
      enabled: false,
      targetGroupId: null,
      targetGroupName: null,
      revision: 0,
      updatedAt: null,
      install: { homebrewInstallerApproved: false },
    }
  if (/^\/api\/v1\/device-groups\/[^/]+\/agent-rollout\/deliveries$/.test(path))
    return { items: [], nextCursor: null }
  if (path === '/api/v1/mdm/layer-assignments')
    return { items: [], nextCursor: null }
  if (path === '/api/v1/endpoint-secrets') return { items: [] }
  if (path === '/api/v1/custom-attributes')
    return { definitions: { revision: 0, definitions: [] }, values: [] }
  if (path === '/api/v1/mdm/ade-local-admin-policies') return { profiles: [] }
  if (path === '/api/v1/device-enrollment/preauthorizations')
    return {
      ...preauthorisationsFixture,
      items: [],
      nextAfterAuthorizationId: null,
    }
  if (path === '/api/v1/access/users')
    return {
      items: [],
      nextCursor: null,
      roleCapabilities: Object.entries(roleCapabilities).map(
        ([role, capabilities]) => ({ role, capabilities }),
      ),
    }
  // The operation is one batch of this campaign, which is how it is reached.
  if (
    path === '/api/v1/operation-campaigns/33333333-3333-4333-8333-333333333333'
  )
    return {
      campaign: {
        schemaVersion: 1,
        campaignId: '33333333-3333-4333-8333-333333333333',
        state: 'completed',
        operation: {
          kind: 'homebrew-upgrade',
          target: { kind: 'formula', identity: 'openssl@3' },
        },
        currentStage: 1,
        stages: [],
        targets: [{}],
        children: [
          {
            stageNumber: 1,
            batchNumber: 1,
            operationId: '22222222-2222-4222-8222-222222222222',
            state: 'terminal',
            targetCounts: {
              queued: 0,
              offered: 0,
              acknowledged: 0,
              running: 0,
              succeeded: 1,
              failed: 0,
              cancelled: 0,
              expired: 0,
              targetAuthorityRevoked: 0,
            },
          },
        ],
        targetCounts: {
          pending: 0,
          queued: 0,
          offered: 0,
          acknowledged: 0,
          running: 0,
          succeeded: 1,
          failed: 0,
          cancelled: 0,
          expired: 0,
          targetAuthorityRevoked: 0,
        },
        createdAt: 1786183200,
        updatedAt: 1786183200,
      },
    }
  if (
    path === '/api/v1/ubuntu-security-updates' ||
    path ===
      '/api/v1/ubuntu-security-updates/66666666-6666-4666-8666-666666666666'
  ) {
    const run = {
      runId: '66666666-6666-4666-8666-666666666666',
      deviceId: device.id,
      deviceName: device.name,
      observationId: '77777777-7777-4777-8777-777777777777',
      state: 'succeeded',
      closedReason: null,
      refusalReason: null,
      requestedCount: 1,
      linkedCount: 1,
      packageCount: 2,
      requestedByUserId: userId,
      requestedByDisplayName: 'Fixture operator',
      viaAgentCredential: false,
      createdAt: activationAt,
      expiresAt: '2099-12-10T12:00:00.000Z',
      deliveredAt: activationAt,
      finishedAt: activationAt,
      rebootRequiredBefore: false,
      rebootRequiredAfter: false,
      dpkgExitCode: 0,
      canCancel: false,
    }
    if (path === '/api/v1/ubuntu-security-updates') {
      return { items: [run], nextCursor: null }
    }
    return {
      ...run,
      indexExpiresAt: '2099-12-10T12:00:00.000Z',
      signingKeyEpoch: 1,
      issuedAt: activationAt,
      packages: [
        {
          name: 'jq',
          architecture: 'amd64',
          installed: '1.7.1-3build1',
          candidate: '1.7.1-3ubuntu0.24.04.1',
          component: 'universe',
          sha256: 'a'.repeat(64),
          selection: 'requested',
        },
        {
          name: 'libjq1',
          architecture: 'amd64',
          installed: '1.7.1-3build1',
          candidate: '1.7.1-3ubuntu0.24.04.1',
          component: 'universe',
          sha256: 'b'.repeat(64),
          selection: 'linked',
        },
      ],
      transactionResult: {
        outcome: 'succeeded',
        refusalReason: null,
        startedAt: activationAt,
        finishedAt: activationAt,
        rebootRequiredBefore: false,
        rebootRequiredAfter: false,
        dpkgExitCode: 0,
        packages: [
          {
            name: 'jq',
            architecture: 'amd64',
            expectedInstalled: '1.7.1-3build1',
            expectedCandidate: '1.7.1-3ubuntu0.24.04.1',
            observedBefore: '1.7.1-3build1',
            observedAfter: '1.7.1-3ubuntu0.24.04.1',
            status: 'upgraded',
          },
          {
            name: 'libjq1',
            architecture: 'amd64',
            expectedInstalled: '1.7.1-3build1',
            expectedCandidate: '1.7.1-3ubuntu0.24.04.1',
            observedBefore: '1.7.1-3build1',
            observedAfter: '1.7.1-3ubuntu0.24.04.1',
            status: 'upgraded',
          },
        ],
        receivedAt: activationAt,
      },
      latestInventory: {
        collectedAt: activationAt,
        assessmentState: 'complete',
        observationId: '77777777-7777-4777-8777-777777777777',
        observedAt: activationAt,
        indexExpiresAt: '2099-12-10T12:00:00.000Z',
        rebootRequired: false,
        statusAt: activationAt,
        pendingPlannedPackages: [],
      },
    }
  }
  if (path === `/api/v1/devices/${device.id}/ubuntu-security-updates`) {
    return {
      deviceId: device.id,
      deviceName: device.name,
      platform: 'macos',
      reported: false,
      runnerVersion: null,
      switchState: null,
      trustState: null,
      keyEpoch: null,
      keyFingerprint: null,
      keyEligible: false,
      keyHoldReason: null,
      lastRefusal: null,
      rebootRequired: null,
      statusAt: null,
      lastPolledAt: null,
      assessment: null,
      activeRequest: null,
      recentRequests: [],
    }
  }
  if (
    path === '/api/v1/operations' ||
    path === '/api/v1/operations/22222222-2222-4222-8222-222222222222'
  ) {
    const operation = {
      schemaVersion: 1,
      operationId: '22222222-2222-4222-8222-222222222222',
      operation: {
        kind: 'homebrew-upgrade',
        target: { kind: 'formula', identity: 'openssl@3' },
      },
      createdAt: 1786183200,
      creator: {
        kind: 'console-user',
        userId: '33333333-3333-4333-8333-333333333333',
      },
      targetSnapshotDigest: 'a'.repeat(64),
      state: 'terminal',
      targetCounts: {
        queued: 0,
        offered: 0,
        acknowledged: 0,
        running: 0,
        succeeded: 1,
        failed: 0,
        cancelled: 0,
        expired: 0,
        targetAuthorityRevoked: 0,
      },
    }
    return path.endsWith('/operations')
      ? { schemaVersion: 1, items: [operation], nextCursor: null }
      : {
          operation: {
            ...operation,
            campaign: {
              campaignId: '33333333-3333-4333-8333-333333333333',
              stageNumber: 1,
              batchNumber: 1,
            },
            targets: [],
            nextCursor: null,
          },
        }
  }
  if (path === '/api/v1/mdm/enrolment-rebind-refusals')
    return ownerReadResponseFixtures.getMDMEnrolmentRebindRefusals

  if (/^\/api\/v1\/mdm\/enrolments\/[^/]+\/ade$/.test(path))
    return ownerReadResponseFixtures['ade.forEnrolment']
  if (/^\/api\/v1\/mdm\/enrolments\/[^/]+\/commands$/.test(path))
    return { commands: [], nextCursor: null }
  if (path === '/api/v1/scripts/11111111-1111-4111-8111-111111111111/runs')
    return { items: [], waitingForUser: [] }
  if (/^\/api\/v1\/scripts\/[^/]+\/scheduled-runs$/u.test(path))
    return { items: [] }
  if (path === '/api/v1/mdm/cohorts/update-preview') return {}
  if (path === '/api/v1/maintenance/health')
    return {
      domains: [
        'external_device_metadata',
        'invitation',
        'quota',
        'retention',
        'transient',
      ].map((domain) => ({
        domain,
        receiptState: 'recorded',
        lastCompletedAt: '2026-08-08T10:00:00Z',
        cursorState: 'scheduled',
        leaseState: 'none',
        dueState: 'scheduled',
        lastErrorClass: 'none',
        lastErrorAt: null,
        backlogState: 'not-indicated',
      })),
    }
  if (path === '/api/v1/mdm/configuration-rollouts')
    return { items: [], haltedCount: 0, truncated: false }
  if (path === '/api/v1/mdm/cohorts/sources') return cohortsChoicesFixture
  if (path === '/api/v1/mdm/apps-catalogue/assignments')
    return { asOf: '2026-08-08T10:10:00Z', items: [] }
  if (path === '/api/v1/scripts')
    return {
      items: [
        {
          id: '11111111-1111-4111-8111-111111111111',
          name: 'Example script',
          description: '',
          latestRevision: 1,
          interpreter: 'zsh',
          executionContext: 'root',
          createdAt: activationAt,
          archivedAt: null,
          assignments: 0,
          runs: 0,
          failedRuns: 0,
          latestRevisionApproved: false,
        },
      ],
    }
  if (path === '/api/v1/scripts/11111111-1111-4111-8111-111111111111')
    return {
      id: '11111111-1111-4111-8111-111111111111',
      name: 'Example script',
      description: '',
      latestRevision: 1,
      interpreter: 'zsh',
      executionContext: 'root',
      createdAt: activationAt,
      archivedAt: null,
      assignments: 0,
      runs: 0,
      failedRuns: 0,
      latestRevisionApproved: false,
      revisions: [
        {
          revision: 1,
          createdAt: activationAt,
          interpreter: 'zsh',
          executionContext: 'root',
          body: ':\n',
          parameters: [],
          timeoutMilliseconds: 10000,
          outputBytesPerStream: 4096,
        },
      ],
      assignmentList: [],
      agentUpdateNeeded: 0,
      waitingForRoom: 0,
    }

  if (path === '/api/v1/mdm/declaration-drift')
    return { readAt: '2026-08-08T10:10:00Z', items: [], nextCursor: null }
  if (path === '/api/v1/package-taxonomy/tags') return { items: [] }
  if (path === '/api/v1/settings/outbound-mail')
    return {
      revision: 0,
      restartPending: false,
      state: 'unconfigured',
      transport: '',
      fromAddress: '',
      fromName: '',
      accountId: '',
    }
  if (path === '/api/v1/posture/check-policies')
    return {
      schemaVersion: 1,
      platforms: [],
      policies: [],
      limits: {
        nameMaxChars: 80,
        maxChecks: 10,
        maxGroups: 10,
        maxPolicies: 10,
        osVersionMaxChars: 20,
        maxGraceDays: 30,
        maxRestrictedBundleIds: 10,
        bundleIdMaxChars: 255,
      },
    }
  if (path === '/api/v1/posture/benchmarks')
    return {
      schemaVersion: 1,
      releases: [],
      refusedReleases: [],
      imports: [],
      nextCursor: null,
    }
  if (path === '/api/v1/endpoint-update/releases') {
    const ring = {
      state: 'complete',
      counts: { assigned: 1, staged: 0, applied: 1, failed: 0 },
      failureRatio: { basisPoints: 0, limitBasisPoints: 1000, denominator: 1 },
      terminalFailureCauses: [],
      lastRefusalCauses: [],
      stuckCount: 0,
    }
    const release = {
      id: '55555555-5555-4555-8555-555555555555',
      version: '1.2.3',
      endpointUpdateVariant: 'production',
      state: 'complete',
      createdAt: activationAt,
      rings: { canary: ring, early: ring, broad: ring },
    }
    return { items: [release], nextCursor: null }
  }
  if (/^\/api\/v1\/mdm\/enrolments\/[^/]+$/.test(path)) {
    const detail = ownerReadResponseFixtures.getMDMEnrolment
    return {
      ...detail,
      enrolment: { ...detail.enrolment, enrolmentId: path.split('/').at(-1) },
    }
  }
  if (path === '/api/v1/catalogue/availability/package')
    return {
      items: ['macos', 'linux'].flatMap((platform) =>
        ['arm64', 'x86_64'].map((architecture) => ({
          source: 'control-plane-baseline',
          packageKind: url.searchParams.get('kind'),
          packageIdentity: url.searchParams.get('identity'),
          platform,
          architecture,
          status: 'unknown',
          bottleTag: null,
        })),
      ),
    }
  if (path === '/api/v1/catalogue/availability/baseline')
    return {
      id: 'baseline',
      generatorFormat: '1',
      generatedAt: activationAt,
      sourceAsOf: activationAt,
      payloadDigest: 'a'.repeat(64),
      freshnessState: 'fresh',
      complete: true,
      activatedAt: activationAt,
      embedded: true,
      ageSeconds: 60,
    }
  if (path === '/api/v1/system/info')
    return {
      service: 'brewmdm',
      version: '0.1.0-fixture',
      commitSha: 'a'.repeat(40),
    }
  if (path === '/api/v1/reports')
    return {
      types: ['title-patch'],
      limits: {
        maximumWindowSeconds: 86400,
        maximumRowsPerReport: 1000,
        maximumExportBytes: 1000,
        scheduleCadenceMinimumSeconds: 3600,
        maximumRecipientsPerSchedule: 5,
        defaultWindowSeconds: 86400,
        defaultScheduleCadenceSeconds: 86400,
      },
    }

  if (path === '/api/v1/report-schedules')
    return { available: false, items: [], nextCursor: null }
  if (path === '/api/v1/commands') return { items: [] }
  if (path === '/api/v1/command-analytics/fleet') return { devices: [] }
  if (path === '/api/v1/command-analytics/user-origin/control')
    return { enabled: false }
  if (
    path === '/api/v1/exports' ||
    path === '/api/v1/audit-events/exports' ||
    path === '/api/v1/audit-events/people' ||
    path === '/api/v1/audit-events/export-event-types'
  )
    return { items: [] }
  if (path === '/api/v1/audit-events/emergency')
    return { events: [], hasMore: false }
  if (path === '/api/v1/mdm/configuration-rollouts')
    return { items: [], haltedCount: 0, truncated: false }
  if (path === '/api/v1/audit-events/timeline')
    return {
      items: [],
      hasMore: false,
      windowTruncated: false,
      windowToken: 'fixture-window',
      nextCursor: '',
    }
  if (path === '/api/v1/inventory/homebrew/licence-rollups')
    return { items: [] }
  if (path === '/api/v1/vulnerabilities/changes')
    return { items: [], truncated: false }
  if (path === '/api/v1/inventory/homebrew/package-rollups/detail')
    return {
      kind: url.searchParams.get('kind'),
      identity: url.searchParams.get('identity'),
      truncated: false,
      devices: [],
    }
  if (path.startsWith('/api/v1/package-taxonomy/packages/')) {
    const [kind, identity] = path.split('/').slice(5)
    return {
      kind,
      identity: decodeURIComponent(identity),
      automaticTags: [],
      tags: [],
      overridden: false,
    }
  }
  const devicePath = `/api/v1/devices/${device.id}`
  const read = {
    '/inventory/homebrew': 'getHomebrewInventory',
    '/inventory/homebrew/history': 'getHomebrewInventoryHistory',
    '/compliance/homebrew': 'getHomebrewCompliance',
    '/compliance/homebrew/history': 'getHomebrewComplianceHistory',
    '/timeline': 'getDeviceTimeline',
    '/packages/adoption': 'getPackageAdoption',
  }[path.startsWith(devicePath) ? path.slice(devicePath.length) : '']
  if (read) return ownerReadResponseFixtures[read]

  if (path === '/api/v1/dashboard')
    return ownerReadResponseFixtures.getFleetDashboard
  if (path === '/api/v1/session/step-up')
    return {
      method: 'identity-provider',
      elevatedUntil: null,
      windowSeconds: 300,
    }

  if (path === `/api/v1/devices/${device.id}`)
    return {
      ...device,
      livenessEvaluation:
        ownerReadResponseFixtures.listDevices.livenessEvaluation,
    }
  if (path === '/api/v1/policy-assignment-state')
    return {
      items: url.searchParams
        .getAll('endpointId')
        .map((endpointId) => ({ endpointId, state: 'policy-applied' })),
      noPolicyAssignedCount: 0,
    }
  if (path === '/api/v1/mdm/migration-waves')
    return { waves: [wave], nextCursor: null }
  if (path === `/api/v1/mdm/migration-waves/${wave.id}/devices`)
    return { devices: [], nextCursor: null }
  if (path === `/api/v1/mdm/migration-waves/${wave.id}`)
    return {
      wave: {
        ...wave,
        reasons: [],
        readiness: {
          items: [],
          schedulable: noDevices,
          manageable: noDevices,
          serverId: null,
        },
      },
    }
  if (path === '/api/v1/mdm/ade-devices') {
    const list = ownerReadResponseFixtures['ade.list']
    return url.searchParams.get('view') === 'filtered'
      ? { ...list, fleetNoProfileCount: 0 }
      : list
  }
  if (path === '/api/v1/mdm/ade-profiles') return adeProfileFixture
  if (path === '/api/v1/posture/devices')
    return { ...postureFleetFixture, complete: true }
  if (path === '/api/v1/system/nodes')
    return {
      committedSchemaDigest: 'a'.repeat(64),
      maintenanceLease: { holderNodeId: null, expiresAt: null },
      nodes: [],
      warnings: [],
    }

  if (path === '/api/v1/advisory/health') {
    return { providers: [] }
  }
  if (path === '/api/v1/mdm/credential-alarms') {
    return { items: [], alarms: [] }
  }
  if (path === '/api/v1/access/roles') {
    return { items: [] }
  }

  if (path === '/api/v1/oidc/connection') {
    return { connection: null }
  }
  if (path === '/api/v1/oidc/admission') {
    return { items: [] }
  }
  if (path === '/api/v1/settings/runtime') {
    return { settings: [], features: [], writeAvailable: true }
  }
  if (
    path === '/api/v1/settings/git-credential' ||
    path === '/api/v1/settings/git-proposal-token' ||
    path === '/api/v1/settings/git-webhook'
  ) {
    return { revision: 0, saved: false }
  }

  if (path === '/api/v1/settings/package-storage') {
    return directoryStorage
  }
  if (path === '/api/v1/settings/intune') {
    return {
      state: 'disconnected',
      connectionId: null,
      tenantId: null,
      clientId: null,
      cadenceSeconds: 3600,
      lastSuccessfulAt: null,
      failureClass: null,
    }
  }
  if (path === '/api/v1/settings/third-party-patcher') {
    return patcherFixture.view
  }

  if (path === '/api/v1/mdm/onboarding/status') {
    return {
      readAt: activationAt,
      certificate: null,
      pending: false,
    }
  }
  if (path === '/api/v1/mdm/service-certificates') {
    return {
      format: 'brewmdm.mdm-service-certificates.v1',
      configurations: [],
    }
  }
  if (path === '/api/v1/policy/signing-key') {
    return {
      format: 'brewmdm.policy-signing-key.v1',
      keys: [
        {
          epoch: 1,
          fingerprint: 'a'.repeat(64),
          state: 'active',
          createdAt: '2026-12-01T09:00:00Z',
          opens: true,
          macs: 3,
        },
      ],
      macsAbleToMove: 0,
    }
  }
  if (path === '/api/v1/mdm/enrolment-issuer') {
    return {
      format: 'brewmdm.mdm-enrolment-issuer.v1',
      newIdentities: { scep: 'built-in', acme: 'built-in' },
      expiryWarningDays: 30,
      chainWarnings: [],
    }
  }
  if (path === '/api/v1/mdm/enrolment-issuer/external/revocations-due') {
    return { items: [] }
  }

  if (path === '/api/v1/mdm/apps-catalogue/locations') {
    return { asOf: activationAt, locations: [] }
  }

  if (path === '/api/v1/mdm/enrolments') {
    return ownerReadResponseFixtures.getMDMEnrolments
  }

  if (path === '/api/v1/device-groups') {
    return {
      items: [
        {
          ownership: null,
          id: candidateGroupId,
          name: 'Canary endpoints',
          description: 'Canary fleet',
          kind: 'static',
          currentRevision: 1,
          memberCount: 0,
          endpointCount: 0,
          createdAt: activationAt,
          updatedAt: activationAt,
        },
      ],
      nextCursor: null,
    }
  }
  if (path === `/api/v1/device-groups/${candidateGroupId}`) {
    return {
      result: {
        group: {
          ownership: null,
          id: candidateGroupId,
          name: 'Canary endpoints',
          description: 'Canary fleet',
          kind: 'static',
          currentRevision: 1,
          memberCount: 0,
          endpointCount: 0,
          createdAt: activationAt,
          updatedAt: activationAt,
        },
        revision: {
          groupId: candidateGroupId,
          revision: 1,
          name: 'Canary endpoints',
          description: 'Canary fleet',
          membershipDigest: 'a'.repeat(43),
          endpointIds: [],
          mdmMembers: [],
          createdByUserId: owner.userId,
          createdAt: activationAt,
        },
        replayed: false,
      },
    }
  }
  if (path === `/api/v1/device-groups/${candidateGroupId}/assigned-items`) {
    return {
      groupId: candidateGroupId,
      restricted: false,
      truncated: false,
      items: [],
    }
  }

  if (path === '/api/v1/mdm/builder/library') {
    return libraryFixture
  }
  if (path === '/api/v1/mdm/builder/types') {
    return {
      format: 'brewmdm.mdm-builder/v1',
      appleRevision: '9e7fdbe23990b2551c4b29b39bc8b0de956805eb',
      types: [
        {
          family: 'declaration',
          schema: 'screensharing.host.settings',
          payloadType: 'com.apple.configuration.screensharing.host.settings',
          class: 'configuration',
          title: 'Screen Sharing Host Settings',
          help: 'Configure Screen Sharing host settings.',
          support: [{ OS: 'macOS', Introduced: '14.0', DeviceChannel: true }],
          fieldCount: 1,
        },
      ],
    }
  }
  if (
    path === '/api/v1/mdm/builder/types/declaration/screensharing.host.settings'
  ) {
    return {
      format: 'brewmdm.mdm-builder/v1',
      appleRevision: '9e7fdbe23990b2551c4b29b39bc8b0de956805eb',
      type: {
        family: 'declaration',
        schema: 'screensharing.host.settings',
        payloadType: 'com.apple.configuration.screensharing.host.settings',
        class: 'configuration',
        title: 'Screen Sharing Host Settings',
        help: 'Configure Screen Sharing host settings.',
        support: [{ OS: 'macOS', Introduced: '14.0', DeviceChannel: true }],
        fields: [
          {
            path: 'DisableRemoteEvents',
            wireKey: 'DisableRemoteEvents',
            title: 'Disable remote events',
            help: 'Prevent remote events.',
            valueType: 'boolean',
            required: false,
            support: [{ OS: 'macOS', Introduced: '14.0', DeviceChannel: true }],
          },
        ],
      },
    }
  }
  if (path === `/api/v1/mdm/declarations/${candidateDeclarationId}/document`) {
    return {
      declarationId: candidateDeclarationId,
      revisionId: '0b8e44d1-0000-4000-8000-000000000003',
      identifier: 'com.example.screenshare.host',
      type: 'com.apple.configuration.screensharing.host.settings',
      payload: { DisableRemoteEvents: false },
    }
  }
  if (path === '/api/v1/mdm/declarations') {
    return { status: 'empty', readAt: activationAt, items: [] }
  }

  if (path === '/api/v1/mdm/package-catalogue') {
    return packageCatalogueFixture
  }
  if (path === '/api/v1/mdm/apps-catalogue') {
    return ownerReadResponseFixtures['appsCatalogue.read']
  }
  if (path === '/api/v1/brewfiles') {
    return { items: [], truncated: false }
  }
  if (path === '/api/v1/vetted-commands') {
    return { items: [] }
  }
  if (path === '/api/v1/inventory/homebrew/package-rollups') {
    return {
      items: [
        {
          kind: 'formula',
          identity: 'openssl@3',
          devicesInstalled: 1,
          outdatedDevices: 0,
          dependencyCount: 0,
          dependentCount: 0,
          installation: 'explicit',
          asOf: activationAt,
        },
      ],
      truncated: false,
    }
  }

  if (path === '/api/v1/inventory/homebrew/lifecycle-deadlines') {
    return lifecycleDeadlineFixture
  }
  if (path === '/api/v1/vulnerabilities') {
    return {
      refresh: null,
      coverage: {
        seedCoverage: 'partial',
        assessedInstallations: 0,
        mappedInstallations: 0,
        unmappedInstallations: 0,
        caskAssessedInstallations: 0,
        caskMappedInstallations: 0,
        caskUnmappedInstallations: 0,
        catalogueVersion: '2026-08-28.1',
        catalogueApprovedFormulae: 0,
        cataloguePendingFormulae: 0,
        catalogueAmbiguousFormulae: 0,
        catalogueRejectedFormulae: 0,
        catalogueStaleFormulae: 0,
      },
      states: {
        unmapped: 0,
        providerUnavailable: 0,
        zeroFindings: 0,
        findings: 0,
        disabled: 0,
      },
      findings: [],
      truncated: false,
      providers: [],
    }
  }

  if (
    path === '/api/v1/inventory/homebrew/licence-rollups' ||
    path === '/api/v1/taps' ||
    path === '/api/v1/version-locks' ||
    path === '/api/v1/version-locks/assignments' ||
    path === '/api/v1/version-locks/drift' ||
    path === '/api/v1/version-locks/group-locks'
  ) {
    return { items: [], truncated: false }
  }

  if (path === '/api/v1/policy/upgrade-deferrals') {
    return { items: [], truncated: false, asOf: activationAt }
  }

  if (
    path === '/api/v1/catalogue' ||
    path === '/api/v1/catalogue/requests' ||
    path === '/api/v1/brew-configuration' ||
    path === '/api/v1/brew-configuration/effective'
  ) {
    return { items: [] }
  }
  if (path === '/api/v1/conformance') {
    return {
      items: [],
      candidateEvidence: [],
      assessedDeviceIds: [],
      truncated: false,
    }
  }
  if (path === '/api/v1/mdm/update-latest') {
    return updateLatestViewFixture
  }
  if (path === '/api/v1/mdm/baseline/bindings') {
    return { format: 'brewmdm.macos-baseline.bindings.v1', revisions: [] }
  }
  if (path === '/api/v1/mdm/baseline/revisions') {
    return {
      format: 'brewmdm.macos-baseline.revisions.v1',
      revisions: [],
    }
  }
  if (path === '/api/v1/remediation') {
    return {
      globalEnabled: false,
      minimumSeverity: 'high',
      minimumConfidence: 0.5,
      minimumDwellSeconds: 3600,
      maximumEvidenceAgeSeconds: 86400,
      remediateKnownExploited: false,
      manualHalted: false,
      failureHalted: false,
      revision: 1,
      items: [],
      promotedRings: [],
      excludedPackages: [],
      excludedGroupIds: [],
    }
  }
  if (path === '/api/v1/maintenance-windows') {
    return { items: [] }
  }

  if (
    path === '/api/v1/commands' ||
    path === '/api/v1/command-analytics' ||
    path === '/api/v1/reports' ||
    path === '/api/v1/report-recipients' ||
    path === '/api/v1/report-schedules' ||
    path === '/api/v1/exports' ||
    path === '/api/v1/audit-events/exports' ||
    path === '/api/v1/audit-events/timeline' ||
    path === '/api/v1/endpoint-secrets' ||
    path === '/api/v1/diagnostics-levels' ||
    path === '/api/v1/notifications/sinks' ||
    path === '/api/v1/notifications/events' ||
    path === '/api/v1/notifications/subscriptions' ||
    path === '/api/v1/custom-attributes' ||
    path === '/api/v1/mdm/ade-local-admin-policies' ||
    path === '/api/v1/device-enrollment/preauthorizations'
  ) {
    return { items: [], nextCursor: null }
  }
}
