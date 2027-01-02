import { createRoot } from 'react-dom/client'
import { createMemoryRouter, RouterProvider } from 'react-router'
import { CapabilityProvider } from '../../auth/CapabilityContext'
import { DeviceRecordFrame } from '../device-record/DeviceRecordFrame'
import { createDeviceRecordModel } from '../device-record/device-record-model'
import type {
  MDMDeclarationAssignment,
  MDMDeclarations,
} from '../mdm-declarations/mdm-declarations-api'
import dependenciesResponse from './dependencies.fixture.json'
import configurationResponse from './configuration.fixture.json'
import libraryResponse from './library.fixture.json'

// The test supplies the server's sample: the image build has no Go testdata.
const { mdmEnrolmentDetail } = window as unknown as {
  readonly mdmEnrolmentDetail: { readonly enrolment: object }
}
const mode = new URLSearchParams(location.search).get('state')
const unsetPriority = mode === 'profile-group-unset'
const groupPin =
  mode === 'profile-group-pin' ||
  mode === 'profile-group-scoped' ||
  unsetPriority
const mobile = mode === 'profile-mobile-assign' || groupPin
let cohortRead =
  mode === 'declaration-tv-cohort-delayed'
    ? 'delayed'
    : mode === 'declaration-tv-cohort-failed'
      ? 'failed'
      : mode === 'declaration-tv-cohort-partial'
        ? 'partial'
        : 'ready'
const recordedAppleTV = cohortRead !== 'ready'
const declarationMacCohort =
  mode === 'declaration-tv-cohort' ||
  mode === 'declaration-tv-cohort-refused' ||
  recordedAppleTV
const withheldProfile = mode === 'profile-cohort-withheld'
const macCohort = declarationMacCohort || withheldProfile
const television = mode === 'declaration-tv-assign' || declarationMacCohort
const declarationAssign = mode === 'declaration-assign' || television
const standing = mode === 'profile-assign' || mobile || declarationAssign
const declarationPlatform = television ? 'tvos' : undefined
const profilePlatform = mobile ? 'ios' : 'macos'
const item = libraryResponse.items[television ? 2 : 1]!
const pagedProfile = mode === 'profile-paged'
const unassignedRestore = mode === 'declaration-unassigned-restore'
const declarationVersionEditor =
  mode === 'declaration-values' || unassignedRestore
const download = mode === 'profile-download'
const sweep = mode === 'profile-sweep'
const currentProfile = mode === 'profile-current'
const targetRetry = mode === 'profile-target-retry'
const profile = withheldProfile
  ? {
      ...libraryResponse.items[4]!,
      layerAssignments: { groups: 1, devices: 0, groupNames: null },
      worst: 'INFO',
    }
  : libraryResponse.items[download ? 0 : 4]!
const mobileOverlap =
  mode === 'profile-mobile-assign' ||
  mode === 'effective-owner' ||
  mode === 'effective-reader'
const mobileClash = {
  payloadType: 'com.apple.notificationsettings',
  sources: [
    {
      kind: 'profile',
      id: profile.revisionId,
      identifier: profile.identifier,
      name: profile.name,
    },
    {
      kind: 'profile',
      id: '00000000-0000-4000-8000-000000000023',
      identifier: 'com.example.notifications',
      name: 'Device notifications',
    },
  ],
}
const cohortSource = withheldProfile ? profile : item
const id = (n: number) =>
  `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`
const assignedAt = '2026-10-13T07:00:00Z'
const observedAt = '2026-10-14T07:00:00Z'
const lastReportAt = '2026-10-15T07:00:00Z'
const lastFullReportAt = '2026-10-14T06:00:00Z'
const readAt = '2026-10-18T07:20:00Z'
const base: MDMDeclarationAssignment = {
  enrolmentId: id(1),
  ownership: 'direct',
  channel: 'device',
  assignedAt,
  observationStatus: 'reported',
  lastReportAt,
  lastFullReportAt,
  manifestRecomputeFailedAt: null,
  evidenceDeviceId: null,
  deviceName: null,
  sentAt: null,
  sentRevisionId: null,
  reported: null,
}
const rows: readonly MDMDeclarationAssignment[] = [
  {
    ...base,
    deviceName: 'Fixture test device',
    sentAt: '2026-10-13T09:00:00Z',
    sentRevisionId: item.revisionId,
    reported: {
      state: 'invalid',
      revisionId: item.revisionId,
      active: false,
      valid: 'invalid',
      observedAt,
      reasons: [
        {
          code: 'fixture-refusal',
          description: 'Setting refused',
          details: { key: 'Setting' },
        },
      ],
    },
  },
  {
    ...base,
    enrolmentId: id(2),
    channel: 'user',
    reported: {
      state: 'stale-token',
      revisionId: id(9),
      active: true,
      valid: 'valid',
      observedAt,
      reasons: [],
    },
  },
  {
    ...base,
    enrolmentId: id(3),
    sentAt: '2026-10-13T08:00:00Z',
    sentRevisionId: id(9),
  },
]
const result: MDMDeclarations = {
  status: mode === 'partial' ? 'partial' : 'complete',
  readAt,
  items: [
    {
      id: item.id,
      identifier: item.identifier,
      class: television ? 'activation' : 'configuration',
      type: item.type!,
      origin: dependenciesResponse.activatedBy[0]!.origin,
      revisionId: mode === 'different-revision' ? id(9) : item.revisionId,
      configuredAt: item.updatedAt,
      assignmentsStatus:
        mode === 'empty' || television || unassignedRestore
          ? 'empty'
          : mode === 'partial'
            ? 'partial'
            : 'complete',
      assignments:
        mode === 'empty' || television || unassignedRestore
          ? []
          : mode === 'partial'
            ? [rows[1]!]
            : mode === 'different-revision'
              ? [
                  {
                    ...base,
                    reported: {
                      state: 'matched',
                      revisionId: id(9),
                      active: true,
                      valid: 'valid',
                      observedAt,
                      reasons: [],
                    },
                  },
                ]
              : rows,
    },
  ],
}

document.cookie = '__Host-brewmdm-csrf=fixture-csrf; Path=/; Secure'
let evidenceReads = 0
let declarationRestored = false
const restoredDeclarationRevision = id(81)
let profileRestored = false
const restoredProfileId = id(80)
let standingOverlapReads = 0
let tvAssignmentSaved = false
let targetReads = 0
let previousRevisionReads = 0
let downloadRequests = 0
let savedDownloadRequests = 0
const previousProfile = {
  id: id(10),
  createdAt: '2026-10-01T06:00:00Z',
  author: null,
  reinstall: null,
}
const listedProfile = {
  id: profile.revisionId,
  createdAt: profile.updatedAt,
  author: 'Fixture profile author',
  reinstall: true,
}
const copyId = id(51)
const copyIdentifier = `${profile.identifier}.copy.fixture`
let copyName: string | undefined
const cohortReadReleased = new Promise<void>((resolve) => {
  if (cohortRead === 'ready') {
    resolve()
    return
  }
  document.addEventListener(
    'fixture:cohort-read-ready',
    () => {
      cohortRead = 'ready'
      resolve()
    },
    { once: true },
  )
})
// No real receiver; every request gets a synthetic response or a refusal.
window.fetch = async (input, init) => {
  const url = new URL(String(input), location.href)
  if (
    macCohort &&
    url.pathname.startsWith('/api/v1/mdm/cohorts/') &&
    init?.method !== undefined &&
    init.method !== 'GET'
  ) {
    document.documentElement.dataset.cohortWrite = init.method
    return new Response(null, { status: 400 })
  }
  switch (url.pathname) {
    case '/api/v1/mdm/builder/library':
      return Response.json({
        ...libraryResponse,
        items: [
          mode === 'profile' ||
          mode === 'profile-values' ||
          pagedProfile ||
          mode === 'profile-restore' ||
          (standing && !declarationAssign) ||
          withheldProfile ||
          download ||
          sweep ||
          targetRetry ||
          currentProfile
            ? profileRestored
              ? {
                  ...profile,
                  id: restoredProfileId,
                  revisionId: restoredProfileId,
                  libraryRevision: 3,
                  revisionCount: 3,
                }
              : groupPin || mode === 'profile-restore'
                ? { ...profile, libraryRevision: 2, worst: 'INFO' }
                : currentProfile
                  ? {
                      ...profile,
                      worst: 'WARN',
                      revisionCount: 1,
                      targets: { ...profile.targets, total: 2, ok: 1, warn: 1 },
                    }
                  : profile
            : television
              ? {
                  ...item,
                  targets: { ...item.targets, total: 0, ok: 0 },
                  worst: 'INFO',
                  ...(tvAssignmentSaved || recordedAppleTV
                    ? { standingPlatforms: ['tvos'] }
                    : {}),
                }
              : declarationRestored
                ? {
                    ...item,
                    revisionId: restoredDeclarationRevision,
                    revisionCount: item.revisionCount + 1,
                  }
                : item,
          ...(copyName === undefined
            ? []
            : [
                {
                  ...profile,
                  id: copyId,
                  revisionId: copyId,
                  identifier: copyIdentifier,
                  name: copyName,
                  revisionCount: 1,
                  libraryRevision: 1,
                  worst: 'INFO',
                },
              ]),
        ],
      })
    case `/api/v1/mdm/profiles/library/${profile.revisionId}/form-revisions`:
      if (
        mode !== 'profile-group-scoped' ||
        init?.method !== 'POST' ||
        typeof init.body !== 'string'
      )
        return new Response(null, { status: 400 })
      document.documentElement.dataset.profileCopy = init.body
      copyName = JSON.parse(init.body).settings.displayName
      return Response.json(
        {
          profileId: copyId,
          profileIdentifier: copyIdentifier,
          revision: 1,
          reinstall: true,
          assignmentIds: [id(52)],
        },
        { status: 201 },
      )
    case `/api/v1/mdm/builder/declarations/${item.id}/revisions`: {
      const older = url.searchParams.get('beforeRevisionId') === item.revisionId
      const revisions = [
        ...(declarationRestored
          ? [
              {
                ...listedProfile,
                id: restoredDeclarationRevision,
                current: true,
                ordinal: item.revisionCount + 1,
                reportedTargets: 0,
              },
            ]
          : []),
        {
          ...listedProfile,
          id: item.revisionId,
          current: !declarationRestored,
          ordinal: 2,
          reportedTargets: 0,
        },
        {
          ...previousProfile,
          current: false,
          ordinal: 1,
          reportedTargets: 0,
        },
      ].map(({ reinstall: _reinstall, ...rest }) => rest)
      return Response.json({
        status: unassignedRestore && !older ? 'partial' : 'complete',
        declaration: {
          id: item.id,
          identifier: item.identifier,
          class: item.class,
          type: item.type,
        },
        revisions:
          unassignedRestore && !declarationRestored
            ? [revisions[older ? 1 : 0]]
            : revisions,
      })
    }
    case `/api/v1/mdm/builder/declarations/${item.id}/revisions/${previousProfile.id}/diff/${item.revisionId}`:
    case `/api/v1/mdm/builder/declarations/${item.id}/revisions/${previousProfile.id}/diff/${item.revisionId}/values`: {
      const values = url.pathname.endsWith('/values')
      if (values) document.documentElement.dataset.valueRead = 'true'
      return Response.json({
        declaration: {
          id: item.id,
          identifier: item.identifier,
          class: item.class,
          type: item.type,
        },
        from: { id: previousProfile.id, createdAt: previousProfile.createdAt },
        to: { id: item.revisionId, createdAt: item.updatedAt },
        truncated: false,
        changes: [
          {
            path: 'AllowConnections',
            keys: ['AllowConnections'],
            fromKind: 'boolean',
            toKind: 'boolean',
            change: 'changed',
            ...(values ? { masked: false, from: false, to: true } : {}),
          },
        ],
      })
    }
    case `/api/v1/mdm/builder/profiles/${profile.revisionId}/revisions/${previousProfile.id}/diff/${profile.revisionId}`:
    case `/api/v1/mdm/builder/profiles/${profile.revisionId}/revisions/${previousProfile.id}/diff/${profile.revisionId}/values`: {
      const values = url.pathname.endsWith('/values')
      if (values) document.documentElement.dataset.valueRead = 'true'
      return Response.json({
        profileId: profile.revisionId,
        from: { id: previousProfile.id, createdAt: previousProfile.createdAt },
        to: { id: listedProfile.id, createdAt: listedProfile.createdAt },
        truncated: false,
        changes: ['SSID_STR', 'Password'].map((key) => ({
          path: key,
          keys: [key],
          fromKind: 'string',
          toKind: 'string',
          change: 'changed',
          masked: !values || key === 'Password',
          from: values && key !== 'Password' ? 'Old network' : null,
          to: values && key !== 'Password' ? 'New network' : null,
        })),
      })
    }
    case `/api/v1/mdm/builder/profiles/${profile.revisionId}/revisions`: {
      const older =
        url.searchParams.get('beforeRevisionId') === profile.revisionId
      return Response.json({
        status: currentProfile || older ? 'complete' : 'partial',
        identifier: profile.identifier,
        profile: listedProfile,
        revisions: currentProfile
          ? [listedProfile]
          : pagedProfile
            ? [older ? previousProfile : listedProfile]
            : [listedProfile, previousProfile],
      })
    }
    case `/api/v1/mdm/builder/profiles/${previousProfile.id}/revisions`:
      if (previousRevisionReads++ === 0)
        return new Response(null, { status: 503 })
      return Response.json({
        status: 'partial',
        identifier: profile.identifier,
        profile: previousProfile,
        revisions: [listedProfile, previousProfile],
      })
    case '/api/v1/device-groups':
      return Response.json({
        items:
          mobile || declarationAssign
            ? [
                {
                  id: id(30),
                  name: 'Fixture exceptions',
                  description: null,
                  kind: 'static',
                  currentRevision: 1,
                  memberCount: groupPin && !unsetPriority ? 4 : 1,
                  endpointCount: 0,
                  createdAt: assignedAt,
                  updatedAt: assignedAt,
                  ownership: null,
                },
              ]
            : [],
        nextCursor: null,
      })
    case `/api/v1/mdm/device-groups/${id(30)}/layer-priority`:
      return Response.json({
        groupId: id(30),
        priority: unsetPriority ? null : 20,
        priorityRevision: unsetPriority ? 0 : 1,
        setInGit: false,
      })
    case '/api/v1/mdm/layer-assignments/group-preview': {
      const body = JSON.parse(String(init?.body))
      if (
        body.libraryProfileId !== profile.revisionId ||
        body.groupId !== id(30)
      )
        return new Response(null, { status: 400 })
      return Response.json({
        macos: 0,
        iphone: unsetPriority ? 0 : 1,
        ipad: unsetPriority ? 0 : 2,
        ineligible: 1,
        unlinked: 0,
      })
    }
    case '/api/v1/mdm/layer-assignments/mobile-preview': {
      if (!mobile || init?.method !== 'POST' || typeof init.body !== 'string')
        return new Response(null, { status: 400 })
      const request = JSON.parse(init.body)
      if (
        request.libraryProfileId !== profile.revisionId ||
        !Array.isArray(request.excludeGroupIds)
      )
        return new Response(null, { status: 400 })
      if (request.excludeGroupIds.length === 0)
        return Response.json({ eligible: 3, excluded: 0 })
      if (
        request.excludeGroupIds.length === 1 &&
        request.excludeGroupIds[0] === id(30)
      )
        return Response.json({ eligible: 2, excluded: 1 })
      return new Response(null, { status: 400 })
    }
    case '/api/v1/mdm/layer-assignments': {
      if (!standing || init?.method !== 'POST' || typeof init.body !== 'string')
        return new Response(null, { status: 400 })
      const body = JSON.parse(init.body)
      if (groupPin) {
        document.documentElement.dataset.assignment = init.body
        return Response.json(
          { assignmentId: id(21), revision: 1, state: 'evaluation_pending' },
          { status: 201 },
        )
      }
      if (
        body.authoringKind !==
          (declarationAssign ? 'native-declaration' : 'profile') ||
        body.selector?.kind !== 'all-devices' ||
        body.selector?.platform !==
          (declarationAssign ? declarationPlatform : profilePlatform) ||
        (mobile || declarationAssign
          ? body.selector.excludeGroupIds?.length !== 1 ||
            body.selector.excludeGroupIds[0] !== id(30)
          : body.selector.excludeGroupIds !== undefined) ||
        (declarationAssign
          ? Object.keys(body.claim ?? {}).join() !== 'declarationId' ||
            body.claim.declarationId !== item.id
          : body.claim?.libraryProfileId !== profile.revisionId) ||
        !new Headers(init.headers).has('Idempotency-Key')
      )
        return new Response(null, { status: 400 })
      if (mode === 'declaration-tv-cohort-refused')
        return Response.json(
          { error: 'invalid-layer-request', cause: 'standing-profile-route' },
          { status: 422 },
        )
      if (television) tvAssignmentSaved = true
      return Response.json(
        { assignmentId: id(21), revision: 1, state: 'evaluation_pending' },
        { status: 201 },
      )
    }
    case '/api/v1/mdm/group-setting-overlaps': {
      if (!standing || url.searchParams.get('layerAssignmentId') !== id(21))
        return new Response(null, { status: 404 })
      const evaluated =
        !declarationAssign || (!television && standingOverlapReads++ > 0)
      const declarationSource = {
        kind: 'declaration',
        id: item.id,
        identifier: item.identifier,
        name: item.name,
        type: item.type,
        key: 'MaximumVirtualDisplays',
      }
      return Response.json({
        payload: declarationAssign
          ? {
              kind: 'declaration',
              id: item.id,
              identifier: item.identifier,
              name: item.name,
            }
          : {
              kind: 'profile',
              id: profile.revisionId,
              identifier: profile.identifier,
              name: profile.name,
            },
        comparison: 'partial',
        members: mobileOverlap ? 2 : evaluated ? 1 : 0,
        checked: mobileOverlap ? 2 : evaluated ? 1 : 0,
        unmatched: 0,
        agentless: 0,
        held: 0,
        uncomparable: 0,
        pending: false,
        truncated: false,
        affected: mobileOverlap
          ? [id(1), id(2)].map((enrolmentId) => ({
              enrolmentId,
              singleCopyClashes: [mobileClash],
              overlaps: [],
            }))
          : declarationAssign && evaluated
            ? [
                {
                  enrolmentId: id(1),
                  singleCopyClashes: [],
                  overlaps: [
                    {
                      setting: `${item.type}/MaximumVirtualDisplays`,
                      sources: [
                        declarationSource,
                        {
                          ...declarationSource,
                          id: id(22),
                          identifier: 'com.example.screenshare.group',
                          name: 'Group screen sharing',
                        },
                      ],
                    },
                  ],
                },
              ]
            : [],
        ...(declarationAssign || mobileOverlap
          ? {}
          : {
              layerIdentityOverlaps: [
                {
                  enrolmentId: id(1),
                  key: `opaque/profile/${profile.identifier}`,
                  assignmentId: id(21),
                  assignmentRevision: 1,
                  otherAssignmentId: id(22),
                  otherRevision: 2,
                  otherSelector: 'group',
                  outcome: 'suppressed',
                },
              ],
            }),
      })
    }
    case '/api/v1/mdm/builder/types':
      return Response.json({
        format: 'brewmdm.mdm-builder/v1',
        appleRevision: 'fixture',
        types: [
          {
            family: 'profile',
            schema: mobileClash.payloadType,
            payloadType: mobileClash.payloadType,
            class: '',
            title: 'Notifications',
            help: '',
            support: [],
            fieldCount: 1,
          },
        ],
      })
    case `/api/v1/mdm/enrolments/${id(1)}`: {
      if (!mobileOverlap) return new Response(null, { status: 404 })
      return Response.json({
        ...mdmEnrolmentDetail,
        enrolment: {
          ...mdmEnrolmentDetail.enrolment,
          enrolmentId: id(1),
          platform: 'ios',
          modelFamily: 'iPad',
          ade: false,
          deviceName: 'Fixture iPad',
        },
        inventory: { status: 'unavailable', items: [] },
      })
    }
    case `/api/v1/mdm/enrolments/${id(1)}/configuration/settings`:
    case `/api/v1/mdm/enrolments/${id(1)}/configuration/settings/values`: {
      const values = url.pathname.endsWith('/values')
      if (values) document.documentElement.dataset.settingsValues = 'true'
      return Response.json({
        enrolmentId: id(1),
        partial: false,
        rows: [
          {
            key: 'com.apple.configuration.passcode.settings/MinimumLength',
            required: {
              name: 'Corporate policy',
              group: 'Pilot ring',
              masked: !values,
              value: values ? 12 : null,
            },
            others: [
              {
                name: 'Standard policy',
                group: 'All devices',
                masked: !values,
                value: values ? 8 : null,
              },
            ],
            rule: 'The strictest passcode requirement applies.',
          },
          {
            key: 'com.apple.wifi.managed/Password',
            required: {
              name: 'Wi-Fi',
              group: 'Pilot ring',
              masked: true,
              value: null,
            },
            others: [],
            rule: '',
          },
        ],
      })
    }
    case `/api/v1/mdm/enrolments/${id(1)}/configuration`:
      return Response.json({
        ...configurationResponse,
        pending: false,
        singleCopyClashes: [mobileClash],
      })
    case '/api/v1/mdm/enrolments': {
      // The suggestions read every state; without a search they have a next page.
      const search = url.searchParams.get('search') ?? ''
      return Response.json({
        enrolments: sweep
          ? [id(1), id(2)]
              .filter((value) => value.includes(search))
              .map((enrolmentId) => ({
                enrolmentId,
                platform: 'macos',
                modelFamily: 'Mac',
                osVersion: null,
                state: 'active',
                correlation: 'uncorrelated',
                lastSeenAt: observedAt,
                createdAt: observedAt,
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
              }))
          : [],
        nextCursor:
          sweep && url.searchParams.get('state') === 'all' && search === ''
            ? id(2)
            : null,
      })
    }
    case `/api/v1/mdm/profiles/enrolments/${id(1)}`:
      return Response.json({
        deliveries: [
          {
            id: id(8),
            profileId: profile.revisionId,
            profileIdentifier: profile.identifier,
            profileUuid: id(7),
            displayName: profile.name,
            commandUuid: id(11),
            source: 'raw_upload',
            requestedAt: assignedAt,
            payloadTypes: profile.payloadTypes,
            state: 'queued',
          },
          {
            id: id(12),
            profileId: id(10),
            profileIdentifier: profile.identifier,
            profileUuid: id(13),
            displayName: profile.name,
            commandUuid: id(14),
            source: download ? 'editor_pppc' : 'raw_upload',
            ...(download ? { downloadAvailable: true } : {}),
            requestedAt: '2026-10-12T06:00:00Z',
            payloadTypes: profile.payloadTypes,
            state: 'failed',
            status: 'Error',
            sentAt: '2026-10-12T07:00:00Z',
            resultReceivedAt: '2026-10-12T08:00:00Z',
          },
          {
            id: id(15),
            profileId: id(16),
            profileIdentifier: profile.identifier,
            profileUuid: id(17),
            displayName: profile.name,
            commandUuid: null,
            source: 'raw_upload',
            requestedAt: '2026-10-11T07:00:00Z',
            payloadTypes: profile.payloadTypes,
            selectedRoute: 'declarative',
          },
        ],
      })
    case `/api/v1/mdm/profiles/enrolments/${id(1)}/deliveries/${id(12)}/mobileconfig`:
      if (
        !download ||
        new Headers(init?.headers).get('X-CSRF-Token') !== 'fixture-csrf'
      )
        return new Response(null, { status: 403 })
      if (++downloadRequests === 2) {
        document.documentElement.dataset.profileDownload = 'pending'
        return new Promise<Response>((_, reject) => {
          init?.signal?.addEventListener(
            'abort',
            () => {
              document.documentElement.dataset.profileDownload = 'aborted'
              reject(new DOMException('Request cancelled', 'AbortError'))
            },
            { once: true },
          )
        })
      }
      return new Response('<plist><dict/></plist>\n\n', {
        headers: {
          'Content-Type': 'application/x-apple-aspen-config',
          'Content-Disposition':
            'attachment; filename="profile-Screen-capture.mobileconfig"',
        },
      })
    case `/api/v1/mdm/profiles/enrolments/${id(2)}`:
      return download
        ? Response.json({ deliveries: [] })
        : new Response(null, { status: 404 })
    case `/api/v1/mdm/profiles/revisions/${profile.revisionId}/mobileconfig`:
      if (
        (!download && mode !== 'profile-group-scoped') ||
        url.search !== '' ||
        init?.credentials !== 'same-origin' ||
        new Headers(init.headers).get('X-CSRF-Token') !== 'fixture-csrf'
      )
        return new Response(null, { status: 403 })
      if (mode === 'profile-group-scoped') {
        const source = document.documentElement.dataset.copySource
        if (source === 'withheld') return new Response(null, { status: 404 })
        const extra =
          source === 'sensitive'
            ? '<key>SharedSecret</key><string>fixture-canary</string>'
            : source === 'masked'
              ? '<key>LocalIdentifier</key><string>••••••••</string>'
              : ''
        return new Response(
          `<?xml version="1.0" encoding="UTF-8"?>
          <plist version="1.0"><dict>
          <key>PayloadType</key><string>Configuration</string>
          <key>PayloadIdentifier</key><string>${profile.identifier}</string>
          <key>PayloadUUID</key><string>${id(71)}</string>
          <key>PayloadVersion</key><integer>1</integer>
          <key>PayloadDisplayName</key><string>Legacy VPN</string>
          <key>PayloadScope</key><string>User</string>
          <key>PayloadContent</key><array><dict>
          <key>PayloadType</key><string>com.apple.vpn.managed</string>
          <key>PayloadIdentifier</key><string>${profile.identifier}.payload</string>
          <key>PayloadUUID</key><string>${id(72)}</string>
          <key>PayloadVersion</key><integer>1</integer>
          <key>VPNType</key><string>IKEv2</string>
          <key>IKEv2</key><dict><key>RemoteAddress</key><string>vpn.example.test</string>${extra}</dict>
          <key>OnDemandRules</key><array><dict><key>Action</key><string>Connect</string></dict></array>
          </dict></array></dict></plist>`,
          {
            headers: {
              'Content-Type': 'application/x-apple-aspen-config',
              'Content-Disposition':
                'attachment; filename="profile-Legacy-VPN.mobileconfig"',
            },
          },
        )
      }
      if (++savedDownloadRequests > 1)
        return Response.json({ error: 'not-found' }, { status: 404 })
      return new Response('<plist><dict>\n</dict></plist>\n', {
        headers: {
          'Content-Type': 'application/x-apple-aspen-config',
          'Content-Disposition':
            'attachment; filename="profile-Saved-Screen-capture.mobileconfig"',
        },
      })
    case `/api/v1/mdm/profile-targets/${profile.revisionId}`: {
      const state = url.searchParams.get('state')
      if (state !== null) {
        if (state === 'failed') return new Response(null, { status: 403 })
        const second = url.searchParams.get('cursor') === id(1)
        const more = currentProfile && !second && state === 'all'
        const current = [
          { enrolmentId: id(1), deviceName: 'Pilot Mac', state: 'pending' },
          { enrolmentId: id(2), deviceName: 'Office Mac', state: 'deployed' },
        ]
        return Response.json({
          profileId: profile.revisionId,
          profileIdentifier: profile.identifier,
          readAt,
          items: currentProfile
            ? current
                .filter((row) => state === 'all' || state === row.state)
                .slice(second ? 1 : 0, second ? 2 : 1)
            : [],
          nextCursor: more ? id(1) : null,
        })
      }
      if (targetRetry && ++targetReads === 1)
        return new Response(null, { status: 503 })
      const second = url.searchParams.get('cursor') === id(1)
      const target = (enrolment: number, sent: boolean) => ({
        enrolmentId: id(enrolment),
        platform: 'macOS',
        modelFamily: `Fixture Mac ${enrolment}`,
        deviceName: sent ? 'Fixture named Mac' : null,
        deliveryId: id(30 + enrolment),
        revisionId: profile.revisionId,
        requestedAt: '2026-10-12T06:00:00.000Z',
        queueState: sent ? 'acknowledged' : 'queued',
        sentAt: sent ? '2026-10-12T07:00:00.000Z' : null,
        resultStatus: sent ? 'Acknowledged' : null,
        resultReceivedAt: sent ? '2026-10-12T08:00:00.000Z' : null,
        transitionState: null,
      })
      return Response.json({
        profileId: profile.revisionId,
        profileIdentifier: profile.identifier,
        readAt,
        items: currentProfile
          ? [1, 2, 3, 4, 5, 6].map((n) => target(n, true))
          : targetRetry
            ? []
            : [second ? target(2, false) : target(1, true)],
        nextCursor: second || targetRetry || currentProfile ? null : id(1),
      })
    }
    case `/api/v1/mdm/profiles/library/${profile.revisionId}/revisions`:
      if (
        mode !== 'profile-restore' ||
        init?.method !== 'POST' ||
        typeof init.body !== 'string'
      )
        return new Response(null, { status: 400 })
      document.documentElement.dataset.restore = init.body
      profileRestored = true
      return Response.json(
        {
          profileId: restoredProfileId,
          revision: 3,
          previousProfileId: profile.revisionId,
          reinstall: false,
          workloads: [],
          standingAssignments: [],
        },
        { status: 201 },
      )
    case '/api/v1/mdm/declarations':
      if (
        declarationVersionEditor &&
        init?.method === 'POST' &&
        typeof init.body === 'string'
      ) {
        document.documentElement.dataset.restore = init.body
        declarationRestored = true
        return Response.json({ state: 'saved', declarationId: item.id })
      }
      evidenceReads++
      return mode === 'refused' && evidenceReads === 2
        ? new Response(null, { status: 403 })
        : Response.json(result)
    case '/api/v1/mdm/cohorts/sources':
      if (cohortRead === 'failed') return new Response(null, { status: 503 })
      if (cohortRead === 'delayed') await cohortReadReleased
      return Response.json({
        asOf: readAt,
        complete: cohortRead !== 'partial',
        sources: macCohort
          ? [
              {
                id: cohortSource.id,
                kind: cohortSource.kind,
                name: cohortSource.identifier,
              },
            ]
          : [],
        devices: [],
        groups: macCohort
          ? [
              {
                id: 'all-macos-devices',
                name: 'All devices (macOS)',
                memberCount: null,
              },
            ]
          : [],
        workloads:
          macCohort && cohortRead !== 'partial'
            ? [
                {
                  id: id(40),
                  kind: cohortSource.kind,
                  revision: '',
                  sourceId: cohortSource.id,
                  roles: [],
                  includeGroups: ['all-macos-devices'],
                  excludeGroups: [],
                  exceptions: {},
                },
              ]
            : [],
      })
    default:
      return new Response(null, { status: 404 })
  }
}

// The overlap client captures fetch when the page module loads.
const { ConfigurationDetailPage } = await import('./ConfigurationDetailPage')
const { ConfigurationLibraryPage } = await import('./ConfigurationLibraryPage')
const router = createMemoryRouter(
  [
    { path: '/library', Component: ConfigurationLibraryPage },
    {
      path: '/library/configuration/:family/:configurationId',
      Component: ConfigurationDetailPage,
    },
    mobileOverlap
      ? {
          path: '/devices/enrolments/:enrolmentId',
          lazy: async () => ({
            Component: (
              await import('../mdm-enrolments/MDMEnrolmentDetailPage')
            ).MDMEnrolmentDetailPage,
          }),
        }
      : {
          path: `/devices/enrolments/${id(1)}`,
          element: (
            <DeviceRecordFrame
              model={createDeviceRecordModel({
                source: 'enrolment',
                id: id(1),
                title: 'Fixture test device',
                subtitle: null,
                platform: 'ipados',
                facts: [],
              })}
              renderTab={(tab) => <p>Fixture device tab: {tab}</p>}
            />
          ),
        },
  ],
  {
    initialEntries: [
      mode?.startsWith('effective-')
        ? `/devices/enrolments/${id(1)}?tab=configuration#effective-configuration`
        : '/library',
    ],
  },
)

createRoot(document.getElementById('root')!).render(
  <CapabilityProvider
    deviceGroupScoped={mode === 'profile-group-scoped'}
    role="custom"
    ownerAuthority={
      mode === 'effective-owner' ||
      mode === 'profile-values' ||
      pagedProfile ||
      mode === 'profile-restore' ||
      declarationVersionEditor
    }
    capabilities={
      mode === 'profile-restore' || declarationVersionEditor
        ? [
            'fleet.read',
            'operations.read',
            'operations.create',
            'software.manage',
          ]
        : standing
          ? [
              'fleet.read',
              'operations.read',
              'operations.create',
              'device-groups.read',
            ]
          : withheldProfile
            ? ['fleet.read', 'operations.read', 'operations.create']
            : ['fleet.read', 'operations.read']
    }
    sessionIdentity={{}}
  >
    <RouterProvider router={router} />
  </CapabilityProvider>,
)
