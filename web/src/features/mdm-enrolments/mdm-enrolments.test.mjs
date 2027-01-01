import assert from 'node:assert/strict'
import test from 'node:test'
import React, { Children, createElement } from 'react'
import { setImmediate } from 'node:timers/promises'
import { readFileSync } from 'node:fs'
import { renderToStaticMarkup } from 'react-dom/server'
import { matchRoutes, MemoryRouter } from 'react-router'
import { createServer } from 'vite'
import roleCapabilities from '../../../e2e/fixtures/role-capabilities.json' with { type: 'json' }

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
// Finish shared SSR loads before registering tests so a name-filtered run
// cannot start teardown while module evaluation is still in progress.
const { RevealedPasswordVersion } = await server.ssrLoadModule(
  '/src/features/mdm-enrolments/revealed-password-version.tsx',
)
const { logicalNameState } = await server.ssrLoadModule(
  '/src/features/fleet/LogicalNameEditor.tsx',
)
const lifecycle = await server.ssrLoadModule(
  '/src/features/mdm-enrolments/enrolment-lifecycle.ts',
)
const { EnrolmentLifecycleActions } = await server.ssrLoadModule(
  '/src/features/mdm-enrolments/EnrolmentLifecycleActions.tsx',
)
const inactive = await server.ssrLoadModule(
  '/src/features/mdm-enrolments/inactive-retirement.ts',
)
const exclusions = await server.ssrLoadModule(
  '/src/features/mdm-enrolments/inactive-exclusion-groups.ts',
)
const { InactiveRetirementSection } = await server.ssrLoadModule(
  '/src/features/mdm-enrolments/InactiveRetirementSection.tsx',
)
const recoveryLockState = await server.ssrLoadModule(
  '/src/features/mdm-enrolments/recovery-lock-state.ts',
)
const { RecoveryLockSection, RecoveryLockView } = await server.ssrLoadModule(
  '/src/features/mdm-enrolments/recovery-lock.tsx',
)
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const {
  LocalAdminSection,
  LocalAdminView,
  localAdminRotationBlockText,
  forEnrolment,
  visibleLoadState,
  localAdminVersionPresentation,
} = await server.ssrLoadModule('/src/features/mdm-enrolments/local-admin.tsx')
const localAdminPage = await server.ssrLoadModule(
  '/src/features/mdm-local-admin/MDMLocalAdminPage.tsx',
)
const { OwnerApiError } = await server.ssrLoadModule('/src/admin-api.ts')
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)
const recordModel = await server.ssrLoadModule(
  '/src/features/mdm-enrolments/enrolment-record-model.ts',
)
const { EnrolmentRecord } = await server.ssrLoadModule(
  '/src/features/mdm-enrolments/MDMEnrolmentDetailPage.tsx',
)
const settingsCommandsModule = await server.ssrLoadModule(
  '/src/features/mdm-enrolments/settings-commands.tsx',
)
test.after(() => server.close())

const enrolmentId = '22222222-2222-4222-8222-222222222222'
const queuedCommandUuid = '44444444-4444-4444-8444-444444444444'

function refusal(action, status) {
  return lifecycle.enrolmentLifecycleRefusal(
    action,
    new OwnerApiError(status, ConsoleAPIError.fromHTTPStatus(status)),
  )
}

test('logical names preserve explicit clears and device rename eligibility follows the server', () => {
  const detail = {
    enrolment: {
      state: 'active',
      supervised: true,
      deviceName: 'Desk',
      logicalName: null,
    },
    settingsCommands: { actions: [{ action: 'device-name', available: true }] },
  }
  assert.deepEqual(logicalNameState({ detail }), {
    reported: 'Desk',
    logical: null,
    canSend: true,
  })
  const device = { name: 'Agent', logicalName: 'Workstation' }
  assert.deepEqual(logicalNameState({ device, detail }), {
    reported: 'Agent',
    logical: 'Workstation',
    canSend: false,
  })
  assert.equal(logicalNameState({ device }).canSend, false)
  assert.equal(
    logicalNameState({ detail: { ...detail, settingsCommands: null } }).canSend,
    false,
  )
  assert.equal(
    logicalNameState({
      detail: {
        ...detail,
        enrolment: { ...detail.enrolment, state: 'retired' },
      },
    }).canSend,
    false,
  )
  assert.equal(
    logicalNameState({
      detail: {
        ...detail,
        enrolment: { ...detail.enrolment, supervised: null },
        settingsCommands: {
          actions: [{ action: 'device-name', available: false }],
        },
      },
    }).canSend,
    false,
  )
})

test('release is unavailable for a retired or checked-out enrolment and says why', () => {
  for (const state of ['active', 'disabled'])
    assert.deepEqual(
      lifecycle.enrolmentLifecycleAvailability('release', state),
      {
        available: true,
        reason: null,
      },
    )
  const retired = lifecycle.enrolmentLifecycleAvailability('release', 'retired')
  assert.equal(retired.available, false)
  assert.match(retired.reason, /^Already retired\./)
  const checkedOut = lifecycle.enrolmentLifecycleAvailability(
    'release',
    'checked-out',
  )
  assert.equal(checkedOut.available, false)
  assert.match(checkedOut.reason, /^Already checked out\./)
})

test('retirement is unavailable only once retired; a checked-out channel can still be retired', () => {
  for (const state of ['active', 'disabled', 'checked-out'])
    assert.equal(
      lifecycle.enrolmentLifecycleAvailability('retire', state).available,
      true,
      state,
    )
  const retired = lifecycle.enrolmentLifecycleAvailability('retire', 'retired')
  assert.equal(retired.available, false)
  assert.match(retired.reason, /^Already retired\./)
})

test('refusals are plain words for each status and name the reasons behind the opaque conflict', () => {
  for (const action of ['release', 'retire']) {
    assert.match(
      refusal(action, 401),
      /session is no longer active.*Sign in again/,
    )
    // Release and retirement are routine since owner decision P4 (#1550):
    // the refusal names the current Owner session, not a fresh one.
    assert.match(
      refusal(action, 403),
      /^Not authorised\..*Owner or Admin role.*current session/,
    )
    assert.doesNotMatch(refusal(action, 403), /fresh/)
    assert.match(refusal(action, 400), /rejected as invalid/)
    assert.match(refusal(action, 503), /Retrying sends the same request/)
    assert.match(refusal(action, 409), /already be retired/)
    assert.match(refusal(action, 409), /changed since this page loaded/)
    assert.doesNotMatch(refusal(action, 409), /HTTP|409|invalid-state/)
  }
  assert.match(refusal('release', 409), /already be checked out/)
  assert.match(refusal('release', 409), /Automated Device Enrolment \(ADE\)/)
  assert.doesNotMatch(refusal('retire', 409), /ADE/)
  // Transport and parse failures are not an authorisation answer.
  for (const error of [
    new OwnerApiError(
      null,
      ConsoleAPIError.fromTransportFailure(new Error('x')),
    ),
    ConsoleAPIError.invalidResponse(),
    new Error('boom'),
  ])
    assert.doesNotMatch(
      lifecycle.enrolmentLifecycleRefusal('release', error),
      /Not authorised|Sign in again/,
    )
})

test('an answer that does not settle the outcome says it is unknown and how to check it', () => {
  const unsettled = [
    new Error('boom'),
    new OwnerApiError(
      null,
      ConsoleAPIError.fromTransportFailure(new Error('x')),
    ),
    ConsoleAPIError.invalidResponse(),
    new OwnerApiError(503, ConsoleAPIError.fromHTTPStatus(503)),
  ]
  for (const error of unsettled)
    for (const [action, name] of [
      ['release', 'release'],
      ['retire', 'retirement'],
    ]) {
      const message = lifecycle.enrolmentLifecycleRefusal(action, error)
      assert.match(message, new RegExp(`outcome of the ${name} is unknown`))
      assert.match(message, /may or may not have been applied/)
      assert.match(message, /Use Refresh enrolment to check/)
      assert.match(message, /same request, which the server applies only once/)
      assert.doesNotMatch(message, /not completed/)
    }
  // A definite refusal never claims the outcome is unknown.
  for (const status of [400, 401, 403, 409])
    assert.doesNotMatch(refusal('release', status), /unknown/)
})

test('a user channel is not offered as a reason the page cannot show, and ADE is not released here', () => {
  assert.doesNotMatch(refusal('retire', 409), /user channel/)
  assert.doesNotMatch(refusal('release', 409), /released through ADE/)
  assert.match(
    refusal('release', 409),
    /not released here.*re-enrols through ADE/,
  )
})

test('a checked-out enrolment is not said to be released when the device may have checked out itself', () => {
  const { reason } = lifecycle.enrolmentLifecycleAvailability(
    'release',
    'checked-out',
  )
  assert.doesNotMatch(reason, /already released/i)
  assert.match(reason, /checked out by itself or through an earlier release/)
  assert.match(reason, /nothing to release/)
})

test('success messages count what the receipt says changed', () => {
  assert.match(
    lifecycle.enrolmentReleaseSuccess({ receipt: { enrolmentCount: 1 } }),
    /^Channel released\. 1 enrolment was checked out and disabled\./,
  )
  assert.match(
    lifecycle.enrolmentReleaseSuccess({ receipt: { enrolmentCount: 3 } }),
    /3 enrolments were checked out and disabled/,
  )
  assert.match(
    lifecycle.enrolmentRetirementSuccess({
      receipt: { enrolmentIds: ['a'], parkedCommandCount: 1 },
    }),
    /Old identities for 1 enrolment on this channel are permanently denied\. 1 pending command was parked/,
  )
  assert.match(
    lifecycle.enrolmentRetirementSuccess({
      receipt: { enrolmentIds: ['a', 'b'], parkedCommandCount: 0 },
    }),
    /Old identities for 2 enrolments on this channel are permanently denied\. 0 pending commands were parked/,
  )
})

function render({
  capabilities,
  role = 'owner',
  ownerAuthority = true,
  state = 'active',
  busy = false,
  notice = '',
  removeManagement,
}) {
  const unexpected = () => {
    throw new Error('Rendering must not call the lifecycle API')
  }
  return renderToStaticMarkup(
    createElement(
      CapabilityProvider,
      {
        role,
        ownerAuthority,
        sessionIdentity: {},
        capabilities,
      },
      createElement(EnrolmentLifecycleActions, {
        enrolmentId,
        deviceName: 'iPhone',
        state,
        removeManagement,
        api: {
          requestMDMRemoveManagement: unexpected,
          releaseMDMEnrolmentChannel: unexpected,
          retireMDMEnrolment: unexpected,
        },
        busy,
        setBusy: unexpected,
        notice,
        onCompleted: unexpected,
        onRefused: unexpected,
      }),
    ),
  )
}

test('the actions render for identity management and are enabled for an active enrolment', () => {
  const markup = render({ capabilities: ['fleet.read', 'identity.manage'] })
  assert.match(markup, /Re-enrolment and retirement/)
  assert.match(markup, />Release for re-enrolment<\/button>/)
  assert.match(markup, />Retire<\/button>/)
  assert.doesNotMatch(markup, /\sdisabled=""|\sdata-disabled=""/)
  // Opening the page confirms nothing and sends nothing.
  assert.doesNotMatch(markup, /role="dialog"/)
})

test('a session without identity management is offered neither action', () => {
  const markup = render({ capabilities: ['fleet.read', 'operations.create'] })
  assert.equal(markup, '')
})

test('remove management is available to an Admin, with a distinct Owner release fallback', () => {
  const active = {
    status: 'not-requested',
    observedAt: null,
    reason: null,
    releaseUsable: true,
  }
  const admin = render({
    role: 'admin',
    ownerAuthority: false,
    capabilities: ['device.destructive'],
    removeManagement: active,
  })
  assert.match(admin, />Remove management<\/button>/)
  assert.doesNotMatch(
    admin,
    /<button[^>]*\sdisabled=""|>Retire<\/button>|>Release for re-enrolment<\/button>/,
  )
  const pending = {
    ...active,
    status: 'queued',
    reason: 'A removal request is already waiting for the device.',
    observedAt: '2026-12-07T00:00:00Z',
  }
  const owner = render({
    capabilities: ['identity.manage', 'device.destructive'],
    removeManagement: pending,
  })
  assert.equal(owner.match(/<button[^>]*\sdisabled=""/g)?.length, 1)
  assert.match(owner, />Release for re-enrolment<\/button>/)
  assert.match(owner, /pending until the device checks in/)
  const checkout = render({
    capabilities: ['device.destructive'],
    state: 'checked-out',
    removeManagement: {
      ...pending,
      status: 'checked-out',
      releaseUsable: false,
    },
  })
  assert.match(checkout, /Device check-out confirmed/)
  assert.doesNotMatch(checkout, /pending until the device checks in/)
  const blocked = render({
    capabilities: ['device.destructive'],
    removeManagement: {
      ...active,
      releaseUsable: false,
      reason: 'This profile is marked non-removable.',
    },
  })
  assert.equal(blocked.match(/<button[^>]*\sdisabled=""/g)?.length, 1)
  assert.match(blocked, /marked non-removable/)
  const adeOwner = render({
    capabilities: ['identity.manage', 'device.destructive'],
    removeManagement: { ...pending, releaseUsable: false },
  })
  assert.equal(adeOwner.match(/<button[^>]*\sdisabled=""/g)?.length, 2)
  assert.match(adeOwner, /cannot be released here/)
})

test('a retired enrolment disables both actions with the reason beside them', () => {
  const markup = render({
    capabilities: ['identity.manage'],
    state: 'retired',
  })
  assert.equal(markup.match(/<button[^>]*\sdisabled=""/g)?.length, 2)
  assert.match(markup, /Already retired\. This record cannot be released/)
  assert.match(markup, /Its old identities are permanently denied/)
  assert.match(
    markup,
    /the device can return with a freshly issued enrolment profile/,
  )
})

test('a checked-out enrolment disables only the release', () => {
  const markup = render({
    capabilities: ['identity.manage'],
    state: 'checked-out',
  })
  assert.equal(markup.match(/<button[^>]*\sdisabled=""/g)?.length, 1)
  assert.match(markup, /Already checked out\./)
  assert.doesNotMatch(markup, /Already retired/)
})

test('an in-flight request disables both actions without giving a reason', () => {
  const markup = render({ capabilities: ['identity.manage'], busy: true })
  assert.equal(markup.match(/<button[^>]*\sdisabled=""/g)?.length, 2)
  assert.doesNotMatch(markup, /Already/)
})

test('the last result is announced in the status region', () => {
  const markup = render({
    capabilities: ['identity.manage'],
    notice: 'Channel released. 1 enrolment was checked out and disabled.',
  })
  assert.match(
    markup,
    /<p role="status" tabindex="-1">Channel released\. 1 enrolment was checked out and disabled\.<\/p>/,
  )
})

test('an inactivity threshold is whole days: zero is off, otherwise inside the server bounds', () => {
  for (const [text, want] of [
    ['0', 0],
    [' 30 ', 30],
    ['7', 7],
    ['365', 365],
    ['6', null],
    ['366', null],
    ['', null],
    ['-1', null],
    ['1.5', null],
    ['1e2', null],
    ['30 days', null],
    ['9999999999', null],
  ])
    assert.equal(
      inactive.parseThreshold(text, 7, 365),
      want,
      JSON.stringify(text),
    )
})

test('retirement outcomes and the summary name every skip reason in plain words', () => {
  const id = '22222222-2222-4222-8222-222222222222'
  assert.equal(
    inactive.inactiveOutcomeText({ enrolmentId: id, outcome: 'retired' }),
    'Retired',
  )
  for (const reason of [
    'checked-in-since',
    'excluded',
    'membership-unproven',
    'already-retired',
    'ineligible',
    'threshold-off',
    'retirement-refused',
  ])
    assert.match(
      inactive.inactiveOutcomeText({
        enrolmentId: id,
        outcome: 'skipped',
        reason,
      }),
      /^Skipped: [A-Z]/,
      reason,
    )
  assert.equal(
    inactive.inactiveOutcomeText({
      enrolmentId: id,
      outcome: 'skipped',
      reason: 'new-reason',
    }),
    'Skipped',
  )
  assert.equal(
    inactive.inactiveResultSummary({
      outcomes: [
        { enrolmentId: id, outcome: 'retired' },
        { enrolmentId: id, outcome: 'skipped', reason: 'excluded' },
        { enrolmentId: id, outcome: 'not-attempted', reason: 'unavailable' },
      ],
      halted: 'unavailable',
    }),
    '1 retired, 2 not retired. The rest were not attempted: unavailable.',
  )
})

test('inactive retirement refusals never claim an unknown outcome did not happen', () => {
  const failure = (action, status) =>
    inactive.inactiveRetirementRefusal(
      action,
      new OwnerApiError(status, ConsoleAPIError.fromHTTPStatus(status)),
    )
  // Inactive retirement is routine since owner decision P4 (#1550).
  assert.match(
    failure('retire', 403),
    /^Not authorised\..*Owner or Admin role.*current session/,
  )
  assert.doesNotMatch(failure('retire', 403), /passkey/)
  assert.doesNotMatch(failure('retire', 403), /fresh/)
  assert.match(failure('save', 401), /no longer active/)
  assert.match(failure('save', 409), /changed since this page loaded/)
  assert.match(failure('retire', 400), /rejected as invalid/)
  for (const status of [500, 503, null]) {
    const text = failure('retire', status)
    assert.match(text, /outcome is unknown/)
    assert.doesNotMatch(text, /not completed/)
  }
  assert.match(
    inactive.inactiveRetirementRefusal('retire', new Error('network')),
    /outcome is unknown/,
  )
  assert.match(
    inactive.inactiveRetirementRefusal('review', new Error('network')),
    /could not be read/,
  )
})

function renderInactive(capabilities) {
  const unexpected = () => {
    throw new Error('Rendering must not call the inactive retirement API')
  }
  return renderToStaticMarkup(
    createElement(
      CapabilityProvider,
      {
        role: 'owner',
        ownerAuthority: true,
        sessionIdentity: {},
        capabilities,
      },
      createElement(InactiveRetirementSection, {
        api: {
          getMDMInactiveRetirementSettings: unexpected,
          updateMDMInactiveRetirementSettings: unexpected,
          getMDMInactiveRetirementCandidates: unexpected,
          retireMDMInactiveEnrolments: unexpected,
        },
      }),
    ),
  )
}

test('the inactive retirement section is offered only with identity management and sends nothing on render', () => {
  assert.equal(renderInactive(['fleet.read', 'operations.create']), '')
  const markup = renderInactive(['fleet.read', 'identity.manage'])
  assert.match(markup, /<h2>Retire inactive enrolments<\/h2>/)
  assert.doesNotMatch(markup, /role="dialog"/)
  assert.doesNotMatch(markup, /Retire selected/)
})

const groupA = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
const groupB = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
const groupC = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc'
const groupD = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd'

function savedGroup(id, kind = 'static') {
  return {
    ownership: null,
    id,
    name: `group ${id.slice(0, 1)}`,
    description: null,
    currentRevision: 1,
    kind,
    memberCount: 0,
    endpointCount: 0,
    createdAt: '2026-10-30T08:00:00Z',
    updatedAt: '2026-10-30T08:00:00Z',
  }
}

test('exclusion choices use just the list pages and offer only static summaries', async () => {
  const pages = new Map([
    [
      undefined,
      {
        items: [savedGroup(groupA), savedGroup(groupB, 'dynamic')],
        nextCursor: 'next',
      },
    ],
    [
      'next',
      {
        items: [savedGroup(groupC), savedGroup(groupD, 'dynamic')],
        nextCursor: null,
      },
    ],
  ])
  const calls = []
  const choices = await exclusions.loadStaticGroups({
    list: async (query) => {
      calls.push(['list', query?.cursor])
      return pages.get(query?.cursor)
    },
    readRule: async (id) => {
      calls.push(['rule', id])
      throw ConsoleAPIError.fromHTTPStatus(404)
    },
  })
  assert.deepEqual(calls, [
    ['list', undefined],
    ['list', 'next'],
  ])
  assert.deepEqual(choices.groups, [savedGroup(groupA), savedGroup(groupC)])
  assert.equal(choices.complete, true)
})

test('exclusion choices fail when the first page cannot be read and are partial when a later one cannot', async () => {
  await assert.rejects(
    exclusions.loadStaticGroups({
      list: async () => {
        throw ConsoleAPIError.fromHTTPStatus(503)
      },
    }),
  )
  let calls = 0
  const partial = await exclusions.loadStaticGroups({
    list: async () => {
      if (calls++ > 0) throw ConsoleAPIError.fromHTTPStatus(503)
      return { items: [savedGroup(groupA)], nextCursor: 'next' }
    },
  })
  assert.deepEqual(
    partial.groups.map((group) => group.id),
    [groupA],
  )
  assert.equal(partial.complete, false)
})

test('exclusion choices stop paging at the bound instead of following cursors for ever', async () => {
  let pages = 0
  const bounded = await exclusions.loadStaticGroups({
    list: async () => {
      pages++
      return { items: [], nextCursor: `cursor-${pages}` }
    },
  })
  assert.equal(pages, exclusions.maximumGroupPages)
  assert.equal(bounded.complete, false)
})

test('group selections compare as sets and a save is offered only for a real change', () => {
  assert.equal(
    exclusions.sameGroupSet([groupA, groupB], [groupB, groupA]),
    true,
  )
  assert.equal(exclusions.sameGroupSet([], []), true)
  assert.equal(exclusions.sameGroupSet([groupA], [groupB]), false)
  assert.equal(exclusions.sameGroupSet([groupA], [groupA, groupB]), false)
})

// BMC-0445: Recovery Lock custody. The password never appears in a status
// render, and every control is offered only as the status proves it can work.
const lockCredential = (overrides = {}) => ({
  credentialId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
  operation: 'set',
  state: 'current',
  generationCurrent: true,
  revealable: true,
  requestedAt: '2026-10-20T10:00:00Z',
  resolvedAt: '2026-10-20T10:05:00Z',
  ...overrides,
})
const lockStatus = (overrides = {}) => ({
  enrolmentId,
  support: 'supported',
  reason: null,
  enabled: null,
  observedAt: null,
  readiness: { credential: 'none', ready: false },
  credentials: [],
  ...overrides,
})
const noop = () => {
  throw new Error('Rendering must not call a handler')
}
function renderLock(status, { owner = true, busy = false } = {}) {
  return renderToStaticMarkup(
    createElement(RecoveryLockView, {
      status,
      owner,
      busy,
      onChange: noop,
      onReveal: noop,
      onRefresh: noop,
    }),
  )
}
const enabledButtons = (markup, name) =>
  [...markup.matchAll(/<button([^>]*)>([^]*?)<\/button>/g)].filter(
    ([, attributes, label]) =>
      label.includes(name) && !/\sdisabled(=|\s|>)/.test(attributes),
  ).length

test('an empty Mac offers a set and never a rotation, a clear, a reveal or an adoption', () => {
  const markup = renderLock(lockStatus())
  assert.match(markup, /No Recovery Lock password has been set for this Mac\./)
  assert.match(markup, /None held\. No Recovery Lock password is held/)
  assert.equal(enabledButtons(markup, 'Set Recovery Lock'), 1)
  assert.equal(enabledButtons(markup, 'Rotate Recovery Lock'), 0)
  assert.equal(enabledButtons(markup, 'Clear Recovery Lock'), 0)
  assert.match(markup, /No verified password from the Mac’s current enrolment/)
  assert.doesNotMatch(markup, /Reveal password|Adopt password|Verify password/)
})

test('a current password offers rotate, clear and reveal but not a second set', () => {
  const markup = renderLock(
    lockStatus({
      readiness: { credential: 'current', ready: true },
      credentials: [lockCredential()],
    }),
  )
  assert.match(markup, /Ready<\/span>/)
  assert.equal(enabledButtons(markup, 'Rotate Recovery Lock'), 1)
  assert.equal(enabledButtons(markup, 'Clear Recovery Lock'), 1)
  assert.equal(enabledButtons(markup, 'Set Recovery Lock'), 0)
  assert.match(markup, /Rotate it instead/)
  assert.equal(enabledButtons(markup, 'Reveal password'), 1)
  assert.match(
    markup,
    /Reveal password<span class="sr-only"> for version aaaaaaaa/,
  )
})

test('a retiring password is named retiring, stays revealable and says when it stops', () => {
  const markup = renderLock(
    lockStatus({
      enabled: true,
      observedAt: '2026-10-21T09:00:00Z',
      credentials: [
        lockCredential({
          operation: 'clear',
          state: 'cleared',
          revealable: false,
          credentialId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
        }),
        lockCredential({ state: 'retiring' }),
      ],
    }),
  )
  assert.match(markup, />Retiring<\/span>/)
  assert.match(markup, /stays revealable until the Mac reports the lock off/)
  assert.match(markup, />Cleared<\/span>/)
  // Only the retiring version holds a password to show.
  assert.equal(enabledButtons(markup, 'Reveal password'), 1)
  assert.match(markup, /Recovery Lock is on\. Observed/)
})

test('an uncertain version offers a verification, and a clear never does', () => {
  const uncertain = renderLock(
    lockStatus({
      readiness: { credential: 'uncertain', ready: false },
      credentials: [lockCredential({ state: 'uncertain' })],
    }),
  )
  assert.match(uncertain, />Uncertain<\/span>/)
  assert.match(uncertain, /may hold either this password or the earlier one/)
  assert.equal(enabledButtons(uncertain, 'Verify password'), 1)
  const clear = renderLock(
    lockStatus({
      credentials: [
        lockCredential({
          operation: 'clear',
          state: 'uncertain',
          revealable: false,
        }),
      ],
    }),
  )
  assert.equal(enabledButtons(clear, 'Verify password'), 0)
  assert.doesNotMatch(clear, /Verify password/)
})

test('a stale version is marked stale and adoption is offered only when the Mac reports its lock set', () => {
  const stale = (enabled) =>
    renderLock(
      lockStatus({
        enabled,
        observedAt: enabled === null ? null : '2026-10-21T09:00:00Z',
        readiness: { credential: 'stale', ready: false },
        credentials: [lockCredential({ generationCurrent: false })],
      }),
    )
  const reported = stale(true)
  assert.match(reported, /Stale<\/span>/)
  assert.match(reported, /Stale\. From an earlier enrolment or authentication/)
  assert.equal(enabledButtons(reported, 'Adopt password'), 1)
  for (const enabled of [false, null]) {
    const unreported = stale(enabled)
    assert.equal(enabledButtons(unreported, 'Adopt password'), 0)
    assert.match(
      unreported,
      /report its Recovery Lock as set after it last enrolled/,
    )
  }
  // The stale password is still revealable; it is not a verification target.
  assert.equal(enabledButtons(reported, 'Reveal password'), 1)
  assert.doesNotMatch(reported, /Verify password/)
})

test('an open change disables every request and says why, and an unsupported Mac says what the server said', () => {
  const open = renderLock(
    lockStatus({
      readiness: { credential: 'pending', ready: false },
      credentials: [lockCredential({ state: 'pending', resolvedAt: null })],
    }),
  )
  for (const name of ['Set', 'Rotate', 'Clear'])
    assert.equal(enabledButtons(open, `${name} Recovery Lock`), 0)
  // A password still waiting on the Mac is revealable.
  assert.equal(enabledButtons(open, 'Reveal password'), 1)
  assert.match(open, /A change is already open for this Mac/)
  assert.match(open, /Not resolved/)
  const unsupported = renderLock(
    lockStatus({
      support: 'unsupported',
      reason: 'Intel Macs have no Recovery Lock.',
    }),
  )
  assert.match(
    unsupported,
    /Not supported\. Intel Macs have no Recovery Lock\./,
  )
  for (const name of ['Set', 'Rotate', 'Clear'])
    assert.equal(enabledButtons(unsupported, `${name} Recovery Lock`), 0)
})

test('only an Owner or Admin is offered a change or a reveal, and a status render never holds a password', () => {
  const status = lockStatus({
    enabled: true,
    observedAt: '2026-10-21T09:00:00Z',
    readiness: { credential: 'current', ready: true },
    credentials: [lockCredential()],
  })
  const other = renderLock(status, { owner: false })
  assert.match(
    other,
    /Changing or revealing the Recovery Lock is for Owners and Admins only/,
  )
  assert.doesNotMatch(
    other,
    /<button[^>]*>(Set|Rotate|Clear|Reveal|Verify|Adopt)/,
  )
  assert.match(other, /Refresh Recovery Lock state/)
  const busy = renderLock(status, { busy: true })
  for (const name of [
    'Rotate Recovery Lock',
    'Clear Recovery Lock',
    'Reveal password',
  ])
    assert.equal(enabledButtons(busy, name), 0)
  for (const markup of [other, busy, renderLock(status)])
    assert.doesNotMatch(markup, /password"|<code[^>]*data-testid/)
})

function renderSection(capabilities, role, ownerAuthority) {
  const unexpected = () => {
    throw new Error('Rendering must not call the Recovery Lock API')
  }
  return renderToStaticMarkup(
    createElement(
      CapabilityProvider,
      {
        role,
        ownerAuthority,
        sessionIdentity: {},
        capabilities,
      },
      createElement(RecoveryLockSection, {
        enrolmentId,
        deviceName: 'Mac',
        api: {
          getMDMRecoveryLock: unexpected,
          requestMDMRecoveryLockChange: unexpected,
          revealMDMRecoveryLockPassword: unexpected,
        },
      }),
    ),
  )
}

test('the section needs fleet.read, opens loading and opens no dialog', () => {
  assert.equal(renderSection(['operations.read'], 'operator', false), '')
  const markup = renderSection(['fleet.read'], 'owner', true)
  assert.match(markup, /<h2[^>]*>Recovery Lock<\/h2>/)
  assert.match(markup, /Loading Recovery Lock state/)
  assert.doesNotMatch(markup, /role="dialog"/)
})

test('a change refusal names its cause and sends the session refusals to sign-in', () => {
  const refuse = (operation, status) =>
    recoveryLockState.recoveryLockChangeRefusal(
      operation,
      new OwnerApiError(status, ConsoleAPIError.fromHTTPStatus(status)),
    )
  assert.equal(refuse('set', 403).session, true)
  assert.match(
    refuse('set', 403).message,
    /Only Owners and Admins can change the Recovery Lock.*Nothing was queued/,
  )
  assert.equal(refuse('rotate', 401).session, true)
  assert.match(refuse('rotate', 401).message, /no longer active/)
  for (const status of [400, 409]) {
    assert.equal(refuse('adopt', status).session, false)
    assert.match(
      refuse('adopt', status).message,
      /adoption.*Nothing was queued/,
    )
  }
  // An answer that does not settle the outcome never claims nothing was queued.
  for (const error of [
    new Error('boom'),
    ConsoleAPIError.invalidResponse(),
    new OwnerApiError(503, ConsoleAPIError.fromHTTPStatus(503)),
    new OwnerApiError(
      null,
      ConsoleAPIError.fromTransportFailure(new Error('x')),
    ),
  ]) {
    const unknown = recoveryLockState.recoveryLockChangeRefusal('clear', error)
    assert.equal(unknown.session, false)
    assert.match(unknown.message, /outcome of the clear is unknown/)
    assert.match(
      unknown.message,
      /same request, which the server applies only once/,
    )
    assert.doesNotMatch(unknown.message, /Nothing was queued/)
    const reveal = recoveryLockState.recoveryLockRevealRefusal(error)
    assert.match(
      reveal.message,
      /outcome is unknown\. The password was not shown/,
    )
    assert.doesNotMatch(reveal.message, /Nothing was revealed/)
  }
  assert.equal(
    recoveryLockState.recoveryLockRevealRefusal(
      new OwnerApiError(403, ConsoleAPIError.fromHTTPStatus(403)),
    ).session,
    true,
  )
})

test('only a marked OIDC refusal asks the Owner to confirm and retry', () => {
  const responses = [
    [
      (error) => recoveryLockState.recoveryLockChangeRefusal('set', error),
      'queued',
    ],
    [(error) => recoveryLockState.recoveryLockRevealRefusal(error), 'revealed'],
  ]
  for (const [refuse, outcome] of responses) {
    const marked = refuse(
      new OwnerApiError(
        403,
        ConsoleAPIError.fromHTTPStatus(403, { code: 'step-up-required' }),
      ),
    )
    assert.equal(marked.session, false, 'keep the original dialog for retry')
    assert.match(marked.message, /confirm with your identity provider/u)
    const forbidden = refuse(
      new OwnerApiError(403, ConsoleAPIError.fromHTTPStatus(403)),
    )
    assert.equal(forbidden.session, true)
    assert.match(forbidden.message, /Not authorised/u)
    assert.doesNotMatch(forbidden.message, /confirm|passkey/iu)
    const expired = refuse(
      new OwnerApiError(401, ConsoleAPIError.fromHTTPStatus(401)),
    )
    assert.equal(expired.session, true)
    assert.match(expired.message, /no longer active.*organisation account/u)
    assert.doesNotMatch(expired.message, /passkey/iu)
    for (const refusal of [marked, forbidden, expired]) {
      assert.equal(refusal.refreshes, false)
      assert.ok(refusal.message.includes(`Nothing was ${outcome}.`))
    }
  }
})

test('a verification is offered only for a supported Mac, as the server requires', () => {
  const uncertain = (support) =>
    lockStatus({
      support,
      reason: support === 'supported' ? null : 'Not available for this Mac.',
      readiness: { credential: 'uncertain', ready: false },
      credentials: [lockCredential({ state: 'uncertain' })],
    })
  assert.equal(
    enabledButtons(renderLock(uncertain('supported')), 'Verify password'),
    1,
  )
  for (const support of ['unsupported', 'not-applicable', 'unknown']) {
    const markup = renderLock(uncertain(support))
    assert.equal(enabledButtons(markup, 'Verify password'), 0)
    assert.match(markup, /Unavailable\. .*Not available for this Mac\./)
    const availability = recoveryLockState.recoveryLockVersionAvailability(
      'verify',
      lockCredential({ state: 'uncertain' }),
      uncertain(support),
    )
    assert.equal(availability.available, false)
  }
})

test('a long version history never hides the current version; only a contradicted list is unknown', () => {
  const superseded = (count) =>
    Array.from({ length: count }, (_, index) =>
      lockCredential({
        credentialId: `00000000-0000-4000-8000-${String(index).padStart(12, '0')}`,
        state: 'superseded',
        revealable: false,
      }),
    )
  const disabled = (markup) => {
    for (const name of ['Set', 'Rotate', 'Clear'])
      assert.equal(enabledButtons(markup, `${name} Recovery Lock`), 0, name)
  }
  // The server lists every version the Mac may hold, whatever the history
  // length, so a long list with no current version proves none is held.
  for (const count of [20, 21, 276]) {
    const long = renderLock(lockStatus({ credentials: superseded(count) }))
    assert.equal(enabledButtons(long, 'Set Recovery Lock'), 1, String(count))
    assert.equal(enabledButtons(long, 'Rotate Recovery Lock'), 0)
    assert.doesNotMatch(long, /cannot be told from this status/)
  }
  // Readiness names a current version the list does not show.
  const hidden = renderLock(
    lockStatus({
      readiness: { credential: 'current', ready: true },
      credentials: superseded(3),
    }),
  )
  disabled(hidden)
  assert.match(hidden, /cannot be told from this status/)
  // A short list with no current version proves the same.
  const complete = renderLock(lockStatus({ credentials: superseded(19) }))
  assert.equal(enabledButtons(complete, 'Set Recovery Lock'), 1)
  assert.equal(enabledButtons(complete, 'Rotate Recovery Lock'), 0)
  assert.match(
    complete,
    /No verified password from the Mac’s current enrolment/,
  )
  // A current version found in a full list is still found.
  const found = renderLock(
    lockStatus({
      readiness: { credential: 'current', ready: true },
      credentials: [lockCredential(), ...superseded(19)],
    }),
  )
  assert.equal(enabledButtons(found, 'Rotate Recovery Lock'), 1)
  assert.equal(enabledButtons(found, 'Clear Recovery Lock'), 1)
  assert.equal(enabledButtons(found, 'Set Recovery Lock'), 0)
  // A long history does not hold an adoption back either.
  const stale = lockStatus({
    enabled: true,
    observedAt: '2026-10-21T09:00:00Z',
    credentials: [
      lockCredential({ generationCurrent: false }),
      ...superseded(19),
    ],
  })
  assert.equal(enabledButtons(renderLock(stale), 'Adopt password'), 1)
  assert.equal(recoveryLockState.currentVersion(stale).kind, 'none')
})

test('the status parser accepts a held version plus twenty history rows and refuses one past the server bound', async () => {
  const { createOwnerApiClient } =
    await server.ssrLoadModule('/src/admin-api.ts')
  const credential = (index, state) => ({
    credentialId: `00000000-0000-4000-8000-${String(index).padStart(12, '0')}`,
    operation: 'set',
    state,
    generationCurrent: true,
    revealable: state === 'current',
    requestedAt: '2026-10-21T09:00:00Z',
    resolvedAt: '2026-10-21T09:00:05Z',
  })
  const read = (credentials) =>
    createOwnerApiClient({
      cookies: () => '__Host-brewmdm-csrf=test-csrf-token',
      fetch: async () =>
        new Response(
          JSON.stringify({
            enrolmentId,
            support: 'supported',
            reason: null,
            enabled: true,
            observedAt: '2026-10-21T09:00:00Z',
            readiness: { credential: 'current', ready: true },
            credentials,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
    }).getMDMRecoveryLock(enrolmentId)
  const history = (count, from) =>
    Array.from({ length: count }, (_, index) =>
      credential(from + index, 'superseded'),
    )
  // The server lists the held password and then 20 history rows: 21.
  const held = await read([credential(1, 'current'), ...history(20, 2)])
  assert.equal(held.credentials.length, 21)
  assert.equal(held.credentials[0].state, 'current')
  // The server's own ceiling: 256 held versions and 20 history rows.
  assert.equal((await read(history(276, 1))).credentials.length, 276)
  // Past that ceiling is a malformed response.
  await assert.rejects(() => read(history(277, 1)))
})

test('the FileVault reveal parser accepts every state the server reveals in and no other', async () => {
  const { createOwnerApiClient } =
    await server.ssrLoadModule('/src/admin-api.ts')
  const deviceChannelId = 'synthetic-mac-channel'
  const reveal = (state) =>
    createOwnerApiClient({
      cookies: () => '__Host-brewmdm-csrf=test-csrf-token',
      fetch: async () =>
        new Response(
          JSON.stringify({
            deviceChannelId,
            recoveryKey: 'AAAA-BBBB-CCCC-DDDD-EEEE-FFFF',
            prkGeneration: 1,
            escrowedAt: '2026-10-21T09:00:00Z',
            state,
            previousRecoveryKey: null,
            previousGeneration: null,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
    }).revealFileVaultRecoveryKeyInWindow(deviceChannelId, 'device_recovery')
  // A queued or unanswered rotation keeps the current key revealable (#340).
  for (const state of ['stale', 'escrowed_verified', 'rotation_pending']) {
    const revealed = await reveal(state).catch((error) =>
      assert.fail(`${state} refused: ${error.message}`),
    )
    assert.equal(revealed.state, state)
  }
  // The server refuses a reveal once the Mac has answered a rotation.
  for (const state of [
    'rotation_awaiting_confirmation',
    'rotation_unknown_outcome',
  ])
    await assert.rejects(() => reveal(state))
})

test('the enrolment list accepts exactly the platform and family pairs the server derives', async () => {
  const { createOwnerApiClient, mdmPlatformFamilies } =
    await server.ssrLoadModule('/src/admin-api.ts')
  const read = (platform, modelFamily, link = {}) =>
    createOwnerApiClient({
      cookies: () => '__Host-brewmdm-csrf=test-csrf-token',
      fetch: async () =>
        new Response(
          JSON.stringify({
            enrolments: [
              {
                ...readDetailFixture.enrolment,
                platform,
                modelFamily,
                ...link,
              },
            ],
            nextCursor: null,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
    }).getMDMEnrolments()
  for (const [platform, families] of Object.entries(mdmPlatformFamilies))
    for (const modelFamily of families) {
      const page = await read(platform, modelFamily)
      assert.equal(page.enrolments[0].platform, platform)
      assert.equal(page.enrolments[0].modelFamily, modelFamily)
    }
  const suggestion = await read('macos', 'Mac', { correlation: 'high' })
  assert.equal(suggestion.enrolments[0].correlation, 'high')
  await assert.rejects(() => read('macos', 'Mac', { correlation: 'verified' }))
  assert.equal((await read(null, null)).enrolments[0].platform, null)
  for (const [platform, modelFamily] of [
    ['tvos', 'iPhone'],
    ['ios', 'Apple TV'],
    ['watchos', null],
    [null, 'Apple Watch'],
    ['visionos', 'Vision'],
    ['audioos', 'Apple TV'],
    ['toString', 'Mac'],
  ])
    await assert.rejects(() => read(platform, modelFamily))
})

test('only a refusal that says the state is stale asks for the refresh to be reported', () => {
  const refuse = (status) =>
    recoveryLockState.recoveryLockChangeRefusal(
      'set',
      new OwnerApiError(status, ConsoleAPIError.fromHTTPStatus(status)),
    )
  for (const status of [400, 409]) {
    assert.equal(refuse(status).refreshes, true)
    // The text never claims a refresh that has not happened.
    assert.doesNotMatch(refuse(status).message, /refreshed|Refreshing/)
  }
  for (const status of [401, 403, 503])
    assert.equal(refuse(status).refreshes, false)
  assert.equal(
    recoveryLockState.recoveryLockRevealRefusal(
      new OwnerApiError(409, ConsoleAPIError.fromHTTPStatus(409)),
    ).refreshes,
    true,
  )
  assert.equal(recoveryLockState.refreshingState, 'Refreshing the state.')
  assert.equal(
    recoveryLockState.refreshedState,
    'The state has been refreshed.',
  )
})

const localAdminStatus = (overrides = {}) => ({
  enrolmentId,
  account: {
    adminShortName: 'fleetadmin',
    adminFullName: 'Fleet Admin',
    adminHidden: true,
    primaryAccount: 'standard',
  },
  currentCredentialId: '22222222-2222-4222-8222-222222222222',
  rotationDueAt: '2026-12-01T00:00:00Z',
  rotationDue: false,
  rotationBlockedReason: null,
  credentials: [
    {
      credentialId: '22222222-2222-4222-8222-222222222222',
      operation: 'create',
      state: 'current',
      generationCurrent: true,
      revealable: true,
      requestedAt: '2026-11-01T00:00:00Z',
      resolvedAt: '2026-11-01T00:01:00Z',
    },
    {
      credentialId: '33333333-3333-4333-8333-333333333333',
      operation: 'rotate',
      state: 'failed',
      generationCurrent: true,
      revealable: false,
      requestedAt: '2026-11-02T00:00:00Z',
      resolvedAt: '2026-11-02T00:01:00Z',
    },
  ],
  ...overrides,
})
function renderLocalAdmin(status, canUsePasswords = true) {
  return renderToStaticMarkup(
    createElement(LocalAdminView, {
      status,
      canUsePasswords,
      busy: false,
      onRotate: noop,
      onReveal: noop,
      onRefresh: noop,
    }),
  )
}

test('the managed administrator shows its roles and keeps a refused rotation unrevealable', () => {
  const markup = renderLocalAdmin(localAdminStatus())
  assert.match(markup, /fleetadmin/)
  assert.match(markup, /hidden from the login window/)
  assert.match(markup, /Standard account/)
  assert.equal(enabledButtons(markup, 'Reveal password'), 1)
  assert.equal(enabledButtons(markup, 'Rotate password'), 1)
  assert.doesNotMatch(markup, /password<\/code>/)
  const viewer = renderLocalAdmin(localAdminStatus(), false)
  assert.equal(enabledButtons(viewer, 'Reveal password'), 0)
  assert.equal(enabledButtons(viewer, 'Rotate password'), 0)
  assert.match(viewer, /Only Owners and Admins/)
})

test('a missing automatic rotation confirmation leaves reveal and manual retry enabled', () => {
  const markup = renderLocalAdmin(
    localAdminStatus({ rotationBlockedReason: 'rotation-not-confirmed' }),
  )
  assert.equal(enabledButtons(markup, 'Reveal password'), 1)
  assert.equal(enabledButtons(markup, 'Rotate password'), 1)
  assert.match(markup, /role="status"/)
})

test('an unsupported existing-device rotation is visible and disabled', () => {
  const markup = renderLocalAdmin(
    localAdminStatus({
      account: null,
      currentCredentialId: null,
      rotationDueAt: null,
      credentials: [],
      rotationBlockedReason: 'no-managed-account',
    }),
  )
  assert.equal(enabledButtons(markup, 'Rotate password'), 0)
  assert.ok(markup.includes(localAdminRotationBlockText['no-managed-account']))
})

test('a managed administrator policy has no defaults and every combination is choosable', () => {
  const blank = {
    adminShortName: '',
    adminFullName: '',
    adminHidden: null,
    primaryAccount: '',
    rotationIntervalDays: '',
  }
  assert.notEqual(localAdminPage.draftProblem(blank), null)
  for (const primaryAccount of ['standard', 'administrator'])
    for (const adminHidden of [true, false])
      assert.equal(
        localAdminPage.draftProblem({
          ...blank,
          adminShortName: 'fleetadmin',
          primaryAccount,
          adminHidden,
          rotationIntervalDays: '30',
        }),
        null,
      )
  assert.notEqual(
    localAdminPage.draftProblem({
      ...blank,
      adminShortName: 'Admin',
      primaryAccount: 'standard',
      adminHidden: true,
      rotationIntervalDays: '30',
    }),
    null,
  )
  const notes = renderToStaticMarkup(
    createElement(localAdminPage.SecureTokenNotes),
  )
  assert.match(notes, /secure token/)
  assert.match(notes, /volume owner/)
  assert.match(notes, /automatic login/)
})

test('the policy page shows the late-release count only when it is positive, with no Mac named', () => {
  const show = (count) =>
    renderToStaticMarkup(
      createElement(localAdminPage.LateReleaseNotice, { count }),
    )
  assert.equal(show(0), '')
  assert.match(
    show(1),
    /1 enrolled Mac was released from Setup Assistant before this policy/,
  )
  const many = show(3)
  assert.match(many, /3 enrolled Macs were released/)
  assert.doesNotMatch(many, /href=|Enrolment /)
})

test("another Mac never shows the previous Mac's managed administrator status or dialogs", () => {
  const other = '99999999-9999-4999-8999-999999999999'
  const ready = { kind: 'ready', status: localAdminStatus() }
  assert.equal(visibleLoadState(enrolmentId, ready), ready)
  assert.deepEqual(visibleLoadState(other, ready), { kind: 'loading' })
  const failed = { kind: 'failed', enrolmentId }
  assert.equal(visibleLoadState(enrolmentId, failed), failed)
  assert.deepEqual(visibleLoadState(other, failed), { kind: 'loading' })
  const reveal = { enrolmentId, credential: localAdminStatus().credentials[0] }
  assert.equal(forEnrolment(enrolmentId, reveal), reveal)
  assert.equal(forEnrolment(other, reveal), null)
  assert.equal(forEnrolment(other, { enrolmentId }), null)
  assert.equal(forEnrolment(enrolmentId, null), null)
})

// Keep the section mounted across renders, using the same hook dispatcher
// seam as the fleet tests. Exercise its visible child controls.
function enrolmentSectionBoundary(
  Section,
  api,
  authority = {
    role: 'owner',
    ownerAuthority: true,
    administrativeAuthority: true,
    hasCapability: (capability) =>
      capability === 'fleet.read' ||
      capability === 'device-secrets.reveal' ||
      capability === 'governance.mutate',
  },
) {
  const slots = []
  const internals =
    React.__CLIENT_INTERNALS_DO_NOT_USE_OR_WARN_USERS_THEY_CANNOT_UPGRADE
  return (id) => {
    let cursor = 0
    const effects = []
    const previous = internals.H
    const memo = (dependencies, create) => {
      const index = cursor++
      const old = slots[index]
      if (
        dependencies !== undefined &&
        old?.dependencies !== undefined &&
        old.dependencies.length === dependencies.length &&
        old.dependencies.every((value, i) => Object.is(value, dependencies[i]))
      )
        return old.value
      const value = create(old?.value)
      slots[index] = { dependencies, value }
      return value
    }
    internals.H = {
      useContext: () => ({
        administrativeAuthority: authority.ownerAuthority,
        ...authority,
      }),
      useId: () => 'test-enrolment-section',
      useSyncExternalStore: (_subscribe, getSnapshot) => getSnapshot(),
      useRef: (value) => (slots[cursor++] ??= { current: value }),
      useState(initial) {
        const index = cursor++
        if (!(index in slots)) slots[index] = initial
        return [slots[index], (value) => (slots[index] = value)]
      },
      useCallback: (callback, deps) => memo(deps, () => callback),
      useEffect(effect, deps) {
        memo(deps, (previousCleanup) => {
          const slot = { cleanup: undefined }
          effects.push(() => {
            previousCleanup?.cleanup?.()
            slot.cleanup = effect()
          })
          return slot
        })
      },
    }
    let output
    try {
      output = Section({
        enrolmentId: id,
        deviceName: 'Test Mac',
        api,
      })
    } finally {
      internals.H = previous
    }
    for (const effect of effects) effect()
    const nodes = (node) =>
      typeof node !== 'object' || node === null
        ? []
        : [node, ...Children.toArray(node.props.children).flatMap(nodes)]
    return nodes(output)
  }
}

function queuedNotice(tree) {
  const notice = tree.find((node) => node.props.failed === false)
  return notice === undefined
    ? ''
    : renderToStaticMarkup(createElement(MemoryRouter, null, notice))
}

const queuedCommandHref = `/devices/enrolments/${enrolmentId}?tab=activity&amp;command=${queuedCommandUuid}`

test('remove management links only a validated queue receipt to its command row', async () => {
  const { createOwnerApiClient } =
    await server.ssrLoadModule('/src/admin-api.ts')
  let commandUuid = 'invalid-command-id'
  const writes = []
  const api = createOwnerApiClient({
    cookies: () => '__Host-brewmdm-csrf=test-csrf-token',
    fetch: async (url, init) => {
      writes.push({
        url,
        method: init.method,
        body: JSON.parse(init.body),
        key: init.headers.get('Idempotency-Key'),
      })
      return Response.json(
        {
          enrolmentId,
          commandUuid,
          state: 'queued',
          requestedAt: '2026-10-20T10:00:00Z',
          command: 'RemoveManagement',
        },
        { status: 202 },
      )
    },
  })
  let notice = ''
  const render = enrolmentSectionBoundary(
    (props) =>
      EnrolmentLifecycleActions({
        ...props,
        state: 'active',
        busy: false,
        setBusy: () => {},
        notice,
        removeManagement: {
          status: 'not-requested',
          observedAt: null,
          reason: null,
          releaseUsable: true,
        },
        onCompleted: (_id, result) => {
          notice = result
        },
        onRefused: () => {
          notice = ''
        },
      }),
    api,
  )
  render(enrolmentId)
    .find((node) => node.props.children === 'Remove management')
    .props.onClick()
  assert.deepEqual(writes, [])
  const confirm = () =>
    render(enrolmentId)
      .find(
        (node) => node.props.open && node.props.actionLabel === 'Queue removal',
      )
      .props.onConfirm()
  confirm()
  await setImmediate()
  assert.equal(notice, '')
  commandUuid = queuedCommandUuid
  confirm()
  await setImmediate()
  assert.equal(writes.length, 2)
  const key = writes[0].key
  assert.ok(key)
  const expected = {
    url: `/api/v1/mdm/enrolments/${enrolmentId}/remote-operations`,
    method: 'POST',
    body: { command: 'RemoveManagement' },
    key,
  }
  assert.deepEqual(writes, [expected, expected])
  const result = render(enrolmentId).find(
    (node) => node.props.role === 'status',
  )
  const markup = renderToStaticMarkup(createElement(MemoryRouter, null, result))
  assert.ok(markup.includes(`href="${queuedCommandHref}"`))
})

test('the Retire and Release dialogs name Remove management as the preferred route', () => {
  const unexpected = () => {
    throw new Error('Opening a dialog must not call the lifecycle API')
  }
  const render = enrolmentSectionBoundary(
    (props) =>
      EnrolmentLifecycleActions({
        ...props,
        state: 'active',
        busy: false,
        setBusy: unexpected,
        notice: '',
        removeManagement: {
          status: 'not-requested',
          observedAt: null,
          reason: null,
          releaseUsable: true,
        },
        onCompleted: unexpected,
        onRefused: unexpected,
      }),
    {
      requestMDMRemoveManagement: unexpected,
      releaseMDMEnrolmentChannel: unexpected,
      retireMDMEnrolment: unexpected,
    },
    {
      role: 'owner',
      ownerAuthority: true,
      hasCapability: (capability) => capability === 'identity.manage',
    },
  )
  const openDialog = (trigger) => {
    render(enrolmentId)
      .find((node) => node.props.children === trigger)
      .props.onClick()
    const dialog = render(enrolmentId).find((node) => node.props.open === true)
    assert.ok(dialog, `${trigger} opens a dialog`)
    return dialog.props
  }
  // The preferred route is reachable from the same panel as both dialogs.
  assert.ok(
    render(enrolmentId).some(
      (node) => node.props.children === 'Remove management',
    ),
  )
  const release = openDialog('Release for re-enrolment')
  assert.equal(release.actionLabel, 'Release channel')
  assert.match(
    release.impact.description,
    /use Remove management instead to remove its installed enrolment profile/,
  )
  const retire = openDialog('Retire')
  assert.equal(retire.actionLabel, 'Retire enrolment')
  assert.match(
    retire.impact.description,
    /Use Remove management instead to remove the installed enrolment profile first/,
  )
})

test('server reveal confirms in place and replays only the same reason', async () => {
  const { createOwnerApiClient } =
    await server.ssrLoadModule('/src/admin-api.ts')
  const { createStepUpFetch } = await server.ssrLoadModule(
    '/src/lib/step-up.ts',
  )
  const origin = 'https://console.example.test'
  const requests = []
  let confirmations = 0
  let signedOut = false
  const stepped = createStepUpFetch(
    async (request) => {
      requests.push([
        request.url,
        request.method,
        request.headers.get('X-CSRF-Token'),
        await request.json(),
      ])
      if (requests.length === 1)
        return Response.json({ error: 'step-up-required' }, { status: 403 })
      return Response.json({
        enrolmentId,
        bypassCode: 'synthetic',
        escrowedAt: '2026-10-20T10:00:00Z',
        escrowCurrent: true,
      })
    },
    async () => {
      confirmations++
      return true
    },
    origin,
  )
  const api = createOwnerApiClient({
    cookies: () => '__Host-brewmdm-csrf=fixture',
    onUnauthenticated: () => {
      signedOut = true
    },
    fetch: (url, init) => stepped(new URL(url, origin), init),
  })
  const result = await api.revealActivationLockBypassCodeInWindow(
    enrolmentId,
    'device_recovery',
    'server',
  )
  assert.equal(result.escrowCurrent, true)
  const expected = [
    origin +
      '/api/v1/mdm/enrolments/' +
      enrolmentId +
      '/activation-lock/server-bypass-code/reveal',
    'POST',
    'fixture',
    { reasonCode: 'device_recovery' },
  ]
  assert.deepEqual(requests, [expected, expected])
  assert.equal(confirmations, 1)
  assert.equal(signedOut, false)
})

test('Activation Lock keeps the server retry and reveal separate from the device code', async () => {
  const { createOwnerApiClient } =
    await server.ssrLoadModule('/src/admin-api.ts')
  const { ActivationLockSection } = await server.ssrLoadModule(
    '/src/features/mdm-enrolments/activation-lock.tsx',
  )
  const confirmationId = '33333333-3333-4333-8333-333333333333'
  const state = {
    enrolmentId,
    custody: 'not-watched',
    platform: null,
    windowStartedAt: null,
    windowEndsAt: null,
    lastRequestedAt: null,
    missedAt: null,
    escrowedAt: null,
    escrowCurrent: false,
    activationLockEnabled: null,
    activationLockObservedAt: null,
    macObservation: null,
    serverEligible: true,
    serverCode: { confirmationId, outcome: 'unknown', escrowCurrent: true },
  }
  const calls = []
  const api = createOwnerApiClient({
    cookies: () => '__Host-brewmdm-csrf=test-csrf-token',
    fetch: async (url, init) => {
      if (init.method === 'GET') return Response.json(state)
      calls.push([url, JSON.parse(init.body)])
      return Response.json(
        url.endsWith('/reveal')
          ? {
              enrolmentId,
              bypassCode: 'synthetic',
              escrowedAt: '2026-10-20T10:00:00Z',
              escrowCurrent: true,
            }
          : 'enabled',
      )
    },
  })
  const view = await api.getMDMActivationLock(enrolmentId)
  assert.deepEqual(view.serverCode, state.serverCode)
  const section = enrolmentSectionBoundary(ActivationLockSection, api)
  section(enrolmentId)
  await setImmediate()
  const summary = section(enrolmentId).find(
    (node) => node.props.status?.serverCode,
  )
  const render = enrolmentSectionBoundary(
    () => summary.type(summary.props),
    api,
  )
  const nodes = render(enrolmentId)
  nodes
    .find((node) => node.props.children === 'Reveal server bypass code')
    .props.onClick()
  assert.equal(
    section(enrolmentId).find((node) => node.props.open).props.source,
    'server',
  )
  nodes
    .find(
      (node) =>
        node.props.children === 'Retry organisation-linked Activation Lock',
    )
    .props.onClick()
  assert.deepEqual(calls, [])
  render(enrolmentId)
    .find((node) => node.props.open && node.props.actions)
    .props.actions.props.children[1].props.onClick()
  await setImmediate()
  await api.revealActivationLockBypassCodeInWindow(
    enrolmentId,
    'device_recovery',
    'server',
  )
  const base = `/api/v1/mdm/enrolments/${enrolmentId}/activation-lock/server-bypass-code`
  assert.deepEqual(calls, [
    [base, { confirmed: true, retryConfirmationId: confirmationId }],
    [base + '/reveal', { reasonCode: 'device_recovery' }],
  ])
  state.serverCode.bypassCode = 'synthetic'
  await assert.rejects(api.getMDMActivationLock(enrolmentId))
})

test('Activation Lock says why organisation-linked Activation Lock is unavailable', async () => {
  const { createOwnerApiClient } =
    await server.ssrLoadModule('/src/admin-api.ts')
  const { ActivationLockSection } = await server.ssrLoadModule(
    '/src/features/mdm-enrolments/activation-lock.tsx',
  )
  const state = {
    enrolmentId,
    custody: 'not-watched',
    platform: 'ios',
    windowStartedAt: null,
    windowEndsAt: null,
    lastRequestedAt: null,
    missedAt: null,
    escrowedAt: null,
    escrowCurrent: false,
    activationLockEnabled: null,
    activationLockObservedAt: null,
    macObservation: null,
  }
  const reasons = {
    'apple-business-not-connected': 'Apple Business is not connected',
    'device-not-eligible': 'supervised iPhone or iPad',
    'device-not-linked': 'not yet linked in Apple Business',
    'enrolment-inactive': 'not active',
  }
  const markup = (node, limited) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(
          CapabilityProvider,
          {
            role: 'member',
            ownerAuthority: false,
            sessionIdentity: {},
            capabilities: ['fleet.read', 'governance.read'],
            assignments: [
              { limited: false, capabilities: ['fleet.read'] },
              { limited, capabilities: ['governance.read'] },
            ],
          },
          node,
        ),
      ),
    )
  for (const [reason, text] of Object.entries(reasons)) {
    const api = createOwnerApiClient({
      cookies: () => '__Host-brewmdm-csrf=test-csrf-token',
      fetch: async () => Response.json({ ...state, serverUnavailable: reason }),
    })
    assert.equal(
      (await api.getMDMActivationLock(enrolmentId)).serverUnavailable,
      reason,
    )
    const section = enrolmentSectionBoundary(ActivationLockSection, api)
    section(enrolmentId)
    await setImmediate()
    const summary = section(enrolmentId).find(
      (node) => node.props.status?.serverUnavailable === reason,
    )
    const notice = enrolmentSectionBoundary(
      () => summary.type(summary.props),
      api,
    )(enrolmentId).find((node) => node.props.reason === reason)
    const scoped = markup(notice, true)
    assert.match(scoped, new RegExp(text), reason)
    assert.doesNotMatch(scoped, /href="\/settings#apple-business-connection"/u)
    const html = markup(notice, false)
    assert.match(html, new RegExp(text), reason)
    // Only the missing connection points an admin to Settings, Setup.
    assert.equal(
      html.includes('href="/settings#apple-business-connection"'),
      reason === 'apple-business-not-connected',
      reason,
    )
  }
  // An unknown reason, or a reason beside an offered action, is refused.
  for (const extra of [
    { serverUnavailable: 'other' },
    { serverUnavailable: 'device-not-linked', serverEligible: true },
  ]) {
    const api = createOwnerApiClient({
      cookies: () => '__Host-brewmdm-csrf=test-csrf-token',
      fetch: async () => Response.json({ ...state, ...extra }),
    })
    await assert.rejects(api.getMDMActivationLock(enrolmentId))
  }
  // A refused enable request shows the closed reason it carries.
  const eligible = { ...state, serverEligible: true }
  const api = createOwnerApiClient({
    cookies: () => '__Host-brewmdm-csrf=test-csrf-token',
    fetch: async (_url, init) =>
      init.method === 'GET'
        ? Response.json(eligible)
        : Response.json(
            {
              error: 'invalid-state',
              cause: 'device-not-linked',
              retryable: false,
            },
            { status: 409 },
          ),
  })
  const section = enrolmentSectionBoundary(ActivationLockSection, api)
  section(enrolmentId)
  await setImmediate()
  const summary = section(enrolmentId).find(
    (node) => node.props.status?.serverEligible,
  )
  const render = enrolmentSectionBoundary(
    () => summary.type(summary.props),
    api,
  )
  render(enrolmentId)
    .find(
      (node) =>
        node.props.children === 'Enable organisation-linked Activation Lock',
    )
    .props.onClick()
  render(enrolmentId)
    .find((node) => node.props.open && node.props.actions)
    .props.actions.props.children[1].props.onClick()
  await setImmediate()
  const refusal = render(enrolmentId).find(
    (node) => node.props.reason === 'device-not-linked' && node.props.alert,
  )
  assert.match(markup(refusal), /not yet linked in Apple Business/)
})

test('Activation Lock offers the organisation lock to whoever may change its setting', async () => {
  const { ActivationLockSection } = await server.ssrLoadModule(
    '/src/features/mdm-enrolments/activation-lock.tsx',
  )
  const status = {
    enrolmentId,
    custody: 'not-watched',
    platform: 'ios',
    windowStartedAt: null,
    windowEndsAt: null,
    lastRequestedAt: null,
    missedAt: null,
    escrowedAt: null,
    escrowCurrent: false,
    activationLockEnabled: null,
    activationLockObservedAt: null,
    macObservation: null,
    serverEligible: true,
  }
  const markupFor = async (role, capabilities) => {
    const section = enrolmentSectionBoundary(
      ActivationLockSection,
      { getMDMActivationLock: async () => status },
      {
        role,
        ownerAuthority: false,
        administrativeAuthority: role === 'admin',
        hasCapability: (capability) => capabilities.includes(capability),
      },
    )
    section(enrolmentId)
    await setImmediate()
    const summary = section(enrolmentId).find(
      (node) => node.props.status === status,
    )
    return renderToStaticMarkup(createElement(MemoryRouter, null, summary))
  }
  const enable = /Enable organisation-linked Activation Lock/
  const admin = await markupFor('admin', ['fleet.read', 'governance.mutate'])
  assert.match(admin, enable)
  assert.match(admin, /User Activation Lock/)
  assert.doesNotMatch(await markupFor('operator', ['fleet.read']), enable)
})

test('Activation Lock policy links only a validated queue receipt to its command row', async () => {
  const { createOwnerApiClient } =
    await server.ssrLoadModule('/src/admin-api.ts')
  const { ActivationLockSection } = await server.ssrLoadModule(
    '/src/features/mdm-enrolments/activation-lock.tsx',
  )
  let commandUuid = 'invalid-command-id'
  const writes = []
  const client = createOwnerApiClient({
    cookies: () => '__Host-brewmdm-csrf=test-csrf-token',
    fetch: async (url, init) => {
      writes.push({ url, method: init.method, body: JSON.parse(init.body) })
      return Response.json(
        {
          enrolmentId,
          commandUuid,
          state: 'queued',
          requestedAt: '2026-10-20T10:00:00Z',
          allowedWhileSupervised: false,
        },
        { status: 202 },
      )
    },
  })
  const status = {
    enrolmentId,
    escrowedAt: null,
    macObservation: null,
    windowStartedAt: null,
    windowEndsAt: null,
  }
  const api = { ...client, getMDMActivationLock: async () => status }
  const section = enrolmentSectionBoundary(ActivationLockSection, api)
  section(enrolmentId)
  await setImmediate()
  const summary = section(enrolmentId).find(
    (node) => node.props.status === status,
  )
  const renderSummary = enrolmentSectionBoundary(
    () => summary.type(summary.props),
    api,
  )
  const policy = renderSummary(enrolmentId).find(
    (node) => node.props.status === status,
  )
  const render = enrolmentSectionBoundary(() => policy.type(policy.props), api)
  render(enrolmentId)
    .find((node) => node.props.children === 'Disallow user Activation Lock')
    .props.onClick()
  assert.deepEqual(writes, [])
  const confirm = () =>
    render(enrolmentId)
      .find((node) => node.props.open && node.props.actions)
      .props.actions.props.children[1].props.onClick()
  const notice = () =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        render(enrolmentId).find((node) => node.props.role === 'status'),
      ),
    )
  confirm()
  await setImmediate()
  assert.doesNotMatch(notice(), /href=/)
  commandUuid = queuedCommandUuid
  confirm()
  await setImmediate()
  const disallow = {
    url: `/api/v1/mdm/enrolments/${enrolmentId}/activation-lock/policy`,
    method: 'POST',
    body: { allowedWhileSupervised: false },
  }
  assert.deepEqual(writes, [disallow, disallow])
  assert.ok(notice().includes(`href="${queuedCommandHref}"`))
})

const localAdminRotationReceipt = {
  enrolmentId,
  credentialId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
  commandUuid: queuedCommandUuid,
  operation: 'rotate',
  state: 'pending',
  requestedAt: '2026-10-20T10:00:00Z',
}

test('managed administrator password controls follow the device-secrets tier in the enrolment', async (t) => {
  for (const [role, canUsePasswords] of [
    ['owner', true],
    ['admin', true],
    ['operator', false],
    ['auditor', false],
  ]) {
    await t.test(role, async () => {
      const render = enrolmentSectionBoundary(
        LocalAdminSection,
        { getMDMLocalAdmin: async () => localAdminStatus() },
        {
          role,
          hasCapability: (capability) =>
            capability === 'fleet.read' ||
            (capability === 'device-secrets.reveal' && canUsePasswords),
        },
      )
      render(enrolmentId)
      await setImmediate()
      const view = render(enrolmentId).find(
        (node) => node.type === LocalAdminView,
      )
      const markup = renderToStaticMarkup(view)
      assert.equal(
        enabledButtons(markup, 'Reveal password'),
        Number(canUsePasswords),
      )
      assert.equal(
        enabledButtons(markup, 'Rotate password'),
        Number(canUsePasswords),
      )
    })
  }
})

test('managed administrator rotation links to the command returned by the queue', async () => {
  const render = enrolmentSectionBoundary(LocalAdminSection, {
    getMDMLocalAdmin: async () => localAdminStatus(),
    requestMDMLocalAdminRotation: async () => localAdminRotationReceipt,
  })
  render(enrolmentId)
  await setImmediate()
  render(enrolmentId)
    .find((node) => node.type === LocalAdminView)
    .props.onRotate()
  const review = render(enrolmentId).find(
    (node) => node.props.open && node.props.actionLabel === 'Rotate password',
  )
  assert.equal(queuedNotice(render(enrolmentId)), '')
  review.props.onConfirm()
  await setImmediate()
  assert.ok(
    queuedNotice(render(enrolmentId)).includes(`href="${queuedCommandHref}"`),
  )
})

test('Activation Lock user policy follows server ownerAuthority rather than the role name', async () => {
  const { ActivationLockSection } = await server.ssrLoadModule(
    '/src/features/mdm-enrolments/activation-lock.tsx',
  )
  const status = {
    enrolmentId,
    custody: 'escrowed',
    platform: 'macos',
    windowStartedAt: null,
    windowEndsAt: null,
    lastRequestedAt: null,
    missedAt: null,
    escrowedAt: '2026-10-20T10:00:00Z',
    escrowCurrent: true,
    activationLockEnabled: true,
    activationLockObservedAt: '2026-10-20T10:00:00Z',
    macObservation: null,
  }
  const api = {
    getMDMActivationLock: async () => status,
    revealActivationLockBypassCodeInWindow: noop,
    setActivationLockPolicy: noop,
  }
  const renderSummaryFor = async (authority) => {
    const section = enrolmentSectionBoundary(
      ActivationLockSection,
      api,
      authority,
    )
    section(enrolmentId)
    await setImmediate()
    const summary = section(enrolmentId).find(
      (node) => node.props.status === status,
    )
    assert.ok(summary)
    return {
      ownerProp: summary.props.owner,
      markup: renderToStaticMarkup(createElement(MemoryRouter, null, summary)),
    }
  }

  const nonAuthorityOwner = await renderSummaryFor({
    role: 'owner',
    ownerAuthority: false,
    hasCapability: (capability) =>
      capability === 'fleet.read' || capability === 'device-secrets.reveal',
  })
  assert.equal(nonAuthorityOwner.ownerProp, false)
  assert.match(nonAuthorityOwner.markup, /Reveal bypass code/)
  assert.doesNotMatch(
    nonAuthorityOwner.markup,
    /User Activation Lock|Allow user Activation Lock|Disallow user Activation Lock/,
  )

  const customAuthority = await renderSummaryFor({
    role: 'custom',
    ownerAuthority: true,
    hasCapability: (capability) => capability === 'fleet.read',
  })
  assert.equal(customAuthority.ownerProp, true)
  assert.match(customAuthority.markup, /Allow user Activation Lock/)
  assert.match(customAuthority.markup, /Disallow user Activation Lock/)
  assert.doesNotMatch(customAuthority.markup, /Reveal bypass code/)
})

test('Recovery Lock section follows server ownerAuthority rather than the role name', async () => {
  const status = lockStatus({
    enabled: true,
    observedAt: '2026-10-21T09:00:00Z',
    readiness: { credential: 'current', ready: true },
    credentials: [lockCredential()],
  })
  const api = {
    getMDMRecoveryLock: async () => status,
    requestMDMRecoveryLockChange: noop,
    revealMDMRecoveryLockPassword: noop,
  }
  const renderViewFor = async (authority) => {
    const section = enrolmentSectionBoundary(
      RecoveryLockSection,
      api,
      authority,
    )
    section(enrolmentId)
    await setImmediate()
    const view = section(enrolmentId).find(
      (node) => node.type === RecoveryLockView,
    )
    assert.ok(view)
    return {
      ownerProp: view.props.owner,
      markup: renderToStaticMarkup(view),
    }
  }

  const nonAuthorityOwner = await renderViewFor({
    role: 'owner',
    ownerAuthority: false,
    hasCapability: (capability) => capability === 'fleet.read',
  })
  assert.equal(nonAuthorityOwner.ownerProp, false)
  assert.match(
    nonAuthorityOwner.markup,
    /Changing or revealing the Recovery Lock is for Owners and Admins only/,
  )
  assert.doesNotMatch(
    nonAuthorityOwner.markup,
    /<button[^>]*>(Set|Rotate|Clear|Reveal|Verify|Adopt)/,
  )

  const customAuthority = await renderViewFor({
    role: 'custom',
    ownerAuthority: true,
    hasCapability: (capability) => capability === 'fleet.read',
  })
  assert.equal(customAuthority.ownerProp, true)
  assert.doesNotMatch(
    customAuthority.markup,
    /Changing or revealing the Recovery Lock is for Owners and Admins only/,
  )
  assert.equal(
    enabledButtons(customAuthority.markup, 'Rotate Recovery Lock'),
    1,
  )
  assert.equal(enabledButtons(customAuthority.markup, 'Clear Recovery Lock'), 1)
  assert.equal(enabledButtons(customAuthority.markup, 'Reveal password'), 1)
})

test('Recovery Lock links to the queued command only after the server accepts it', async () => {
  let refused = true
  const render = enrolmentSectionBoundary(RecoveryLockSection, {
    getMDMRecoveryLock: async () => lockStatus(),
    async requestMDMRecoveryLockChange() {
      if (refused)
        throw new OwnerApiError(409, ConsoleAPIError.fromHTTPStatus(409))
      return { ...localAdminRotationReceipt, operation: 'set' }
    },
  })
  render(enrolmentId)
  await setImmediate()
  render(enrolmentId)
    .find((node) => node.type === RecoveryLockView)
    .props.onChange({ operation: 'set' })
  const confirm = () =>
    render(enrolmentId)
      .find(
        (node) =>
          node.props.open && node.props.actionLabel === 'Set Recovery Lock',
      )
      .props.onConfirm()
  confirm()
  await setImmediate()
  assert.equal(queuedNotice(render(enrolmentId)), '')
  refused = false
  confirm()
  await setImmediate()
  assert.ok(
    queuedNotice(render(enrolmentId)).includes(`href="${queuedCommandHref}"`),
  )
})

test('Activation Lock user policy follows server ownerAuthority rather than the role name', async () => {
  const { ActivationLockSection } = await server.ssrLoadModule(
    '/src/features/mdm-enrolments/activation-lock.tsx',
  )
  const status = {
    enrolmentId,
    custody: 'escrowed',
    platform: 'macos',
    windowStartedAt: null,
    windowEndsAt: null,
    lastRequestedAt: null,
    missedAt: null,
    escrowedAt: '2026-10-20T10:00:00Z',
    escrowCurrent: true,
    activationLockEnabled: true,
    activationLockObservedAt: '2026-10-20T10:00:00Z',
    macObservation: null,
  }
  const api = {
    getMDMActivationLock: async () => status,
    revealActivationLockBypassCodeInWindow: noop,
    setActivationLockPolicy: noop,
  }
  const renderSummaryFor = async (authority) => {
    const section = enrolmentSectionBoundary(
      ActivationLockSection,
      api,
      authority,
    )
    section(enrolmentId)
    await setImmediate()
    const summary = section(enrolmentId).find(
      (node) => node.props.status === status,
    )
    assert.ok(summary)
    return {
      ownerProp: summary.props.owner,
      markup: renderToStaticMarkup(createElement(MemoryRouter, null, summary)),
    }
  }

  const nonAuthorityOwner = await renderSummaryFor({
    role: 'owner',
    ownerAuthority: false,
    hasCapability: (capability) =>
      capability === 'fleet.read' || capability === 'device-secrets.reveal',
  })
  assert.equal(nonAuthorityOwner.ownerProp, false)
  assert.match(nonAuthorityOwner.markup, /Reveal bypass code/)
  assert.doesNotMatch(
    nonAuthorityOwner.markup,
    /User Activation Lock|Allow user Activation Lock|Disallow user Activation Lock/,
  )

  const customAuthority = await renderSummaryFor({
    role: 'custom',
    ownerAuthority: true,
    hasCapability: (capability) => capability === 'fleet.read',
  })
  assert.equal(customAuthority.ownerProp, true)
  assert.match(customAuthority.markup, /Allow user Activation Lock/)
  assert.match(customAuthority.markup, /Disallow user Activation Lock/)
  assert.doesNotMatch(customAuthority.markup, /Reveal bypass code/)
})

test('Recovery Lock section follows server ownerAuthority rather than the role name', async () => {
  const status = lockStatus({
    enabled: true,
    observedAt: '2026-10-21T09:00:00Z',
    readiness: { credential: 'current', ready: true },
    credentials: [lockCredential()],
  })
  const api = {
    getMDMRecoveryLock: async () => status,
    requestMDMRecoveryLockChange: noop,
    revealMDMRecoveryLockPassword: noop,
  }
  const renderViewFor = async (authority) => {
    const section = enrolmentSectionBoundary(
      RecoveryLockSection,
      api,
      authority,
    )
    section(enrolmentId)
    await setImmediate()
    const view = section(enrolmentId).find(
      (node) => node.type === RecoveryLockView,
    )
    assert.ok(view)
    return {
      ownerProp: view.props.owner,
      markup: renderToStaticMarkup(view),
    }
  }

  const nonAuthorityOwner = await renderViewFor({
    role: 'owner',
    ownerAuthority: false,
    hasCapability: (capability) => capability === 'fleet.read',
  })
  assert.equal(nonAuthorityOwner.ownerProp, false)
  assert.match(
    nonAuthorityOwner.markup,
    /Changing or revealing the Recovery Lock is for Owners and Admins only/,
  )
  assert.doesNotMatch(
    nonAuthorityOwner.markup,
    /<button[^>]*>(Set|Rotate|Clear|Reveal|Verify|Adopt)/,
  )

  const customAuthority = await renderViewFor({
    role: 'custom',
    ownerAuthority: true,
    hasCapability: (capability) => capability === 'fleet.read',
  })
  assert.equal(customAuthority.ownerProp, true)
  assert.doesNotMatch(
    customAuthority.markup,
    /Changing or revealing the Recovery Lock is for Owners and Admins only/,
  )
  assert.equal(
    enabledButtons(customAuthority.markup, 'Rotate Recovery Lock'),
    1,
  )
  assert.equal(enabledButtons(customAuthority.markup, 'Clear Recovery Lock'), 1)
  assert.equal(enabledButtons(customAuthority.markup, 'Reveal password'), 1)
})

test('switching Macs during a pending rotation loads the new Mac', async (t) => {
  const other = '99999999-9999-4999-8999-999999999999'
  for (const outcome of ['queued', 'refused']) {
    await t.test(outcome, async () => {
      const rotation = Promise.withResolvers()
      const otherStatus = Promise.withResolvers()
      const render = enrolmentSectionBoundary(LocalAdminSection, {
        getMDMLocalAdmin: async (id) =>
          id === other ? otherStatus.promise : localAdminStatus(),
        requestMDMLocalAdminRotation: (id) => {
          assert.equal(id, enrolmentId)
          return rotation.promise
        },
      })
      const status = (tree) => tree.find((node) => node.type === LocalAdminView)
      render(enrolmentId)
      await setImmediate()
      status(render(enrolmentId)).props.onRotate()
      const confirmation = render(enrolmentId).find(
        (node) =>
          node.props.open && node.props.actionLabel === 'Rotate password',
      )
      assert.ok(confirmation)
      confirmation.props.onConfirm()

      assert.equal(status(render(other)), undefined, 'the other Mac is loading')
      await setImmediate()
      if (outcome === 'queued') rotation.resolve(localAdminRotationReceipt)
      else
        rotation.reject(
          new OwnerApiError(403, ConsoleAPIError.fromHTTPStatus(403)),
        )
      await setImmediate()
      otherStatus.resolve(localAdminStatus({ enrolmentId: other }))
      await setImmediate()

      assert.equal(status(render(other))?.props.status.enrolmentId, other)
      assert.equal(queuedNotice(render(other)), '')
    })
  }
})

test('a version from an earlier enrolment never reads as the current password', () => {
  const stale = localAdminVersionPresentation({
    state: 'current',
    generationCurrent: false,
  })
  assert.equal(stale.label, 'Earlier enrolment')
  assert.equal(stale.tone, 'warn')
  assert.equal(
    localAdminVersionPresentation({ state: 'current', generationCurrent: true })
      .label,
    'Current',
  )
  const status = localAdminStatus({
    currentCredentialId: null,
    rotationDueAt: null,
    credentials: [
      { ...localAdminStatus().credentials[0], generationCurrent: false },
    ],
  })
  const markup = renderLocalAdmin(status)
  assert.match(markup, /Earlier enrolment/)
  assert.doesNotMatch(markup, />Current</)
})

const localAdminProfile = (overrides = {}) => ({
  serverId: 'ade-server',
  profileUuid: 'A1B2C3D4E5F60718293A4B5C6D7E8F90',
  profileName: 'Synthetic Mac profile',
  awaitDeviceConfigured: true,
  policy: {
    adminShortName: 'fleetadmin',
    adminFullName: null,
    adminHidden: true,
    primaryAccount: 'standard',
    rotationIntervalDays: 30,
  },
  revision: 1,
  updatedAt: '2026-11-01T00:00:00Z',
  conflicts: [],
  lateReleaseCount: 0,
  ...overrides,
})

test("a refreshed policy replaces an untouched draft and never lets a stale edit overwrite another Owner's save", () => {
  const { reconcilePolicyDraft, draftFor } = localAdminPage
  const first = localAdminProfile()
  const theirs = localAdminProfile({
    policy: { ...first.policy, adminShortName: 'theiradmin' },
    revision: 2,
  })
  // Nobody has typed: the form follows the newer policy and its revision.
  const untouched = reconcilePolicyDraft(null, theirs)
  assert.equal(untouched.draft.adminShortName, 'theiradmin')
  assert.equal(untouched.base.revision, 2)
  assert.equal(untouched.stale, false)
  const unchangedEdit = reconcilePolicyDraft(
    { base: first, draft: draftFor(first) },
    theirs,
  )
  assert.equal(unchangedEdit.draft.adminShortName, 'theiradmin')
  assert.equal(unchangedEdit.stale, false)
  // The Owner typed before the other save: the edit is kept with the
  // revision it was started from, and it is stale.
  const typed = {
    base: first,
    draft: { ...draftFor(first), adminShortName: 'myadmin' },
  }
  const kept = reconcilePolicyDraft(typed, theirs)
  assert.equal(kept.draft.adminShortName, 'myadmin')
  assert.equal(kept.base.revision, 1)
  assert.equal(kept.stale, true)
  // Without another save the edit is not stale.
  assert.equal(reconcilePolicyDraft(typed, first).stale, false)
  // A profile without a policy is revision 0.
  const none = localAdminProfile({ policy: null, revision: 0, updatedAt: null })
  assert.equal(reconcilePolicyDraft(null, none).base.revision, 0)
})

// The enrolment record: one shared frame fed by the enrolment view model.
const readDetailFixture = JSON.parse(
  readFileSync(
    new URL(
      '../../../../internal/httpapi/testdata/mdm-enrolment-read/detail.json',
      import.meta.url,
    ),
    'utf8',
  ),
)

function recordDetail({
  platform = 'macos',
  modelFamily = 'Mac',
  personallyOwned = false,
  installedApplications = null,
  lostMode = null,
} = {}) {
  return {
    ...readDetailFixture,
    enrolment: {
      ...readDetailFixture.enrolment,
      enrolmentId,
      platform,
      modelFamily,
    },
    actions: [
      { action: 'inventory', available: true, reason: null },
      { action: 'declarative-sync', available: false, reason: 'Not yet.' },
    ],
    lostMode,
    channelHold: null,
    personallyOwned,
    installedApplications,
  }
}

const installedApplicationsFixture = {
  status: 'observed',
  observedAt: '2026-10-13T10:00:00Z',
  observedCount: 0,
  items: [],
}

function renderRecord(
  detail,
  search = '',
  capabilities = ['fleet.read', 'identity.manage'],
  role = 'owner',
  deviceGroupScoped = false,
) {
  return renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: [`/devices/enrolments/${enrolmentId}${search}`] },
      createElement(
        CapabilityProvider,
        {
          role,
          ownerAuthority: role === 'owner',
          deviceGroupScoped,
          sessionIdentity: {},
          capabilities,
        },
        createElement(EnrolmentRecord, {
          detail,
          busy: false,
          setBusy: () => {},
          notice: '',
          setNotice: () => {},
          destructive: null,
          setDestructive: () => {},
          lifecycleNotice: '',
          onRun: () => {},
          onConfirmPower: async () => false,
          onRefresh: () => {},
          onRefreshDeclarations: async () => true,
          onLifecycleCompleted: () => {},
          onLifecycleRefused: () => {},
        }),
      ),
    ),
  )
}

test('an MDM record links to the enrolment list only for an unrestricted reader', () => {
  const detail = recordDetail()
  const capabilities = ['fleet.read']
  const unrestricted = renderRecord(detail, '', capabilities, 'custom')
  const scoped = renderRecord(detail, '', capabilities, 'custom', true)

  assert.match(unrestricted, /href="\/devices\/enrolment\/mdm"/u)
  assert.doesNotMatch(scoped, /href="\/devices\/enrolment\/mdm"/u)
  for (const markup of [unrestricted, scoped])
    assert.match(markup, /href="\/devices"[^>]*>All devices<\/a>/u)
})

test('a User Enrollment device is marked personally owned and explains the app inventory limit', () => {
  const markup = renderRecord(
    recordDetail({
      platform: 'ios',
      modelFamily: 'iPad',
      personallyOwned: true,
    }),
    '?tab=overview',
  )
  assert.match(
    markup,
    /<span class="ui-badge ui-badge--info">Personally owned<\/span>/,
  )
  assert.match(
    markup,
    /<p>This device is enrolled with User Enrollment\. App inventory is limited to managed apps\.<\/p>/,
  )
})

test('enrolment overview starts in inspection and offers name editing only to metadata managers', () => {
  const detail = recordDetail()
  detail.enrolment.logicalName = 'Studio desk'
  const reader = renderRecord(detail)
  assert.match(reader, /Logical name: Studio desk/u)
  assert.doesNotMatch(reader, />Edit name<\/button>|Save logical name/u)
  const manager = renderRecord(detail, '', [
    'fleet.read',
    'fleet.metadata.manage',
  ])
  assert.match(manager, /Logical name: Studio desk/u)
  assert.match(manager, />Edit name<\/button>/u)
  assert.doesNotMatch(manager, /Save logical name|Review device rename/u)
  assert.equal(logicalNameState({ detail }).logical, 'Studio desk')
})

test('unsupervised mobile power actions are disabled and explain why', () => {
  const detail = recordDetail({ platform: 'ios', modelFamily: 'iPad' })
  detail.actions = ['restart', 'shutdown'].map((action) => ({
    action,
    available: false,
    reason: 'This action requires supervision.',
  }))
  const markup = renderRecord(detail)
  for (const [action, label] of [
    ['restart', 'Restart'],
    ['shutdown', 'Shut down'],
  ]) {
    const button = markup.match(
      new RegExp(`<button[^>]*>${label}</button>`),
    )?.[0]
    assert.match(button, /\bdisabled=/)
    assert.match(button, new RegExp(`aria-describedby="reason-${action}"`))
    assert.match(
      markup,
      new RegExp(`id="reason-${action}">This action requires supervision\\.`),
    )
  }
})

const tabNames = [
  'Overview',
  'Inventory',
  'Software',
  'Configuration',
  'Compliance',
  'Activity',
  'Attributes',
]

test('an MDM-only device renders the device record frame with the seven tabs', () => {
  const markup = renderRecord(recordDetail())
  const nav = markup.match(
    /<nav[^>]*aria-label="Device record tabs"[\s\S]*?<\/nav>/,
  )
  assert.notEqual(nav, null)
  const labels = [...nav[0].matchAll(/<a [^>]*>([^<]+)<\/a>/g)].map(
    (match) => match[1],
  )
  assert.deepEqual(labels, tabNames)
  assert.match(markup, /<h1[^>]*>Mac · SYNTHETIC-SERIAL<\/h1>/)
  assert.match(
    markup,
    new RegExp(`<dt>Enrolment ID</dt><dd>${enrolmentId}</dd>`),
  )
  assert.doesNotMatch(markup, /MDM device enrolment/)
  const model = recordModel.enrolmentRecordModel(recordDetail())
  assert.equal(model.source, 'enrolment')
  assert.equal(model.id, enrolmentId)
})

test('an iPad enrolment reads iPadOS and never the raw platform value', () => {
  const detail = recordDetail({ platform: 'ios', modelFamily: 'iPad' })
  const model = recordModel.enrolmentRecordModel(detail)
  assert.equal(model.platformLabel, 'iPadOS')
  const markup = renderRecord(detail)
  assert.match(markup, />iPadOS</)
  assert.doesNotMatch(markup, />ios</)
  assert.doesNotMatch(markup, />Attributes<\/a>/u)
  assert.match(markup, />Configuration<\/a>/u)
  const phone = recordModel.enrolmentRecordModel(
    recordDetail({ platform: 'ios', modelFamily: 'iPhone' }),
  )
  assert.equal(phone.platformLabel, 'iOS')
})

test('the enrolment detail shows the management identity expiry and renewal state', () => {
  const absent = renderRecord(recordDetail())
  assert.doesNotMatch(absent, /MDM identity expiry/)
  assert.doesNotMatch(absent, /MDM identity renewal/)

  const expiresAt = '2027-01-15T12:00:00.000Z'
  for (const [state, label] of [
    ['current', 'Current'],
    ['due', 'Renewal due'],
    ['pending', 'Renewal pending'],
    ['failed', 'Renewal failed'],
    ['expired', 'Expired'],
    ['unavailable', 'Automatic replacement unavailable'],
  ]) {
    const markup = renderRecord({
      ...recordDetail(),
      identity: { expiresAt, state },
    })
    assert.match(
      markup,
      /<dt>MDM identity expiry<\/dt><dd>(?:(?!<\/dd>).)*dateTime="2027-01-15T12:00:00\.000Z"/u,
      state,
    )
    assert.match(
      markup,
      new RegExp(`<dt>MDM identity renewal</dt><dd>${label}</dd>`),
      state,
    )
  }
})

test('the enrolment detail names the CA that issued the management identity', () => {
  const identity = { expiresAt: '2027-01-15T12:00:00.000Z', state: 'current' }
  for (const [issuer, label] of [
    [{ kind: 'built-in' }, 'Built-in CA'],
    [
      {
        kind: 'external',
        id: '22222222-2222-4222-8222-222222222222',
        name: 'Corporate device CA',
      },
      'External: Corporate device CA',
    ],
  ])
    assert.match(
      renderRecord({ ...recordDetail(), identity: { ...identity, issuer } }),
      new RegExp(`<dt>MDM identity issuer</dt><dd>${label}</dd>`),
    )
})

test('the strip shows the newer of the typed OS fact and the MDM inventory OSVersion', () => {
  const typed = (value, observedAt) => ({
    items: [
      {
        statusItem: 'device.operating-system.version',
        kind: 'string',
        state: 'reported',
        observedAt,
        reportId: null,
        value,
      },
    ],
  })
  const inventory = (value, observedAt) => ({
    status: 'observed',
    items: [
      {
        name: 'OSVersion',
        kind: 'string',
        state: 'reported',
        value,
        observedAt,
      },
    ],
  })
  const strip = (overrides) =>
    renderToStaticMarkup(
      createElement(
        React.Fragment,
        null,
        recordModel.enrolmentRecordModel({ ...recordDetail(), ...overrides })
          .facts[2].value,
      ),
    )
  // The device upgraded and answered DeviceInformation after the last DDM report.
  const newerInventory = strip({
    deviceFacts: typed('27.3', '2026-11-20T09:00:00Z'),
    inventory: inventory('27.4', '2026-11-28T09:00:00Z'),
  })
  assert.match(newerInventory, /27\.4/)
  assert.doesNotMatch(newerInventory, /27\.3/)
  assert.match(newerInventory, /MDM inventory, observed/)
  // A newer typed fact still wins.
  const newerTyped = strip({
    deviceFacts: typed('27.4', '2026-11-28T09:00:00Z'),
    inventory: inventory('27.3', '2026-11-20T09:00:00Z'),
  })
  assert.match(newerTyped, /27\.4 \(device status, observed/)
  assert.doesNotMatch(newerTyped, /27\.3/)
  // Equal times keep the typed fact.
  assert.match(
    strip({
      deviceFacts: typed('27.4', '2026-11-28T09:00:00Z'),
      inventory: inventory('27.3', '2026-11-28T09:00:00Z'),
    }),
    /27\.4 \(device status/,
  )
})

test('the fact strip separates enrolment, check-in, OS version, inventory, posture and policy state', () => {
  const model = recordModel.enrolmentRecordModel(recordDetail())
  assert.ok(model.facts.length > 0 && model.facts.length <= 6)
  assert.deepEqual(
    model.facts.map((fact) => fact.label),
    [
      'Enrolment state',
      'MDM check-in',
      'OS version',
      'MDM inventory evidence',
      'MDM posture',
      'MDM policy state',
    ],
  )
})

test('last contact identifies the MDM channel for each enrolment type', () => {
  const cases = [
    ['device', 'device', false],
    ['user-enrollment-device', 'device', true],
    ['user', 'user', false],
    ['user-enrollment', 'user', true],
    ['shared-ipad', 'user', false],
  ]
  for (const [enrolmentType, channel, personallyOwned] of cases) {
    const detail = recordDetail({
      platform: 'ios',
      modelFamily: 'iPad',
      personallyOwned,
    })
    const markup = renderRecord({
      ...detail,
      enrolment: { ...detail.enrolment, enrolmentType },
    })
    assert.deepEqual(
      markup.match(/MDM (?:device|user) channel contact:/g),
      [`MDM ${channel} channel contact:`],
      enrolmentType,
    )
  }
})

test('Attributes renders an empty state naming the missing agent', () => {
  const markup = renderRecord(
    recordDetail({ platform: 'ios', modelFamily: 'iPad' }),
    '?tab=attributes',
  )
  assert.match(markup, /data-device-record-missing="agent"/)
  assert.match(markup, /Attributes needs the BrewMDM agent/)
  assert.match(markup, /does not run on iPadOS/)
  assert.doesNotMatch(markup, /data-enrolment-section=/)
})

test('Software only shows the installed application evidence supplied for the enrolment', () => {
  const mac = renderRecord(recordDetail(), '?tab=software')
  assert.match(
    mac,
    /MDM installed application inventory is not available for this enrolment/,
  )
  assert.doesNotMatch(mac, /Reported empty list/)

  const personal = recordDetail({
    platform: 'ios',
    modelFamily: 'iPad',
    personallyOwned: true,
    installedApplications: {
      status: 'invalid',
      observedAt: installedApplicationsFixture.observedAt,
      observedCount: 4,
      items: [],
    },
  })
  const software = renderRecord(personal, '?tab=software')
  assert.match(software, /User Enrollment reports managed applications only/)
  assert.match(
    software,
    /4 entries reported\); installed applications are unknown/,
  )
  assert.doesNotMatch(software, /Reported empty list/)
  assert.doesNotMatch(
    renderRecord(personal, '?tab=inventory'),
    /Installed applications/,
  )
})

test('software inventory offers platform-specific deployment sources without guessing an item', () => {
  const iphone = renderRecord(
    recordDetail({
      platform: 'ios',
      modelFamily: 'iPhone',
      installedApplications: {
        ...installedApplicationsFixture,
        observedCount: 1,
        items: [{ Identifier: 'com.example.ambiguous', Name: 'An app' }],
      },
    }),
    '?tab=software',
    ['fleet.read'],
  )
  assert.match(iphone, /href="\/library\/apps"/)
  assert.doesNotMatch(
    iphone,
    /href="\/library\/apps\?|href="\/library\/signed-packages/,
  )
  assert.match(iphone, /does not identify a managed app declaration/)

  const mac = renderRecord(recordDetail(), '?tab=software', ['fleet.read'])
  assert.match(mac, /href="\/library\/signed-packages"/)
  assert.doesNotMatch(
    mac,
    /href="\/library\/signed-packages\?|href="\/library\/apps/,
  )
  assert.match(
    mac,
    /does not identify a signed installer or catalogue revision/,
  )
})

test('the application summary counts reported entries, not distinct software rows', () => {
  const software = renderRecord(
    recordDetail({
      platform: 'ios',
      modelFamily: 'iPad',
      installedApplications: {
        ...installedApplicationsFixture,
        observedCount: 3,
        items: [
          { Identifier: 'com.example.first', Name: 'First app' },
          { Identifier: 'com.example.second', Name: 'Second app' },
        ],
      },
    }),
    '?tab=software',
  )
  assert.match(
    software,
    /3 application entries reported \(installed applications, observed/,
  )
  assert.deepEqual(
    [...software.matchAll(/>(com\.example\.[^<]+)</g)].map(
      ([, identifier]) => identifier,
    ),
    ['com.example.first', 'com.example.second'],
  )
  const reportedCounts = software.match(
    /\b\d+ (?:managed )?application(?:s| entr(?:y|ies)) reported\b/g,
  )
  assert.deepEqual(reportedCounts, ['3 application entries reported'])
})

test('an empty User Enrollment app report is only evidence about managed apps', () => {
  const detail = recordDetail({
    platform: 'ios',
    modelFamily: 'iPad',
    personallyOwned: true,
    installedApplications: installedApplicationsFixture,
  })
  const overview = renderRecord(detail)
  assert.match(
    overview,
    /No managed applications reported \(installed applications, observed/,
  )
  assert.doesNotMatch(overview, /Reported empty list/)
  const software = renderRecord(detail, '?tab=software')
  assert.match(software, /No managed applications reported\./)
  assert.doesNotMatch(software, /Reported empty list/)
})

test('MDM command history and ADE observations are in Activity, not Overview', () => {
  const detail = recordDetail()
  assert.doesNotMatch(
    renderRecord(detail),
    /ADE observations|mdm-command-history/,
  )
  const activity = renderRecord(detail, '?tab=activity')
  assert.match(activity, /data-enrolment-section="mdm-command-history"/)
  assert.match(activity, /data-enrolment-section="ade-observations"/)
  assert.match(activity, /aria-label="ADE observations"/)
})

test('the returned record shows its previous profile and release in Activity', () => {
  const releasedAt = '2026-10-13T10:00:00.000Z'
  const replacedAt = '2026-10-13T11:00:00.000Z'
  const detail = {
    ...recordDetail(),
    enrolmentHistory: [
      { kind: 'profile-replaced', at: replacedAt },
      { kind: 'released', at: releasedAt },
    ],
  }
  assert.doesNotMatch(renderRecord(detail), /Previous profile superseded/)
  const activity = renderRecord(detail, '?tab=activity')
  assert.match(
    activity,
    /<tbody\b[^>]*>[\s\S]*Previous profile superseded[\s\S]*Released for re-enrolment/,
  )
  assert.match(activity, new RegExp(`datetime="${releasedAt}"`, 'i'))
  assert.match(activity, new RegExp(`datetime="${replacedAt}"`, 'i'))
  assert.doesNotMatch(activity, /Older events are not shown/)
  assert.match(
    renderRecord(
      { ...detail, enrolmentHistoryTruncated: true },
      '?tab=activity',
    ),
    /Older events are not shown/,
  )
  assert.match(
    renderRecord(recordDetail(), '?tab=activity'),
    /No previous enrolment events are retained/,
  )
})

test('the returned record distinguishes a signed ADE CheckOut from profile replacement', () => {
  const checkedOutAt = '2026-10-13T10:00:00.000Z'
  const detail = {
    ...recordDetail(),
    enrolmentHistory: [
      { kind: 'profile-replaced', at: '2026-10-13T11:00:00.000Z' },
      { kind: 'checked-out', at: checkedOutAt },
    ],
  }
  const activity = renderRecord(detail, '?tab=activity')
  assert.match(
    activity,
    /<tbody\b[^>]*>[\s\S]*Previous profile superseded[\s\S]*Device reported CheckOut/,
  )
  assert.match(activity, new RegExp(`datetime="${checkedOutAt}"`, 'i'))
})

test('MDM command history shows retained rows and distinguishes empty, partial and failed reads', async () => {
  const { MDMCommandHistoryResults, MDMCommandReceiptLink } =
    await server.ssrLoadModule(
      '/src/features/mdm-enrolments/MDMCommandHistory.tsx',
    )
  const commandUuid = '33333333-3333-4333-8333-333333333333'
  const queuedAt = '2026-08-08T10:00:00.000Z'
  const failure = {
    domain: 'MCMDMErrorDomain',
    code: '12078',
    reason: 'The device is in Lost Mode.',
  }
  const observation = {
    readAt: '2026-08-08T10:20:00.000Z',
    page: {
      commands: [
        {
          commandUuid,
          requestType: 'DeviceLock',
          queuedAt,
          state: 'failed',
          failure,
        },
      ],
      nextCursor: null,
    },
  }
  const results = (observation, load, selected = false) =>
    renderToStaticMarkup(
      createElement(MDMCommandHistoryResults, { observation, load, selected }),
    )
  const ready = results(observation, 'ready', true)
  assert.match(
    ready,
    /<tbody>[\s\S]*DeviceLock[\s\S]*Failed[\s\S]*MCMDMErrorDomain 12078[\s\S]*Lost Mode/,
  )
  const unlisted = structuredClone(observation)
  unlisted.page.commands[0].failure.domain = 'other'
  assert.match(results(unlisted, 'ready'), /Unlisted error domain 12078/)
  assert.match(ready, new RegExp(`datetime="${queuedAt}"`, 'i'))
  const empty = results(
    { ...observation, page: { commands: [], nextCursor: null } },
    'ready',
    true,
  )
  assert.doesNotMatch(empty, /<tbody>/)
  assert.match(empty, /Command not in retained history/)
  const stale = results(observation, 'failed')
  assert.match(stale, /role="alert"[\s\S]*<tbody>[\s\S]*DeviceLock/)
  assert.match(stale, new RegExp(`datetime="${observation.readAt}"`, 'i'))
  const failed = results(null, 'failed')
  assert.match(failed, /role="alert"/)
  assert.doesNotMatch(failed, /<tbody>/)
  const link = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(MDMCommandReceiptLink, { enrolmentId, commandUuid }),
    ),
  )
  assert.match(
    link,
    new RegExp(
      `href="/devices/enrolments/${enrolmentId}\\?tab=activity&amp;command=${commandUuid}"`,
    ),
  )
})

test('the device Activity toolbar offers bulk cancellation only with its capability', () => {
  const detail = recordDetail()
  const granted = ['fleet.read', 'device.commands.cancel']
  const action = /<button[^>]*>Cancel all pending/
  assert.match(renderRecord(detail, '?tab=activity', granted), action)
  assert.doesNotMatch(renderRecord(detail, '?tab=activity'), action)
  assert.doesNotMatch(renderRecord(detail, '', granted), action)
})

test('the MDM history row offers cancellation only on a fresh pending delivery', async () => {
  const { MDMCommandHistoryResults } = await server.ssrLoadModule(
    '/src/features/mdm-enrolments/MDMCommandHistory.tsx',
  )
  const readAt = '2026-08-08T10:20:00.000Z'
  const results = (state, load, onCancel) =>
    renderToStaticMarkup(
      createElement(MDMCommandHistoryResults, {
        load,
        selected: false,
        onCancel,
        observation: {
          readAt,
          page: {
            commands: [
              {
                commandUuid: enrolmentId,
                requestType: 'RestartDevice',
                queuedAt: readAt,
                state,
                failure: null,
              },
            ],
            nextCursor: null,
          },
        },
      }),
    )
  assert.match(
    results('requester-ended', 'ready'),
    /Closed because the requester no longer has access/,
  )
  const onCancel = () => assert.fail('rendering must not cancel a command')
  assert.match(
    results('deferred', 'ready', onCancel),
    /<button[^>]*>Cancel command/,
  )
  assert.doesNotMatch(
    results('deferred', 'failed', onCancel),
    /<button[^>]*>Cancel command/,
  )
  assert.doesNotMatch(
    results('queued', 'ready', undefined),
    /<button[^>]*>Cancel command/,
  )
  assert.match(results('sent', 'ready', onCancel), /Already sent to the device/)
  assert.doesNotMatch(
    results('sent', 'ready', onCancel),
    /<button[^>]*>Cancel command/,
  )
  assert.match(results('cancelled', 'ready', onCancel), /<td>Cancelled<\/td>/)
})

test('the label and value wall is a FactList that repeats nothing from the fact strip', () => {
  const detail = recordDetail()
  const markup = renderRecord(detail)
  const list = markup.match(/<dl class="console-fact-list"[\s\S]*?<\/dl>/)[0]
  const labels = [...list.matchAll(/<dt>([^<]+)<\/dt>/g)].map((m) => m[1])
  assert.deepEqual(labels, [
    'Enrolment ID',
    'Platform',
    'Correlation',
    'APNs provider outcome',
    'Device contact after acceptance',
  ])
  assert.match(list, /<dd>macOS<\/dd>/)
  const strip = recordModel
    .enrolmentRecordModel(detail)
    .facts.map((fact) => fact.label)
  for (const label of labels) assert.ok(!strip.includes(label), label)
  const owned = renderRecord(recordDetail({ personallyOwned: true }))
  assert.doesNotMatch(owned, /<dt>Correlation<\/dt>/)
})

// The sections the base enrolment detail page rendered, before the record
// frame. Each one must now sit under a tab.
const baseSectionIds = [
  'ade-observations',
  'details',
  'activation-lock',
  'recovery-lock',
  'local-admin',
  'lifecycle',
  'mdm-inventory',
  'installed-applications',
  'certificates',
  'device-facts',
]

test('every section the base enrolment page showed is rendered under one of the tabs', () => {
  const full = recordDetail({
    installedApplications: installedApplicationsFixture,
  })
  const sections = recordModel.enrolmentRecordSections(full)
  const model = recordModel.enrolmentRecordModel(full)
  for (const id of baseSectionIds)
    assert.ok(
      sections.some((section) => section.id === id),
      `${id} has no tab`,
    )
  for (const section of sections) {
    const tab = model.tabs.find((item) => item.id === section.tab)
    assert.ok(tab?.applicability.applicable, `${section.id} is on a dead tab`)
  }
  // Inspect each address, including sections that mount only when selected.
  const rendered = new Set()
  for (const tab of tabNames.map((name) => name.toLowerCase())) {
    const tabSections = sections.filter((section) => section.tab === tab)
    const destinations =
      tab === 'configuration'
        ? recordModel.enrolmentRecordGroups.configuration.map(
            ({ id, sections: members }) => ({
              search: `?tab=configuration&section=${id}`,
              expected: tabSections.filter(({ id: section }) =>
                members.includes(section),
              ),
            }),
          )
        : [{ search: `?tab=${tab}`, expected: tabSections }]
    for (const { search, expected } of destinations) {
      const found = [
        ...renderRecord(full, search).matchAll(
          /data-enrolment-section="([^"]+)"/gu,
        ),
      ].map(([, id]) => id)
      assert.deepEqual(
        found,
        expected.map(({ id }) => id),
        search,
      )
      for (const id of found) rendered.add(id)
    }
  }
  for (const id of baseSectionIds) assert.ok(rendered.has(id), id)
})

test('MDM-only Inventory shows selected current device status', () => {
  const screen = 'screensharing.connection.group.unresolved-connection'
  const fact = (source, value, path = source) => ({
    source,
    path,
    value,
    observedAt: '2026-11-01T00:00:00Z',
  })
  const cache = fact('content-cache.info', { 'cache-used': 4096 })
  const capabilities = fact('management.client-capabilities', {
    'supported-versions': ['1.0.0'],
  })
  const migration = fact('migration-assistant.report', {
    status: 'observed',
    completedFileCount: '123456',
  })
  const show = (
    statusFacts,
    detail = recordDetail(),
    search = '?tab=inventory',
  ) =>
    renderRecord(
      {
        ...detail,
        declarativeChannel: { enrolmentId, channel: 'device', statusFacts },
      },
      search,
      ['fleet.read'],
    )
  const populated = show([
    cache,
    capabilities,
    migration,
    fact(
      screen,
      { identifier: 'group', unresolved_connections: ['device-member'] },
      `${screen}[group]`,
    ),
  ])
  assert.ok(
    populated.includes('cache-used'),
    'Inventory omitted current cache usage',
  )
  assert.match(
    populated,
    /Unresolved member connection UUIDs[\s\S]*device-member/u,
  )
  assert.match(populated, /supported-versions/u)
  assert.match(populated, /Completed file count[\s\S]*123456/u)
  assert.match(populated, /Observation: unreported/u)
  assert.doesNotMatch(populated, /completedFileCount|Raw declarative status/u)
  const bad = show([
    fact('migration-assistant.report', { 'source-user': 'hidden-source' }),
  ])
  assert.match(bad, /Observation: invalid/u)
  assert.doesNotMatch(bad, /hidden-source/u)
  assert.match(
    show([fact('migration-assistant.state', { status: 'stale' })]),
    /prior progress is withheld/u,
  )
  const tv = show(
    [cache, capabilities, migration],
    recordDetail({ platform: 'tvos', modelFamily: 'Apple TV' }),
  )
  assert.match(tv, /supported-versions/u)
  assert.doesNotMatch(tv, /cache-used|Migration Assistant progress/u)
  for (const markup of [
    show([]),
    show([cache, migration], recordDetail({ personallyOwned: true })),
    show(
      [cache, migration],
      recordDetail({ platform: 'ios', modelFamily: 'iPhone' }),
    ),
    show([cache, migration], recordDetail(), '?tab=overview'),
  ]) {
    assert.doesNotMatch(markup, /cache-used|Migration Assistant progress/u)
  }
})

test('Inventory shows current MDM apps and TV logging eligibility', () => {
  const observedAt = '2026-11-01T00:00:00Z'
  const app = {
    source: 'mdm.app',
    path: 'mdm.app[org.example.first]',
    observedAt,
    value: {
      identifier: 'org.example.first',
      name: 'Example Viewer',
      version: '201',
      state: 'failed',
    },
  }
  const source = 'enhanced-logging.noninteractive-eligibility'
  const eligibility = { source, path: source, observedAt, value: false }
  const show = (
    statusFacts,
    platform = 'tvos',
    channel = {},
    personallyOwned = false,
  ) => {
    const detail = recordDetail({
      platform,
      modelFamily: 'Apple TV',
      personallyOwned,
    })
    return renderRecord(
      {
        ...detail,
        enrolment: { ...detail.enrolment, supervised: true, osVersion: '27.2' },
        declarativeChannel: {
          enrolmentId,
          channel: 'device',
          statusFacts,
          ...channel,
        },
      },
      '?tab=inventory',
      ['fleet.read'],
    )
  }
  const populated = show([app, eligibility])
  assert.ok(
    populated.includes('Example Viewer'),
    'Inventory omitted reported MDM app',
  )
  assert.match(populated, /org\.example\.first[\s\S]*201[\s\S]*failed/u)
  assert.match(populated, /noninteractive-eligibility[\s\S]*false/u)
  for (const platform of ['visionos', 'watchos']) {
    const partial = show([app, eligibility], platform)
    assert.match(partial, /Example Viewer/u)
    assert.doesNotMatch(partial, /noninteractive-eligibility/u)
  }
  for (const markup of [
    show([]),
    show([app, eligibility], 'macos'),
    show([app, eligibility], 'ios'),
    show([app, eligibility], 'tvos', { channel: 'user' }),
    show([app, eligibility], 'tvos', { enrolmentId: 'other' }),
    show([app, eligibility], 'tvos', {}, true),
    show([
      { ...eligibility, value: 'false' },
      { ...app, path: 'mdm.app[other]' },
    ]),
  ]) {
    assert.doesNotMatch(markup, /Example Viewer|noninteractive-eligibility/u)
  }
})

test('MDM-only Configuration offers enablement and shows the device’s declaration evidence', () => {
  const iphone = recordDetail({ platform: 'ios', modelFamily: 'iPhone' })
  const capabilities = ['fleet.read', 'operations.create']
  const channel = {
    enrolmentId,
    channel: 'device',
    enabled: false,
    enabledAt: null,
    enabledBy: null,
    enabledByDisplayName: null,
    supervisionKnown: true,
    supervised: true,
    preSyncRefusal: { refused: true, reason: 'not-enabled' },
    capabilities: 'not-reported',
    manifestWithheld: false,
    manifestRecomputeFailedAt: null,
    assignedCount: 0,
    lastReportAt: null,
    lastFullReportAt: null,
    drift: 'unreported',
    declarations: [],
    receipts: [],
    statusFacts: [],
    inventoryFacts: [],
    deviceFacts: iphone.deviceFacts,
    agentPackages: [],
  }
  const off = { ...iphone, declarativeChannel: channel }
  const declarations = '?tab=configuration&section=declarations'
  const enable = /<button[^>]*>Enable declarative management<\/button>/u
  const sync = /<button[^>]*>Sync current declarations<\/button>/u
  const anchor = /id="declarative-management"/u
  const offMarkup = renderRecord(off, declarations, capabilities)
  assert.match(offMarkup, anchor)
  assert.match(offMarkup, enable)
  assert.doesNotMatch(offMarkup, sync)
  assert.doesNotMatch(renderRecord(off, declarations), enable)
  assert.doesNotMatch(renderRecord(off, '?tab=overview', capabilities), anchor)
  assert.doesNotMatch(
    renderRecord(off, '?tab=configuration', capabilities),
    anchor,
  )
  assert.match(
    renderRecord(off, '#declarative-management', capabilities),
    enable,
  )
  assert.doesNotMatch(renderRecord(iphone, declarations, capabilities), enable)
  const unsupported = {
    ...off,
    declarativeChannel: {
      ...channel,
      preSyncRefusal: { refused: true, reason: 'unsupported-target' },
    },
  }
  assert.doesNotMatch(
    renderRecord(unsupported, declarations, capabilities),
    enable,
  )
  assert.doesNotMatch(
    renderRecord(
      { ...off, enrolment: { ...iphone.enrolment, state: 'retired' } },
      declarations,
      capabilities,
    ),
    enable,
  )

  const active = {
    ...iphone,
    declarativeChannel: {
      ...channel,
      enabled: true,
      preSyncRefusal: { refused: false, reason: null },
      assignedCount: 1,
      capabilities: 'advertised',
      drift: 'drifting',
      manifestRecomputeFailedAt: '2026-11-01T00:00:00Z',
      manifestEvaluationKind: 'stale-answer',
      declarations: [
        {
          identifier: 'com.example.fixture.configuration',
          class: 'configuration',
          state: 'invalid',
          active: false,
          valid: 'invalid',
          reasonCodes: ['fixture-device-rejection'],
        },
      ],
    },
  }
  assert.doesNotMatch(renderRecord(active, declarations, capabilities), sync)
  const activeMarkup = renderRecord(active, declarations, [
    ...capabilities,
    'mdm.remote-operations',
  ])
  assert.match(activeMarkup, sync)
  assert.doesNotMatch(activeMarkup, enable)
  assert.match(activeMarkup, /com\.example\.fixture\.configuration/u)
  assert.match(activeMarkup, /fixture-device-rejection/u)
  assert.match(activeMarkup, /The device received a stale manifest/u)
})

test('the hero discloses remote controls outside the Overview tab body', () => {
  const detail = recordDetail({ platform: 'ios', modelFamily: 'iPad' })
  const markup = renderRecord(detail, '?tab=overview', [
    'fleet.read',
    'operations.create',
  ])
  const hero = markup.split('</header>')[0]
  assert.match(hero, /aria-expanded="false"[^>]*>Actions<\/button>/u)
  const actions = markup.match(
    /<div[^>]*hidden[^>]*data-enrolment-actions[^>]*>[\s\S]*?<\/section>/u,
  )
  assert.ok(actions)
  assert.match(actions[0], /Request inventory/u)
  assert.doesNotMatch(markup, /data-enrolment-section="device-actions"/u)
  const mac = renderRecord(recordDetail(), '?tab=overview')
  assert.match(mac, />Attributes<\/a>/u)
})

test('the hero keeps the device name and the ADE hardware name distinct', () => {
  const detail = recordDetail({ platform: 'ios', modelFamily: 'iPad' })
  detail.inventory = {
    status: 'observed',
    items: [
      {
        name: 'DeviceName',
        kind: 'string',
        state: 'reported',
        value: 'Test cart iPad',
        observedAt: '2026-10-13T09:00:00Z',
      },
    ],
  }
  const model = recordModel.enrolmentRecordModel(detail, undefined, {
    value: 'iPad Air (M3)',
    snapshotAt: '2026-10-13T08:00:00Z',
  })
  assert.equal(model.title, 'Test cart iPad')
  const subtitle = renderToStaticMarkup(
    createElement(MemoryRouter, null, model.subtitle),
  )
  assert.match(
    subtitle,
    /iPad Air \(M3\) \(Automated Device Enrolment snapshot, observed/u,
  )
})

test('a Mac record links to catalogue install and keeps package URL entry behind a closed disclosure', () => {
  const capabilities = ['fleet.read', 'operations.create', 'software.manage']
  const detail = recordDetail()
  const overview = renderRecord(detail, '?tab=overview', capabilities)
  assert.match(overview, /href="[^"]+\?tab=configuration[^"]*"/u)
  assert.doesNotMatch(overview, /aria-label="Install from catalogue"/u)
  const packages = '?tab=configuration&section=packages'
  const configuration = renderRecord(detail, packages, capabilities)
  assert.match(
    configuration,
    /data-enrolment-section="package-delivery"[\s\S]*?aria-label="Install from catalogue"/u,
  )
  assert.match(
    configuration,
    /<details><summary>Advanced: install from a package URL<\/summary><form aria-label="Deliver a signed package from a URL"/u,
  )
  assert.doesNotMatch(
    renderRecord(detail, packages),
    /aria-label="Install from catalogue"/u,
  )
  // An Operator installs approved software, but sends nothing from an address.
  const operator = renderRecord(detail, packages, roleCapabilities.operator)
  assert.match(operator, /aria-label="Install from catalogue"/u)
  assert.doesNotMatch(
    operator,
    /install from a package URL|aria-label="Fresh-Mac and BrewMDM agent delivery"/u,
  )
})

test('the iPhone enrolment Inventory separates component results from absent or unreadable DDM evidence', () => {
  const iphone = recordDetail({ platform: 'ios', modelFamily: 'iPhone' })
  const detail = {
    ...iphone,
    enrolment: { ...iphone.enrolment, supervised: true, osVersion: '27.2' },
  }
  const source = 'device.system.health'
  const fact = {
    path: source,
    source,
    value: {
      Camera: 'non-genuine',
      Display: 'pending-repair',
      Baseband: 'non-genuine',
      FaceID: 'ok',
      FixtureExtension: 'unknown-extension',
    },
    observedAt: '2026-10-13T01:23:45Z',
  }
  const show = (extra) =>
    renderRecord({ ...detail, ...extra }, '?tab=inventory')
  const populated = show({ declarativeStatus: 'observed', statusFacts: [fact] })
  assert.match(populated, /Typed device facts/)
  assert.match(populated, /<td[^>]*>Camera<\/td><td[^>]*>Non-genuine component/)
  assert.match(
    populated,
    /<td[^>]*>Display<\/td><td[^>]*>Restart needed to finish repair/,
  )
  assert.match(populated, /<td[^>]*>Face ID<\/td><td[^>]*>Operating normally/)
  assert.match(populated, /<td[^>]*>Baseband<\/td><td[^>]*>Unrecognised status/)
  assert.doesNotMatch(populated, /<td[^>]*>Touch ID</)
  assert.match(
    populated,
    /Raw declarative status[\s\S]*device\.system\.health[\s\S]*unknown-extension/,
  )
  assert.match(populated, /2026-10-13T01:23:45\.000Z/)

  const overview = renderRecord(detail, '?tab=overview')
  assert.match(overview, /href="[^"]+\?tab=inventory[^"]*"/)
  assert.doesNotMatch(overview, /Reported component health/)

  const empty = show({
    declarativeStatus: 'observed',
    statusFacts: [{ ...fact, value: {} }],
  })
  assert.match(empty, /No recognised components were reported/)
  assert.doesNotMatch(empty, /Operating normally/)
  const unreported = show({ declarativeStatus: 'observed' })
  assert.match(unreported, /Typed device facts/)
  assert.match(unreported, /No current system health report/)
  assert.doesNotMatch(unreported, /device\.system\.health|Operating normally/)
  const unavailable = show({ declarativeStatus: 'unavailable' })
  assert.match(unavailable, /No current system health report/)
  assert.doesNotMatch(unavailable, /device\.system\.health|Operating normally/)
  const unsupported = show({
    enrolment: { ...detail.enrolment, supervised: false },
  })
  assert.match(
    unsupported,
    /System health reporting is not supported for unsupervised enrolments/,
  )
  assert.doesNotMatch(unsupported, /Operating normally/)
  const failed = show({
    declarativeStatus: 'observed',
    statusFacts: [{ ...fact, value: null }],
  })
  assert.match(failed, /System health report unavailable or unreadable/)
  assert.doesNotMatch(failed, /Operating normally/)
})

test('an MDM-only iPad reaches profile delivery evidence from its Configuration tab', () => {
  const detail = recordDetail({ platform: 'ios', modelFamily: 'iPad' })
  const capabilities = ['fleet.read', 'operations.read', 'operations.create']
  assert.match(
    renderRecord(detail, '?tab=configuration', capabilities),
    /data-enrolment-section="profile-delivery"[\s\S]*?Loading profile delivery evidence/u,
  )
  assert.doesNotMatch(
    renderRecord(detail, '?tab=overview', capabilities),
    /Loading profile delivery evidence/u,
  )
  assert.doesNotMatch(
    renderRecord(detail, '?tab=configuration', ['fleet.read']),
    /Loading profile delivery evidence/u,
  )
})

test('the enrolment Configuration tab exposes the exact-profile history only with Operations read', () => {
  const detail = recordDetail()
  const capabilities = ['fleet.read', 'operations.read']
  assert.match(
    renderRecord(detail, '?tab=configuration', capabilities),
    /aria-label="Profile delivery history"/u,
  )
  assert.doesNotMatch(
    renderRecord(detail, '?tab=configuration', ['fleet.read']),
    /aria-label="Profile delivery history"/u,
  )
  assert.doesNotMatch(
    renderRecord(detail, '?tab=inventory', capabilities),
    /aria-label="Profile delivery history"/u,
  )
})

test("a managed Mac's Software tab shows its self-service requests", () => {
  const software = renderRecord(recordDetail(), '?tab=software', ['fleet.read'])
  assert.match(software, /data-enrolment-section="self-service-requests"/u)
  assert.match(software, /Self-service requests/u)
  const owned = renderRecord(
    recordDetail({ personallyOwned: true }),
    '?tab=software',
    ['fleet.read'],
  )
  assert.doesNotMatch(owned, /self-service-requests/u)
})

test('an iPad offers no Mac-only section and a User Enrollment device keeps its withheld panels withheld', () => {
  const ipad = recordModel
    .enrolmentRecordSections(
      recordDetail({
        platform: 'ios',
        modelFamily: 'iPad',
        installedApplications: installedApplicationsFixture,
      }),
    )
    .map((section) => section.id)
  assert.ok(!ipad.includes('recovery-lock'))
  assert.ok(!ipad.includes('local-admin'))
  assert.ok(!ipad.includes('package-delivery'))
  assert.ok(!ipad.includes('self-service-requests'))
  assert.ok(ipad.includes('installed-applications'))
  const owned = recordModel
    .enrolmentRecordSections(
      recordDetail({
        platform: 'ios',
        modelFamily: 'iPhone',
        personallyOwned: true,
      }),
    )
    .map((section) => section.id)
  for (const id of [
    'activation-lock',
    'recovery-lock',
    'local-admin',
    'package-delivery',
    'mdm-inventory',
  ])
    assert.ok(!owned.includes(id), id)
  assert.ok(owned.includes('ownership'))
})

test('Compliance carries the posture verdicts and exceptions', () => {
  const markup = renderRecord(recordDetail(), '?tab=compliance')
  assert.match(markup, /data-enrolment-section="posture"/)
  assert.match(markup, />Device posture<\/h2>/u)
  assert.doesNotMatch(markup, /Device posture detail/u)
})

test('an iPhone record offers the Settings actions the server lists, disabled with its reason', () => {
  const actions = [
    'device-name',
    'time-zone',
    'wallpaper',
    'data-roaming',
    'personal-hotspot',
    'bluetooth',
    'refresh-cellular-plans',
    'clear-restrictions-password',
  ].map((action) =>
    action === 'wallpaper'
      ? {
          action,
          available: false,
          reason: 'Requires a supervised iPhone or iPad.',
        }
      : { action, available: true, reason: null },
  )
  const detail = {
    ...recordDetail({ platform: 'ios', modelFamily: 'iPhone' }),
    settingsCommands: { actions },
  }
  const markup = renderRecord(detail)
  assert.match(markup, /aria-label="Device settings"/)
  for (const { action } of actions)
    assert.match(
      markup,
      new RegExp(`>${settingsCommandsModule.settingsCommandLabels[action]}<`),
    )
  // The Shared iPad actions appear only when the server lists them.
  const sharedActions = [
    'shared-device-configuration',
    'log-out-user',
    'delete-user',
    'app-analytics',
    'diagnostic-submission',
  ]
  for (const action of sharedActions)
    assert.ok(
      !markup.includes(settingsCommandsModule.settingsCommandLabels[action]),
    )
  const shared = renderRecord({
    ...recordDetail({ platform: 'ios', modelFamily: 'iPad' }),
    settingsCommands: {
      actions: [
        ...actions,
        ...sharedActions.map((action) => ({
          action,
          available: true,
          reason: null,
        })),
      ],
    },
  })
  for (const label of Object.values(
    settingsCommandsModule.settingsCommandLabels,
  ))
    assert.match(shared, new RegExp(`>${label}<`))
  assert.match(
    markup,
    /<button[^>]*disabled=""[^>]*aria-describedby="reason-settings-wallpaper"[^>]*>Set wallpaper<|<button[^>]*aria-describedby="reason-settings-wallpaper"[^>]*disabled=""[^>]*>Set wallpaper</,
  )
  assert.match(
    markup,
    /id="reason-settings-wallpaper">Requires a supervised iPhone or iPad\.</,
  )
  // Without the composed route the server sends null and nothing is offered.
  assert.doesNotMatch(
    renderRecord(recordDetail({ platform: 'ios', modelFamily: 'iPhone' })),
    /Device settings/,
  )
})

async function readRosterDetail(modelFamily, fields = {}) {
  const { createOwnerApiClient } =
    await server.ssrLoadModule('/src/admin-api.ts')
  const mac = modelFamily === 'Mac'
  const requests = []
  try {
    return await createOwnerApiClient({
      cookies: () => '__Host-brewmdm-csrf=test-csrf-token',
      fetch: async (path, init) => {
        requests.push([path, init.method])
        return Response.json({
          ...readDetailFixture,
          enrolment: {
            ...readDetailFixture.enrolment,
            enrolmentId,
            platform: mac ? 'macos' : 'ios',
            modelFamily,
          },
          installedApplications: mac ? null : installedApplicationsFixture,
          actions: readDetailFixture.actions.filter(
            ({ action }) => action !== 'lock' && action !== 'erase',
          ),
          ...fields,
        })
      },
    }).getMDMEnrolment(enrolmentId)
  } finally {
    assert.deepEqual(requests, [
      [`/api/v1/mdm/enrolments/${enrolmentId}`, 'GET'],
    ])
  }
}

function isInvalidRosterReply(error) {
  return (
    error instanceof ConsoleAPIError && error.cause.kind === 'invalid-response'
  )
}

test('FleetRead can reach the last observed Shared iPad roster through the Inventory tab', async () => {
  const { consoleRoutes } = await server.ssrLoadModule(
    '/src/app/route-manifest.ts',
  )
  const observedAt = '2026-10-14T08:00:00Z'
  const users = [
    {
      userName: 'fixture-z',
      isLoggedIn: false,
      hasDataToSync: true,
      dataQuotaBytes: '9007199254740993',
      dataUsedBytes: '0',
    },
    { userName: 'fixture-a' },
    { userName: 'fixture-z', isLoggedIn: true, dataUsedBytes: '1' },
  ]
  const read = readRosterDetail
  const render = (detail, tab) =>
    renderRecord(detail, tab, ['fleet.read'], 'auditor')
  const populated = await read('iPad', {
    inventoryAnswers: { UserList: observedAt },
    sharedIpadRoster: { observedAt, users },
  })
  const overview = render(populated, '?tab=overview')
  assert.doesNotMatch(overview, /Shared iPad roster/)
  const inventoryHref =
    /href="([^"]+\?tab=inventory)"[^>]*>Inventory<\/a>/.exec(overview)?.[1]
  assert.ok(inventoryHref)
  const inventoryLocation = new URL(inventoryHref, 'https://console.example')
  const matches = matchRoutes(consoleRoutes, inventoryLocation.pathname)
  assert.equal(matches?.at(-1)?.route.id, 'mdm-enrolment-detail')
  assert.equal(matches?.at(-1)?.params.enrolmentId, enrolmentId)

  const markup = render(populated, inventoryLocation.search)
  const roster = markup.match(
    /<h2>Shared iPad roster<\/h2>[\s\S]*?<\/section>/,
  )?.[0]
  assert.ok(roster)
  assert.match(
    roster,
    /[dD][aA][tT][eE][tT][iI][mM][eE]="2026-10-14T08:00:00\.000Z"/,
  )
  assert.doesNotMatch(roster, /<button|<form|<a\b/)
  const table = roster.match(
    /<caption[^>]*>Resident users at last observation<\/caption>[\s\S]*?<\/table>/,
  )?.[0]
  assert.ok(table)
  const rows = [...table.matchAll(/<tr[^>]*>([\s\S]*?)<\/tr>/g)]
    .map(([, row]) =>
      [...row.matchAll(/<td[^>]*>([^<]*)<\/td>/g)].map(([, cell]) => cell),
    )
    .filter((cells) => cells.length > 0)
  assert.deepEqual(rows, [
    ['fixture-z', 'No', 'Yes', '9007199254740993', '0'],
    [
      'fixture-a',
      'Not reported',
      'Not reported',
      'Not reported',
      'Not reported',
    ],
    ['fixture-z', 'Yes', 'Not reported', 'Not reported', '1'],
  ])

  const empty = render(
    await read('iPad', { sharedIpadRoster: { observedAt, users: [] } }),
    inventoryLocation.search,
  )
  assert.match(
    empty,
    /<h2>Shared iPad roster<\/h2>[\s\S]*?[dD][aA][tT][eE][tT][iI][mM][eE]="2026-10-14T08:00:00\.000Z"[\s\S]*?reported no resident users/,
  )
  const unavailable = render(
    await read('iPad', {
      inventoryAnswers: { UserList: null },
      sharedIpadRoster: { observedAt: null, users: null },
    }),
    inventoryLocation.search,
  )
  assert.match(
    unavailable,
    /<h2>Shared iPad roster<\/h2><p>No valid roster has been observed/,
  )
  assert.doesNotMatch(
    unavailable,
    /reported no resident users|Resident users at last observation/,
  )
  for (const nonshared of [
    await read('Mac', { inventoryAnswers: { UserList: observedAt } }),
    await read('iPad'),
  ]) {
    const inventory = render(nonshared, inventoryLocation.search)
    assert.match(inventory, /<h2>MDM inventory<\/h2>/)
    assert.doesNotMatch(inventory, /Shared iPad roster/)
  }
  for (const sharedIpadRoster of [
    { observedAt: null, users: [] },
    { observedAt, users: null },
    { observedAt: '2026-10-14T08:00:00+01:00', users: [] },
    { observedAt, users: [{ userName: 'fixture-a', dataUsedBytes: 0 }] },
    { observedAt, users: [{ userName: 'fixture-a', dataQuotaBytes: '-1' }] },
    { observedAt, users: [{ userName: 'fixture-a', isLoggedIn: null }] },
  ])
    await assert.rejects(
      read('iPad', { sharedIpadRoster }),
      isInvalidRosterReply,
    )
  await assert.rejects(
    read('iPad', {
      inventoryAnswers: { UserList: '2026-10-15T08:00:00Z' },
      sharedIpadRoster: { observedAt, users },
    }),
    isInvalidRosterReply,
  )
})

const canonicalRosterUser = {
  userName: 'fixture-a',
  dataQuotaBytes: '18446744073709551615',
  dataUsedBytes: '0',
}

function observedRosterReply(user) {
  const observedAt = '2026-10-14T08:00:00Z'
  return {
    inventoryAnswers: { UserList: observedAt },
    sharedIpadRoster: { observedAt, users: [user] },
  }
}

test('Shared iPad roster detail preserves uint64 strings', async () => {
  const reply = observedRosterReply(canonicalRosterUser)
  const detail = await readRosterDetail('iPad', reply)
  assert.deepEqual(detail.sharedIpadRoster, reply.sharedIpadRoster)
})

for (const [scenario, modelFamily, user] of [
  ['a roster on a Mac', 'Mac', canonicalRosterUser],
  ['leading zeroes', 'iPad', { ...canonicalRosterUser, dataUsedBytes: '01' }],
  [
    'uint64 overflow',
    'iPad',
    { ...canonicalRosterUser, dataQuotaBytes: '18446744073709551616' },
  ],
]) {
  test(`Shared iPad roster detail rejects ${scenario}`, async () => {
    await assert.rejects(
      readRosterDetail(modelFamily, observedRosterReply(user)),
      isInvalidRosterReply,
    )
  })
}

test('the iPad record accepts the delegated Settings offers without Owner-only commands', async () => {
  const { createOwnerApiClient } =
    await server.ssrLoadModule('/src/admin-api.ts')
  const actions = [
    'device-name',
    'time-zone',
    'wallpaper',
    'data-roaming',
    'personal-hotspot',
    'bluetooth',
  ].map((action) => ({ action, available: true, reason: null }))
  const read = (offers) =>
    createOwnerApiClient({
      cookies: () => '__Host-brewmdm-csrf=test-csrf-token',
      fetch: async () =>
        Response.json({
          ...readDetailFixture,
          enrolment: {
            ...readDetailFixture.enrolment,
            enrolmentId,
            platform: 'ios',
            modelFamily: 'iPad',
          },
          settingsCommands: { actions: offers },
        }),
    }).getMDMEnrolment(enrolmentId)
  const markup = renderRecord(await read(actions), '', [
    'fleet.read',
    'mdm.remote-operations',
  ])
  assert.equal(enabledButtons(markup, 'Set device name'), 1)
  for (const reserved of [
    'refresh-cellular-plans',
    'clear-restrictions-password',
  ]) {
    assert.ok(
      !markup.includes(settingsCommandsModule.settingsCommandLabels[reserved]),
    )
  }
  const sharedOffers = [
    ...actions,
    { ...actions[0], action: 'shared-device-configuration' },
    { ...actions[0], action: 'app-analytics' },
    {
      action: 'diagnostic-submission',
      available: false,
      reason: 'Issued access rights do not permit this action.',
    },
  ]
  const sharedMarkup = renderRecord(await read(sharedOffers), '', [
    'fleet.read',
    'mdm.remote-operations',
  ])
  assert.equal(enabledButtons(sharedMarkup, 'Set app analytics sharing'), 1)
  assert.equal(enabledButtons(sharedMarkup, 'Set diagnostic submission'), 0)
  await assert.rejects(read(sharedOffers.slice(0, -1)))
  await assert.rejects(read(actions.slice(1)))
  await assert.rejects(
    read([
      ...actions,
      { ...actions[0], action: 'clear-restrictions-password' },
    ]),
  )
})

test('the Mac record accepts only the device-name Settings offer', async () => {
  const { createOwnerApiClient } =
    await server.ssrLoadModule('/src/admin-api.ts')
  const read = (actions, fields = {}) =>
    createOwnerApiClient({
      cookies: () => '__Host-brewmdm-csrf=test-csrf-token',
      fetch: async () =>
        Response.json({
          ...readDetailFixture,
          enrolment: {
            ...readDetailFixture.enrolment,
            enrolmentId,
            platform: 'macos',
            modelFamily: 'Mac',
            ade: true,
          },
          installedApplications: null,
          settingsCommands: { actions },
          ...fields,
        }),
    }).getMDMEnrolment(enrolmentId)
  const available = { action: 'device-name', available: true, reason: null }
  const detail = await read([available])
  assert.equal(enabledButtons(renderRecord(detail), 'Set device name'), 1)
  const denied = {
    ...available,
    available: false,
    reason: 'Issued access rights do not permit this action.',
  }
  assert.equal(
    enabledButtons(renderRecord(await read([denied])), 'Set device name'),
    0,
  )
  await assert.rejects(read([{ ...available, action: 'wallpaper' }]))
  const identity = { state: 'current', expiresAt: '2027-10-13T12:00:00Z' }
  const observedAt = '2026-10-13T12:00:00Z'
  const named = await read([available], {
    intendedDeviceName: 'Intended Mac',
    identity,
    inventoryAnswers: { DeviceInformation: observedAt },
    inventory: {
      status: 'observed',
      items: [
        {
          name: 'DeviceName',
          kind: 'string',
          state: 'reported',
          value: 'Observed Mac',
          observedAt,
        },
        {
          name: 'BatteryLevel',
          kind: 'number',
          state: 'reported',
          value: 0,
          observedAt,
        },
        {
          name: 'HostName',
          kind: 'string',
          state: 'reported',
          value: 'observed-mac',
          observedAt,
        },
      ],
    },
  })
  assert.deepEqual(named.identity, identity)
  assert.equal(named.inventoryAnswers.DeviceInformation, observedAt)
  assert.equal(recordModel.enrolmentRecordModel(named).title, 'Observed Mac')
  const markup = renderRecord(named)
  assert.match(markup, /Intended Mac \(ADE naming template\)/)
})

test('the record shows how a managed migration was released', async () => {
  const { createOwnerApiClient } =
    await server.ssrLoadModule('/src/admin-api.ts')
  const read = (managedMigration) =>
    createOwnerApiClient({
      cookies: () => '__Host-brewmdm-csrf=test-csrf-token',
      fetch: async () =>
        Response.json({
          ...readDetailFixture,
          enrolment: { ...readDetailFixture.enrolment, enrolmentId },
          ...(managedMigration === undefined ? {} : { managedMigration }),
        }),
    }).getMDMEnrolment(enrolmentId)
  const movedAt = '2026-12-01T09:00:00Z'
  const releasedAt = '2026-12-01T09:20:00Z'
  assert.doesNotMatch(renderRecord(await read()), /Setup at release/)
  for (const [releaseOutcome, time, text] of [
    [null, null, 'Still held in Setup Assistant'],
    ['ready', releasedAt, 'Complete'],
    ['incomplete', releasedAt, 'Incomplete, the hold limit was reached'],
  ]) {
    const markup = renderRecord(
      await read({ movedAt, releaseOutcome, releasedAt: time }),
    )
    assert.match(markup, /Moved by managed migration/)
    assert.ok(markup.includes(`<dt>Setup at release</dt><dd>${text}</dd>`))
  }
  for (const refused of [
    { movedAt, releaseOutcome: 'ready', releasedAt: null },
    { movedAt, releaseOutcome: null, releasedAt },
    { movedAt, releaseOutcome: 'limit', releasedAt },
  ])
    await assert.rejects(read(refused))
})

test('the record shows what the enrolment settings did', async () => {
  const { createOwnerApiClient } =
    await server.ssrLoadModule('/src/admin-api.ts')
  const read = (fields, platform = 'ios') =>
    createOwnerApiClient({
      cookies: () => '__Host-brewmdm-csrf=test-csrf-token',
      fetch: async () =>
        Response.json({
          ...readDetailFixture,
          enrolment: {
            ...readDetailFixture.enrolment,
            enrolmentId,
            platform,
            modelFamily: platform === 'ios' ? 'iPhone' : 'Mac',
          },
          ...fields,
        }),
    }).getMDMEnrolment(enrolmentId)
  assert.doesNotMatch(
    renderRecord(await read({})),
    /Activation Lock at enrolment/,
  )
  for (const [activationLockAtEnrolment, text] of [
    ['pending', 'Not answered yet'],
    ['enabled', 'Locked to the organisation'],
    ['refused', 'Apple refused the lock'],
    ['unknown', 'Apple gave no confirmed answer'],
    ['unavailable', 'Not requested before release'],
  ])
    assert.ok(
      renderRecord(await read({ activationLockAtEnrolment })).includes(
        `<dt>Activation Lock at enrolment</dt><dd>${text}</dd>`,
      ),
      activationLockAtEnrolment,
    )
  await assert.rejects(read({ activationLockAtEnrolment: 'locked' }))
  await assert.rejects(read({ activationLockAtEnrolment: null }))
  await assert.rejects(read({ activationLockAtEnrolment: 'enabled' }, 'macos'))

  const zone = { timeZone: 'Europe/London', state: 'accepted', reason: null }
  assert.doesNotMatch(renderRecord(await read({})), /Time zone at enrolment/)
  for (const [timeZoneAtEnrolment, text] of [
    [{ ...zone, state: 'pending' }, 'not answered yet'],
    [zone, 'accepted by the device'],
    [{ ...zone, state: 'unknown' }, 'no confirmed answer'],
    [
      { ...zone, state: 'refused', reason: 'It was refused.' },
      'It was refused.',
    ],
  ])
    assert.ok(
      renderRecord(await read({ timeZoneAtEnrolment })).includes(
        `<dt>Time zone at enrolment</dt><dd>Europe/London: ${text}</dd>`,
      ),
      text,
    )
  for (const refused of [
    { ...zone, state: 'applied' },
    { ...zone, state: 'refused' },
    { ...zone, reason: 'Not refused.' },
    null,
  ])
    await assert.rejects(read({ timeZoneAtEnrolment: refused }))
  await assert.rejects(read({ timeZoneAtEnrolment: zone }, 'macos'))
})

test('each Settings action builds only its own closed request', () => {
  const { settingsCommandRequest, clearRestrictionsConfirmationPhrase } =
    settingsCommandsModule
  const values = {
    deviceName: '  Lab iPhone ',
    timeZone: 'Europe/London',
    image: 'iVBORw0KGgo=',
    screen: 'lock',
    enabled: true,
    esimServerUrl: 'https://carrier.example.test/esim',
    confirmation: clearRestrictionsConfirmationPhrase(enrolmentId),
  }
  assert.deepEqual(settingsCommandRequest('device-name', values), {
    command: 'Settings',
    item: 'DeviceName',
    deviceName: 'Lab iPhone',
  })
  assert.deepEqual(settingsCommandRequest('time-zone', values), {
    command: 'Settings',
    item: 'TimeZone',
    timeZone: 'Europe/London',
  })
  assert.deepEqual(settingsCommandRequest('wallpaper', values), {
    command: 'Settings',
    item: 'Wallpaper',
    image: 'iVBORw0KGgo=',
    screen: 'lock',
  })
  assert.deepEqual(settingsCommandRequest('personal-hotspot', values), {
    command: 'Settings',
    item: 'PersonalHotspot',
    enabled: true,
  })
  assert.deepEqual(settingsCommandRequest('bluetooth', values), {
    command: 'Settings',
    item: 'Bluetooth',
    enabled: true,
  })
  assert.deepEqual(settingsCommandRequest('refresh-cellular-plans', values), {
    command: 'RefreshCellularPlans',
    esimServerUrl: 'https://carrier.example.test/esim',
  })
  assert.deepEqual(
    settingsCommandRequest('clear-restrictions-password', values),
    {
      command: 'ClearRestrictionsPassword',
      confirmation: `CLEAR RESTRICTIONS PASSWORD ${enrolmentId}`,
    },
  )
  const empty = {
    ...values,
    deviceName: ' ',
    timeZone: '',
    image: '',
    esimServerUrl: 'http://carrier.example.test/',
  }
  for (const action of [
    'device-name',
    'time-zone',
    'wallpaper',
    'refresh-cellular-plans',
  ])
    assert.equal(settingsCommandRequest(action, empty), null)
})

test('Shared iPad requests send only the fields set, within Apple ranges', () => {
  const { settingsCommandRequest, emptySharedDeviceForm } =
    settingsCommandsModule
  const base = {
    deviceName: '',
    timeZone: '',
    image: '',
    screen: 'both',
    enabled: false,
    esimServerUrl: '',
    confirmation: '',
  }
  const configure = (fields) =>
    settingsCommandRequest('shared-device-configuration', {
      ...base,
      sharedDevice: { ...emptySharedDeviceForm, ...fields },
    })
  assert.deepEqual(
    configure({
      residentUsers: '8',
      userSessionTimeoutSeconds: '0',
      temporarySessionOnly: 'true',
      managedAppleAccountDomains: 'school.example, staff.school.example',
      passcodeLockGracePeriodSeconds: '300',
      autoLockTimeSeconds: '120',
    }),
    {
      command: 'Settings',
      item: 'SharedDeviceConfiguration',
      sharedDevice: {
        residentUsers: 8,
        userSessionTimeoutSeconds: 0,
        temporarySessionOnly: true,
        managedAppleAccountDomains: ['school.example', 'staff.school.example'],
        passcodeLockGracePeriodSeconds: 300,
        autoLockTimeSeconds: 120,
      },
    },
  )
  for (const [authenticatedGuest, guestPasswordAsPasscode, expected] of [
    ['true', '', { enabled: true }],
    [
      'true',
      'true',
      { enabled: true, useManagedAccountPasswordAsDevicePasscode: true },
    ],
    [
      'true',
      'false',
      { enabled: true, useManagedAccountPasswordAsDevicePasscode: false },
    ],
    ['false', 'true', { enabled: false }],
  ]) {
    assert.deepEqual(
      configure({ authenticatedGuest, guestPasswordAsPasscode }),
      {
        command: 'Settings',
        item: 'SharedDeviceConfiguration',
        sharedDevice: { authenticatedTemporarySession: expected },
      },
    )
  }
  for (const invalid of [
    {},
    { guestPasswordAsPasscode: 'true' },
    { userSessionTimeoutSeconds: '29' },
    { autoLockTimeSeconds: '119' },
    { autoLockTimeSeconds: '0' },
    { residentUsers: '-1' },
    { residentUsers: '2.5' },
    { quotaSizeMegabytes: '2147483648' },
    { passcodeLockGracePeriodSeconds: '14401' },
    { managedAppleAccountDomains: 'localhost' },
    { managedAppleAccountDomains: 'school.example School.Example' },
  ])
    assert.equal(configure(invalid), null, JSON.stringify(invalid))
  assert.deepEqual(settingsCommandRequest('log-out-user', base), {
    command: 'LogOutUser',
  })
  assert.deepEqual(
    settingsCommandRequest('delete-user', {
      ...base,
      userName: ' student@school.example ',
    }),
    {
      command: 'DeleteUser',
      userName: 'student@school.example',
      forceDeletion: false,
    },
  )
  assert.deepEqual(
    settingsCommandRequest('delete-user', {
      ...base,
      userName: 'ignored',
      deleteAllUsers: true,
      forceDeletion: true,
    }),
    { command: 'DeleteUser', deleteAllUsers: true, forceDeletion: true },
  )
  assert.equal(
    settingsCommandRequest('delete-user', { ...base, userName: '  ' }),
    null,
  )
})

test('Settings input bounds come from the settings limits file, not literals', () => {
  const limits = JSON.parse(
    readFileSync(
      new URL('../../../../api/mdm-settings-limits.v1.json', import.meta.url),
      'utf8',
    ),
  )
  assert.deepEqual(settingsCommandsModule.settingsCommandLimits, {
    deviceNameBytes: limits.deviceNameUtf8Bytes,
    timeZoneBytes: limits.timeZoneAsciiBytes,
    wallpaperBytes: limits.wallpaperImageBytes,
    esimServerUrlBytes: limits.esimServerUrlAsciiBytes,
    confirmationBytes: limits.confirmationAsciiBytes,
    userNameBytes: limits.userNameUtf8Bytes,
    sharedDeviceIntegerMaximum: limits.sharedDeviceIntegerMaximum,
    sessionTimeoutMinimumSeconds:
      limits.sharedDeviceSessionTimeoutMinimumSeconds,
    autoLockMinimumSeconds: limits.sharedDeviceAutoLockMinimumSeconds,
    passcodeGracePeriodMaximumSeconds:
      limits.sharedDevicePasscodeGracePeriodMaximumSeconds,
    domainCount: limits.managedAppleAccountDomainCount,
    domainBytes: limits.managedAppleAccountDomainAsciiBytes,
  })
  const source = readFileSync(
    new URL('./settings-commands.tsx', import.meta.url),
    'utf8',
  )
  assert.doesNotMatch(source, /maxLength=\{\d/)
  assert.doesNotMatch(source, /\bfile\.size\s*>\s*[\d(]/)
  assert.doesNotMatch(source, /\b(?:2 \* 1024|2097152|2048|255)\b/)
})

test('only the newest wallpaper read may update state, after a new selection or a dialog reset', async () => {
  const { createReadGuard } = settingsCommandsModule
  const slow = (value, ms) =>
    new Promise((resolve) => setTimeout(() => resolve(value), ms))
  const applied = []
  const guard = createReadGuard()
  const read = (promise) => {
    const isCurrent = guard.begin()
    return promise.then((value) => {
      if (isCurrent()) applied.push(value)
    })
  }
  // A slow first read resolving after a second selection is dropped.
  await Promise.all([read(slow('first', 30)), read(slow('second', 1))])
  assert.deepEqual(applied, ['second'])
  // A read resolving after the dialog reset is dropped.
  applied.length = 0
  const pending = read(slow('stale', 10))
  guard.invalidate()
  await pending
  assert.deepEqual(applied, [])
  // A selection cleared or refused before any read still supersedes an
  // earlier read (begin runs on every change event).
  const earlier = read(slow('earlier', 10))
  guard.begin()
  await earlier
  assert.deepEqual(applied, [])
})

// #1597 AC4: the device page lists certificates on the Inventory tab with
// their expiry state, for a Mac and for a User Enrollment device alike.
test('the Inventory tab lists device certificates with their expiry state', () => {
  for (const detail of [
    recordDetail(),
    recordDetail({
      platform: 'ios',
      modelFamily: 'iPhone',
      personallyOwned: true,
    }),
  ]) {
    const sections = recordModel.enrolmentRecordSections(detail)
    assert.deepEqual(
      sections.find((section) => section.id === 'certificates'),
      { id: 'certificates', tab: 'inventory' },
    )
  }
  const markup = renderRecord(recordDetail(), '?tab=inventory')
  assert.match(markup, /data-enrolment-section="certificates"/)
  assert.match(
    markup,
    /4 certificates: 1 expired, 1 expiring soon, 1 valid, 1 unreadable\./,
  )
  assert.match(markup, /Expiring soon means within 30 days\./)
  const detail = recordDetail()
  const expired = detail.certificates.items.find(
    (item) => item.expiry === 'expired',
  )
  assert.ok(expired)
  const single = renderRecord(
    {
      ...detail,
      certificates: {
        ...detail.certificates,
        items: [expired],
      },
    },
    '?tab=inventory',
  )
  assert.match(
    single,
    /1 certificate: 1 expired, 0 expiring soon, 0 valid, 0 unreadable\./,
  )
  for (const text of [
    'Example Wi-Fi identity',
    'Expired',
    'Expiring soon',
    'Valid',
    'Unreadable',
    'Declarative status (com.example.wifi)',
  ])
    assert.ok(markup.includes(text), text)
  const unavailable = renderRecord(
    {
      ...recordDetail(),
      certificates: {
        status: 'unavailable',
        expiryWarningSeconds: 2592000,
        evaluatedAt: null,
        items: [],
      },
    },
    '?tab=inventory',
  )
  assert.match(unavailable, /No certificate report is available yet\./)
})

test('the Inventory tab identifies the source, unit and time for storage', () => {
  const markup = renderRecord(
    {
      ...recordDetail(),
      inventory: {
        status: 'observed',
        items: [
          {
            name: 'AvailableDeviceCapacity',
            kind: 'gigabytes',
            state: 'reported',
            value: 491.66303232,
            observedAt: '2026-10-13T11:00:00Z',
          },
          {
            name: 'DeviceCapacity',
            kind: 'gigabytes',
            state: 'reported',
            value: 512,
            observedAt: '2026-10-13T11:00:00Z',
          },
          {
            name: 'BuildVersion',
            kind: 'string',
            state: 'reported',
            value: '26A123',
            observedAt: '2026-10-13T11:00:00Z',
          },
        ],
      },
    },
    '?tab=inventory',
  )
  const inventory = markup
    .split('data-enrolment-section="mdm-inventory"')[1]
    .split('data-enrolment-section="certificates"')[0]
  assert.match(inventory, /acknowledged Device Information/)
  assert.match(inventory, /Available storage[\s\S]*?>491\.7 GB of 512 GB<\/p>/)
  assert.match(inventory, /OS build[\s\S]*?>26A123<\/p>/)
  assert.doesNotMatch(inventory, /491\.66303232|BuildVersion/u)
  assert.equal(
    inventory.match(/dateTime="2026-10-13T11:00:00\.000Z"/gi)?.length,
    2,
  )
})

// Review of #1597: a truncated certificate list says it may be incomplete.
test('a truncated certificate list says it may be incomplete', () => {
  const detail = recordDetail()
  assert.doesNotMatch(
    renderRecord(detail, '?tab=inventory'),
    /may be incomplete/,
  )
  const truncated = renderRecord(
    { ...detail, certificates: { ...detail.certificates, truncated: true } },
    '?tab=inventory',
  )
  assert.match(truncated, /this list may be incomplete\./)
})

test('Shared iPad inventory distinguishes guest sign-in from use of the account password', () => {
  const detail = recordDetail({ platform: 'ios', modelFamily: 'iPad' })
  const items = [
    { name: 'AuthenticatedTemporarySession', value: true },
    { name: 'UseManagedAccountPasswordAsDevicePasscode', value: false },
  ].map((item) => ({
    ...item,
    kind: 'boolean',
    state: 'reported',
    observedAt: '2026-12-16T04:05:06Z',
  }))
  const markup = renderRecord(
    { ...detail, inventory: { status: 'observed', items } },
    '?tab=inventory',
  )
  assert.match(markup, /Authenticated Guest Mode<\/h3><p>Yes<\/p>/u)
  assert.match(
    markup,
    /Managed Apple Account password used as guest passcode<\/h3><p>No<\/p>/u,
  )
  assert.doesNotMatch(
    renderRecord(detail, '?tab=inventory'),
    /Authenticated Guest Mode/u,
  )
})

test('Inventory keeps the backup date separate from when the device answered', () => {
  const detail = recordDetail({ platform: 'ios', modelFamily: 'iPad' })
  const observedAt = '2026-02-03T04:05:06Z'
  const backup = '2026-02-02T03:04:05Z'
  const items = [
    { name: 'BatteryLevel', kind: 'number', value: 0 },
    { name: 'IsCloudBackupEnabled', kind: 'boolean', value: false },
    { name: 'LastCloudBackupDate', kind: 'date', value: backup },
  ].map((item) => ({ ...item, state: 'reported', observedAt }))
  const markup = renderRecord(
    { ...detail, inventory: { status: 'observed', items } },
    '?tab=inventory',
  )
  assert.match(markup, />0%<\/p>/)
  assert.match(markup, />Disabled<\/p>/)
  assert.match(
    markup,
    new RegExp(`<time[^>]+datetime="${new Date(backup).toISOString()}"`, 'i'),
  )
  assert.match(
    markup,
    new RegExp(
      `<time[^>]+datetime="${new Date(observedAt).toISOString()}"`,
      'i',
    ),
  )
  assert.doesNotMatch(
    renderRecord(detail, '?tab=inventory'),
    /0%<\/p>|Disabled<\/p>/,
  )
})

test('a later typed OS fact supersedes the older MDM inventory answer', () => {
  const fact = (statusItem, value, observedAt) => ({
    statusItem,
    kind: 'string',
    state: value === null ? 'unreported' : 'reported',
    observedAt,
    reportId: null,
    value,
  })
  const detail = {
    deviceFacts: {
      items: [
        fact('device.operating-system.version', '27.3', '2026-11-28T09:00:00Z'),
        fact('device.operating-system.build-version', null, null),
      ],
    },
  }
  assert.deepEqual(
    recordModel.supersedingTypedFact(
      detail,
      'OSVersion',
      '2026-11-09T10:00:00Z',
    ),
    { value: '27.3', observedAt: '2026-11-28T09:00:00Z' },
  )
  // An inventory answer newer than the typed fact stands; so does an unreported fact.
  assert.equal(
    recordModel.supersedingTypedFact(
      detail,
      'OSVersion',
      '2026-11-29T00:00:00Z',
    ),
    null,
  )
  assert.equal(
    recordModel.supersedingTypedFact(
      detail,
      'BuildVersion',
      '2026-11-09T10:00:00Z',
    ),
    null,
  )
  assert.equal(
    recordModel.supersedingTypedFact(
      detail,
      'IsMDMLostModeEnabled',
      '2026-11-09T10:00:00Z',
    ),
    null,
  )
})

test('issued profiles name the Owner, the agent credential that acted and what became of each', async () => {
  const { IssuedProfilesTable, profileIssuerText } = await server.ssrLoadModule(
    '/src/features/mdm-enrolments/IssuedProfilesSection.tsx',
  )
  const row = (overrides) => ({
    issuanceId: '44444444-4444-4444-8444-444444444444',
    issuedAt: '2026-11-30T12:00:00Z',
    expiresAt: '2026-11-30T12:15:00Z',
    state: 'unused',
    issuedByOwnerUserId: '33333333-3333-4333-8333-333333333333',
    issuedByOwnerName: 'Example Owner',
    credential: null,
    ...overrides,
  })
  const agent = row({
    issuanceId: '55555555-5555-4555-8555-555555555555',
    state: 'withdrawn',
    credential: {
      id: '66666666-6666-4666-8666-666666666666',
      name: 'mac builder',
    },
  })
  assert.equal(profileIssuerText(row({})), 'Example Owner')
  assert.equal(
    profileIssuerText(agent),
    'Example Owner, through agent credential mac builder',
  )
  assert.equal(
    profileIssuerText(row({ issuedByOwnerName: null })),
    '33333333-3333-4333-8333-333333333333',
  )
  const markup = renderToStaticMarkup(
    createElement(IssuedProfilesTable, { profiles: [row({}), agent] }),
  )
  assert.match(markup, /through agent credential mac builder/u)
  assert.match(markup, /Not used yet/u)
  assert.match(markup, /Withdrawn/u)
})

test('the Software tab reaches the Apps and Books install outcomes, except on a personally owned Mac', () => {
  const software = renderRecord(recordDetail(), '?tab=software', ['fleet.read'])
  assert.match(software, /data-enrolment-section="app-installs"/u)
  assert.match(software, /Apps and Books installs/u)
  const owned = recordModel
    .enrolmentRecordSections(recordDetail({ personallyOwned: true }))
    .map((section) => section.id)
  assert.ok(!owned.includes('app-installs'))
  const phone = recordModel
    .enrolmentRecordSections(
      recordDetail({
        platform: 'ios',
        modelFamily: 'iPhone',
        personallyOwned: true,
      }),
    )
    .map((section) => section.id)
  assert.ok(phone.includes('app-installs'))
})

test('the Software tab reaches App Auto-Patch on an active, company-owned Mac', () => {
  const software = renderRecord(recordDetail(), '?tab=software', ['fleet.read'])
  assert.match(software, /data-enrolment-section="app-auto-patch"/u)
  assert.match(software, /<h2[^>]*>App Auto-Patch<\/h2>/u)
  const mac = recordDetail()
  for (const other of [
    recordDetail({ platform: 'ios', modelFamily: 'iPad' }),
    recordDetail({ personallyOwned: true }),
    { ...mac, enrolment: { ...mac.enrolment, enrolmentType: 'user' } },
    { ...mac, enrolment: { ...mac.enrolment, state: 'retired' } },
  ])
    assert.ok(
      !recordModel
        .enrolmentRecordSections(other)
        .some(({ id }) => id === 'app-auto-patch'),
    )
})

test('a Mac record reaches setup tasks on Overview and fresh-Mac Homebrew delivery on Configuration', () => {
  const detail = recordDetail()
  const overview = renderRecord(detail, '?tab=overview', ['fleet.read'])
  assert.match(
    overview,
    /data-enrolment-section="setup-progress"[\s\S]*?Setup tasks/u,
  )
  const packages = '?tab=configuration&section=packages'
  const configuration = renderRecord(detail, packages, [
    'fleet.read',
    'operations.create',
    'software.manage',
    'governance.read',
  ])
  assert.match(
    configuration,
    /data-enrolment-section="package-delivery"[\s\S]*?aria-label="Fresh-Mac and BrewMDM agent delivery"/u,
  )
  assert.match(
    configuration,
    /href="\/settings\/features#setting-mdm\.homebrewInstaller\.pin"/u,
  )
  assert.doesNotMatch(
    renderRecord(detail, packages, ['fleet.read']),
    /aria-label="Fresh-Mac and BrewMDM agent delivery"/u,
  )
})

test('the enrolment record carries the beta policy with its serial number filled in', () => {
  const base = recordDetail()
  const detail = {
    ...base,
    enrolment: { ...base.enrolment, serialNumber: 'SYNTHETICBETA01' },
  }
  const configuration = renderRecord(
    detail,
    '?tab=configuration&section=packages',
  )
  assert.match(configuration, /data-enrolment-section="beta-policy"/)
  assert.match(configuration, /Serial number (<!-- -->)?SYNTHETICBETA01/)
  assert.doesNotMatch(configuration, /Device serial number/)
  assert.doesNotMatch(
    renderRecord(
      detail,
      '?tab=configuration&section=packages',
      ['fleet.read'],
      'reader',
    ),
    /Apple beta policy/,
  )
})

test('configuration selects one addressable section and activity keeps its group jump links', () => {
  const full = recordDetail({
    installedApplications: installedApplicationsFixture,
  })
  const sections = recordModel.enrolmentRecordSections(full)
  for (const [tab, groups] of Object.entries(
    recordModel.enrolmentRecordGroups,
  )) {
    const members = groups.flatMap((group) => group.sections)
    for (const section of sections.filter((item) => item.tab === tab))
      assert.ok(members.includes(section.id), `${section.id} has no group`)
  }

  const configuration = renderRecord(full, '?tab=configuration')
  assert.match(configuration, /aria-label="Configuration sections"/u)
  const mountedGroups = (markup) =>
    [...markup.matchAll(/id="record-group-([^"]+)"/gu)].map(([, id]) => id)
  assert.deepEqual(mountedGroups(configuration), ['assignments'])
  for (const { id, title } of recordModel.enrolmentRecordGroups.configuration) {
    assert.match(
      configuration,
      new RegExp(
        `<a[^>]*href="/devices/enrolments/${enrolmentId}\\?tab=configuration&amp;section=${id}"[^>]*>${title}</a>`,
        'u',
      ),
    )
    assert.deepEqual(
      mountedGroups(renderRecord(full, `?tab=configuration&section=${id}`)),
      [id],
    )
  }

  const activity = renderRecord(full, '?tab=activity')
  for (const { id, title } of recordModel.enrolmentRecordGroups.activity) {
    assert.match(activity, new RegExp(`id="record-group-${id}"`, 'u'))
    assert.match(
      activity,
      new RegExp(`<a href="#record-group-${id}">${title}</a>`, 'u'),
    )
  }
  assert.doesNotMatch(
    renderRecord(full, '?tab=overview'),
    /record-group-|On this tab/u,
  )

  const personal = recordDetail({ personallyOwned: true })
  for (const id of ['packages', 'recovery']) {
    const markup = renderRecord(personal, `?tab=configuration&section=${id}`)
    assert.deepEqual(mountedGroups(markup), ['assignments'])
    const links = markup.match(
      /<nav[^>]*aria-label="Configuration sections"[^>]*>[\s\S]*?<\/nav>/u,
    )?.[0]
    assert.ok(links)
    assert.doesNotMatch(links, /href="[^"]+section=(packages|recovery)"/u)
  }
})

test('a revealed password warns when the Mac has not confirmed a change', () => {
  const render = (state, label) =>
    renderToStaticMarkup(
      createElement(RevealedPasswordVersion, {
        version: 'example',
        state,
        label,
      }),
    )
  const uncertain = render('uncertain', 'Uncertain')
  assert.match(uncertain, /state uncertain/)
  assert.match(uncertain, /Mac may hold either password/)
  assert.doesNotMatch(uncertain, /state current/)
  assert.doesNotMatch(render('current', 'Current'), /either password/)
})

test('an enrolment shows a single actionable check-in warning until recovery', () => {
  const detail = recordDetail()
  for (const [checkInWarning, cause] of [
    ['certificate', /certificate/u],
    ['request', /repeatedly/u],
  ]) {
    const html = renderRecord({ ...detail, checkInWarning })
    assert.equal(html.match(/Check-in refused/gu)?.length, 1)
    assert.match(html, cause)
    assert.match(html, /next successful check-in/u)
  }
  assert.doesNotMatch(renderRecord(detail), /Check-in refused/u)
})

test('the device detail client accepts only known check-in warning reasons', async () => {
  const detail = await readRosterDetail('Mac', {
    checkInWarning: 'certificate',
  })
  assert.equal(detail.checkInWarning, 'certificate')
  for (const checkInWarning of ['signature', 'unknown', null, true]) {
    await assert.rejects(
      readRosterDetail('Mac', { checkInWarning }),
      isInvalidRosterReply,
    )
  }
})

test('the linked device inventory also shows the check-in warning', async () => {
  const { MDMInventory } = await server.ssrLoadModule(
    '/src/features/mdm-enrolments/MDMEnrolmentDetailPage.tsx',
  )
  const detail = { ...recordDetail(), checkInWarning: 'certificate' }
  const markup = renderToStaticMarkup(createElement(MDMInventory, { detail }))
  assert.equal(markup.match(/Check-in refused/gu)?.length, 1)
  assert.equal(
    renderRecord(detail, '?tab=inventory').match(/Check-in refused/gu)?.length,
    1,
  )
})
