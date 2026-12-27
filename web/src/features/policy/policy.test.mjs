import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'
import { samplePolicy, sampleRevision } from './policy-fixtures.mjs'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const {
  createPolicyHistoryApiClient,
  policyRevisionFiltersFromSearchParams,
  policyRevisionFiltersToSearchParams,
} = await server.ssrLoadModule('/src/features/policy/policy-api.ts')
const {
  firstInvalidPolicyField,
  policyActivationMode,
  policyChangesEmpty,
  policyDraftChangeCount,
  policyDraftChanges,
  policyFieldMarker,
  canonicalPolicyValues,
  invalidPolicyValues,
  unknownPolicyValues,
  policyValuesFromText,
} = await server.ssrLoadModule('/src/features/policy/policy-presentation.ts')
const {
  PolicyEditor,
  PolicyUnsavedStrip,
  PolicyActivationConfirmation,
  PolicyHistoryTable,
  PolicyReadOnly,
  PolicyStatusBadge,
  FleetBaselineHeading,
  createPolicyHistoryRequestGuard,
  loadPolicyCatalogue,
  policyActivationRequest,
  reloadCurrentPolicyQuery,
} = await server.ssrLoadModule('/src/features/policy/PolicyPage.tsx')
const { PolicyProposalFacts, rebasePolicyProposal } =
  await server.ssrLoadModule('/src/features/policy/PolicyProposalView.tsx')
const { consoleRouteForPath, consoleRoutes } = await server.ssrLoadModule(
  '/src/app/route-manifest.ts',
)
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)
const { createIntentKeyHolder } = await server.ssrLoadModule(
  '/src/lib/intent-idempotency-key.ts',
)
const {
  PolicyRevisionDetail,
  PolicyRevisionDocument,
  PolicyRevisionChanges,
  PolicyRevisionRail,
  policyRevisionRailItems,
  retainPolicyRevisionForRoute,
} = await server.ssrLoadModule(
  '/src/features/policy/PolicyRevisionDetailPage.tsx',
)

test.after(async () => {
  await server.close()
})

test('policy route transitions retain an immutable revision only for the selected revision', () => {
  const revision = sampleRevision()
  assert.equal(
    retainPolicyRevisionForRoute(revision, revision.revision),
    revision,
  )
  assert.equal(
    retainPolicyRevisionForRoute(revision, revision.revision + 1),
    null,
  )
  assert.equal(retainPolicyRevisionForRoute(null, revision.revision), null)
})

test('policy history controls round-trip as shareable query state without cursors', () => {
  const filters = policyRevisionFiltersFromSearchParams(
    new URLSearchParams(
      'formulaeAdmission=allowlist&casksAdmission=open&search=homebrew%2Fcore%2Ftree&sort=activatedAt&direction=asc&cursor=ignored',
    ),
  )
  assert.deepEqual(filters, {
    formulaeAdmission: 'allowlist',
    casksAdmission: 'open',
    search: 'homebrew/core/tree',
    sort: 'activatedAt',
    direction: 'asc',
  })
  assert.equal(
    policyRevisionFiltersToSearchParams(filters).has('cursor'),
    false,
  )
})

test('policy history ignores a response that started before a newer list request', () => {
  const guard = createPolicyHistoryRequestGuard()
  const older = guard.begin()
  const current = guard.begin()

  assert.equal(guard.isCurrent(older), false)
  assert.equal(guard.isCurrent(current), true)
})

test('policy activation reloads the current query and retains a failed reload result', async () => {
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

  assert.equal(await reloadCurrentPolicyQuery(latestLoad), false)
  assert.deepEqual(calls, ['Q2'])
})

test('policy history reads use the frozen cursor route and paired CSRF proof', async () => {
  const calls = []
  const client = createPolicyHistoryApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (input, init) => {
      calls.push([input, init])
      return Response.json({ items: [], nextCursor: null })
    },
  })

  await client.listRevisions({
    cursor: 'revision/with punctuation',
    sort: 'revision',
    direction: 'desc',
  })

  assert.equal(
    calls[0]?.[0],
    '/api/v1/policy/revisions?sort=revision&direction=desc&cursor=revision%2Fwith+punctuation',
  )
  assert.equal(calls[0]?.[1]?.method, 'GET')
  assert.equal(
    new Headers(calls[0]?.[1]?.headers).get('X-CSRF-Token'),
    'csrf-token',
  )
  assert.equal(new Headers(calls[0]?.[1]?.headers).has('Content-Type'), false)
})

test('a policy revision read uses its closed deep-link route and rejects invalid revision values before a request', async () => {
  const calls = []
  const client = createPolicyHistoryApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (input, init) => {
      calls.push([input, init])
      return Response.json(sampleRevision())
    },
  })

  await client.getRevision(2)
  await assert.rejects(client.getRevision(0))

  assert.equal(calls.length, 1)
  assert.equal(calls[0]?.[0], '/api/v1/policy/revisions/2')
  assert.equal(calls[0]?.[1]?.method, 'GET')
  assert.equal(
    new Headers(calls[0]?.[1]?.headers).get('X-CSRF-Token'),
    'csrf-token',
  )
})

test('policy history reads reject malformed successful responses with a bounded invalid-response cause', async () => {
  const client = createPolicyHistoryApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () => Response.json({}),
  })

  await assert.rejects(
    client.getRevision(2),
    (error) => error?.cause?.kind === 'invalid-response',
  )
  await assert.rejects(
    client.listRevisions(),
    (error) => error?.cause?.kind === 'invalid-response',
  )
})

test('policy revision reads reject a response for a different revision than the requested route', async () => {
  const client = createPolicyHistoryApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () => Response.json({ ...sampleRevision(), revision: 3 }),
  })

  await assert.rejects(
    client.getRevision(2),
    (error) => error?.cause?.kind === 'invalid-response',
  )
})

test('policy revision detail renders the immutable document and server-calculated delta without mutating controls', () => {
  const revision = sampleRevision()
  const detail = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(PolicyRevisionDetail, {
        revision,
        loading: false,
        notice:
          'The refresh failed. Server returned HTTP 503. The immutable revision already shown remains available; retry when ready.',
        onRefresh: () => undefined,
      }),
    ),
  )
  const document = renderToStaticMarkup(
    createElement(PolicyRevisionDocument, { revision }),
  )
  const changes = renderToStaticMarkup(
    createElement(PolicyRevisionChanges, {
      changes: revision.changes,
      comparedToRevision: revision.comparedToRevision,
    }),
  )

  assert.match(detail, /Revision <span[^>]*>2<\/span>/)
  assert.match(detail, /Changes from revision <span[^>]*>1<\/span>/)
  assert.match(detail, /immutable revision already shown remains available/)
  assert.match(document, /homebrew\/core\/tree/)
  assert.match(changes, /Added .*homebrew\/core\/tree/)
  assert.doesNotMatch(detail, /<(?:select|textarea)\b/)
})

test('policy activation presentation follows the frozen role matrix', () => {
  assert.equal(policyActivationMode('owner', true, true), 'editable')
  assert.equal(
    policyActivationMode('owner', false, true),
    'owner-approval-required',
  )
  assert.equal(
    policyActivationMode('admin', true, false),
    'owner-approval-required',
  )
  assert.equal(
    policyActivationMode('admin', false, false),
    'owner-approval-required',
  )
  assert.equal(
    policyActivationMode('operator', false, false),
    'owner-approval-required',
  )
  assert.equal(policyActivationMode('auditor', false, false), 'read-only')
  assert.equal(policyActivationMode('custom', false, false), 'read-only')
  assert.equal(policyActivationMode('custom', true, false), 'read-only')
  // The server's ownerAuthority decides, not the role name.
  assert.equal(
    policyActivationMode('owner', true, false),
    'owner-approval-required',
  )
  assert.equal(policyActivationMode('custom', true, true), 'editable')
})

test('inactive policy revisions are never presented as active', () => {
  const inactive = {
    ...sampleRevision(),
    activatedAt: null,
    activatedByOwnerUserId: null,
  }
  const status = renderToStaticMarkup(
    createElement(PolicyStatusBadge, {
      policy: {
        ...samplePolicy(),
        id: null,
        revision: 0,
        activatedAt: null,
        activatedByOwnerUserId: null,
      },
    }),
  )
  const history = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(PolicyHistoryTable, {
        items: [inactive],
        query: {},
        onSortChange: () => undefined,
      }),
    ),
  )

  assert.match(status, /No fleet baseline activated/)
  assert.doesNotMatch(status, /Revision 1 active/)
  assert.match(history, /Not activated/)
  assert.match(history, /Activated/)
  assert.doesNotMatch(history, /<[^>]*>Active<\//)
})

test('fleet heading uses the current pointer while history stays historical', () => {
  const absent = renderToStaticMarkup(
    createElement(FleetBaselineHeading, {
      policy: { ...samplePolicy(), revision: 0, activatedAt: null },
    }),
  )
  const current = renderToStaticMarkup(
    createElement(FleetBaselineHeading, {
      policy: { ...samplePolicy(), revision: 2 },
    }),
  )
  const history = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(PolicyHistoryTable, {
        items: [sampleRevision()],
        query: {},
        onSortChange: () => undefined,
      }),
    ),
  )
  assert.match(absent, /No fleet baseline activated/)
  assert.doesNotMatch(absent, /Revision 0/)
  assert.match(current, /Fleet baseline revision.*2/)
  assert.match(history, /Historical revision/)
  assert.doesNotMatch(history, /fleet baseline active/i)
})

test('policy editor keeps one entered identity per non-empty line without client bounds', () => {
  assert.deepEqual(policyValuesFromText('first\n\nsecond\n'), [
    'first',
    'second',
  ])
})

test('policy authoring mirrors the server canonical identity order on blur', () => {
  assert.deepEqual(
    canonicalPolicyValues([
      ' homebrew/core/tree ',
      'homebrew/core/git',
      'homebrew/core/tree',
      '',
    ]),
    ['homebrew/core/git', 'homebrew/core/tree'],
  )
})

test('policy authoring identifies invalid and catalogue-unknown identities separately', () => {
  const values = [
    'homebrew/core/git',
    'homebrew/core/wgett',
    'Homebrew/core/tree',
  ]
  assert.deepEqual(invalidPolicyValues(values), ['Homebrew/core/tree'])
  assert.deepEqual(
    unknownPolicyValues(values, new Set(['homebrew/core/git'])),
    ['homebrew/core/wgett'],
  )
})

test('policy autocomplete walks the existing catalogue cursor without inventing another read API', async () => {
  const calls = []
  const entries = await loadPolicyCatalogue({
    listCatalogue: async (query) => {
      calls.push(query)
      return query.cursor === undefined
        ? {
            items: [
              { ...sampleCatalogueEntry(), identity: 'homebrew/core/git' },
            ],
            nextCursor: 'next-page',
          }
        : {
            items: [
              { ...sampleCatalogueEntry(), identity: 'homebrew/core/tree' },
            ],
            nextCursor: null,
          }
    },
  })
  assert.deepEqual(calls, [
    { sort: 'identity', direction: 'asc', cursor: undefined },
    { sort: 'identity', direction: 'asc', cursor: 'next-page' },
  ])
  assert.deepEqual(
    entries.map((entry) => entry.identity),
    ['homebrew/core/git', 'homebrew/core/tree'],
  )
})

test('the reachable policy page renders the owner contact control and submits exact set and clear shapes', () => {
  const set = policyActivationRequest({
    ...samplePolicy(),
    administratorContact: { email: 'it-support@example.com' },
  })
  const clear = policyActivationRequest({
    ...samplePolicy(),
    administratorContact: null,
  })
  const markup = renderToStaticMarkup(
    createElement(PolicyEditor, {
      policy: {
        ...samplePolicy(),
        administratorContact: { email: 'it-support@example.com' },
      },
      mode: 'editable',
      activationState: 'idle',
      onActivate: async () => undefined,
    }),
  )

  assert.deepEqual(set.administratorContact, {
    email: 'it-support@example.com',
  })
  assert.equal(clear.administratorContact, null)
  assert.match(markup, /Administrator contact/)
  assert.match(markup, /Paste one canonical package identity per line/)
  assert.match(markup, /Add from known catalogue/)
  assert.match(markup, /Add identity/)
  assert.match(markup, /id="administrator-contact-email"/)
  assert.match(markup, /value="it-support@example.com"/)
  assert.match(markup, /<input\b[^>]*data-slot="input"/)
  assert.match(markup, /<select\b[^>]*data-slot="native-select"/)
  assert.match(markup, /<textarea\b[^>]*data-slot="textarea"/)
  assert.deepEqual(
    consoleRoutes.find((route) => route.id === 'policy'),
    {
      id: 'policy',
      path: '/software/admission',
      legacyPath: '/policy',
      testPath: '/software/admission',
      label: 'Admission',
      navigation: true,
      section: 'Software',
      rail: false,
      tab: 'policy',
      capability: 'policy.read',
    },
  )
})

test('policy activation presents a cancellable confirmation with named impact', () => {
  const markup = renderToStaticMarkup(
    createElement(PolicyActivationConfirmation, {
      open: true,
      policy: samplePolicy(),
      draft: samplePolicy(),
      busy: false,
      onCancel: () => undefined,
      onConfirm: () => undefined,
    }),
  )

  assert.match(markup, /Confirm policy activation/)
  assert.match(markup, /Admission policy/)
  assert.match(markup, /Blast radius:/)
  assert.match(markup, /all devices/)
  assert.match(markup, />Cancel</)
})

test('draft preview and activation compare to the open default or current fleet baseline', () => {
  for (const [revision, label] of [
    [0, 'the open default'],
    [2, 'fleet baseline revision 2'],
  ]) {
    const policy = { ...samplePolicy(), revision }
    const editor = renderToStaticMarkup(
      createElement(PolicyEditor, {
        policy,
        mode: 'editable',
        activationState: 'idle',
        onActivate: async () => undefined,
      }),
    )
    const confirmation = renderToStaticMarkup(
      createElement(PolicyActivationConfirmation, {
        open: true,
        policy,
        draft: policy,
        onCancel: () => undefined,
        onConfirm: () => undefined,
      }),
    )
    assert.match(editor, new RegExp(`compares the entered draft with ${label}`))
    assert.match(confirmation, new RegExp(`activating it against ${label}`))
    assert.match(
      confirmation,
      new RegExp(`No policy values differ from ${label}`),
    )
    assert.doesNotMatch(editor + confirmation, /active revision 0/)
  }
})

test('draft activation presentation labels an input comparison without claiming server authority', () => {
  const active = samplePolicy()
  const changes = policyDraftChanges(active, {
    formulae: {
      ...active.formulae,
      admission: 'allowlist',
      allowed: ['homebrew/core/git'],
    },
    casks: active.casks,
  })

  assert.equal(changes.formulae.admission?.from, 'open')
  assert.equal(changes.formulae.admission?.to, 'allowlist')
  assert.deepEqual(changes.formulae.allowed.added, ['homebrew/core/git'])
  assert.equal(policyChangesEmpty(changes), false)
  const markup = renderToStaticMarkup(
    createElement(PolicyEditor, {
      policy: active,
      mode: 'editable',
      activationState: 'idle',
      onActivate: async () => undefined,
    }),
  )
  assert.match(markup, /Draft activation effect/)
  assert.match(
    markup,
    /server will canonicalise, validate, authorise, and apply/i,
  )
})

test('non-owner policy editors explain the disabled activation while auditors receive no mutating control', () => {
  const adminMarkup = renderToStaticMarkup(
    createElement(PolicyEditor, {
      policy: samplePolicy(),
      mode: 'owner-approval-required',
      activationState: 'idle',
      onActivate: async () => undefined,
    }),
  )
  const auditorMarkup = renderToStaticMarkup(
    createElement(PolicyReadOnly, { policy: samplePolicy() }),
  )

  assert.match(adminMarkup, /Owner or Admin approval required/)
  assert.match(adminMarkup, /disabled=""/)
  assert.match(auditorMarkup, /Administrator contact/)
  assert.doesNotMatch(auditorMarkup, /<(?:select|textarea)\b/)
  assert.match(auditorMarkup, /Copy package identity/)
})

test('the form grammar counts changed fields, marks them and links the first invalid list', () => {
  const active = samplePolicy()
  assert.equal(policyDraftChangeCount(active, active), 0)
  const draft = {
    ...active,
    formulae: {
      ...active.formulae,
      admission: 'allowlist',
      allowed: ['homebrew/core/git', 'not valid'],
    },
    administratorContact: { email: 'it-support@example.com' },
  }
  assert.equal(policyDraftChangeCount(active, draft), 3)
  assert.equal(firstInvalidPolicyField(active), null)
  assert.equal(firstInvalidPolicyField(draft), 'formulae-allowed')
  assert.equal(policyFieldMarker(['a'], ['a']), null)
  assert.equal(policyFieldMarker(['a'], ['b', 'c']), '2 added, 1 removed')
  assert.equal(policyFieldMarker([], ['b']), '1 added')
})

test('the unsaved strip says how many fields changed, why activation is held and offers discard', () => {
  const valid = renderToStaticMarkup(
    createElement(PolicyUnsavedStrip, {
      changeCount: 2,
      baseline: 'fleet baseline revision 3',
      invalid: false,
      firstInvalidField: null,
      onDiscard: () => undefined,
    }),
  )
  const invalid = renderToStaticMarkup(
    createElement(PolicyUnsavedStrip, {
      changeCount: 1,
      baseline: 'the open default',
      invalid: true,
      firstInvalidField: 'casks-required',
      onDiscard: () => undefined,
    }),
  )
  assert.match(valid, /Unsaved changes/)
  assert.match(valid, /2 fields changed from fleet baseline revision 3/)
  assert.match(valid, /Nothing applies until the policy is activated/)
  assert.doesNotMatch(valid, /Go to the first error/)
  assert.match(valid, /Discard draft/)
  assert.match(invalid, /1 field changed from the open default/)
  assert.match(
    invalid,
    /Activation is disabled until every package identity is valid/,
  )
  assert.match(invalid, /Go to the first error/)
})

test('an unchanged draft shows no unsaved strip and the editor keeps its activate control', () => {
  const markup = renderToStaticMarkup(
    createElement(PolicyEditor, {
      policy: samplePolicy(),
      mode: 'editable',
      activationState: 'idle',
      onActivate: async () => undefined,
    }),
  )
  assert.doesNotMatch(markup, /Unsaved changes/)
  assert.match(markup, />Activate policy</)
})

test('the revision rail always carries the viewed revision, newest first, without repeats', () => {
  const viewed = { ...sampleRevision(), revision: 4 }
  const listed = [3, 2, 1].map((revision) => ({
    ...sampleRevision(),
    revision,
  }))
  assert.deepEqual(
    policyRevisionRailItems(listed, viewed).map((item) => item.revision),
    [4, 3, 2, 1],
  )
  assert.deepEqual(
    policyRevisionRailItems([viewed, ...listed], viewed).map(
      (item) => item.revision,
    ),
    [4, 3, 2, 1],
  )
})

test('the revision rail selects the viewed revision and links the others by canonical path', () => {
  const rail = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(PolicyRevisionRail, {
        revisions: [2, 1].map((revision) => ({
          ...sampleRevision(),
          revision,
        })),
        viewed: 2,
      }),
    ),
  )
  assert.match(rail, /aria-label="Policy revisions"/)
  assert.match(
    rail,
    /href="\/software\/admission\/revisions\/2"[^>]*aria-current="page"|aria-current="page"[^>]*href="\/software\/admission\/revisions\/2"/,
  )
  assert.match(rail, /href="\/software\/admission\/revisions\/1"/)
  assert.equal((rail.match(/aria-current="page"/g) ?? []).length, 1)
})

test('a policy revision is read-only with a lock note, a way back and the rail it was given', () => {
  const detail = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(PolicyRevisionDetail, {
        revision: sampleRevision(),
        loading: false,
        onRefresh: () => undefined,
        rail: createElement('p', null, 'rail slot'),
      }),
    ),
  )
  assert.match(detail, /Read-only\. Revisions are immutable/)
  assert.match(detail, /href="\/software\/admission"[^>]*>Back to Admission</)
  assert.match(detail, /rail slot/)
  assert.doesNotMatch(detail, /Activate policy/)
})

test('the read-only policy view says why it is locked and who can change it', () => {
  const markup = renderToStaticMarkup(
    createElement(PolicyReadOnly, { policy: samplePolicy() }),
  )
  assert.match(markup, /This role can review policy but cannot change it/)
  assert.match(markup, /Only an Owner or Admin can activate a policy change/)
})

function sampleCatalogueEntry() {
  return {
    identity: 'homebrew/core/example',
    kind: 'formula',
    displayName: 'Example',
    description: null,
    homepage: null,
    availableVersion: null,
    required: false,
    selfInstallable: false,
    selfInstallUnavailableReason: 'Not in active policy',
  }
}

function sampleProposal(overrides = {}) {
  return {
    proposalId: 'proposal-stale-1',
    requestId: 'request-1',
    kind: 'formula',
    identity: 'homebrew/core/jq',
    status: 'stale-base',
    baseRevision: 1,
    activatedPolicyRevision: null,
    proposedAt: 100,
    payload: {
      formulae: { admission: 'allowlist', allowed: ['homebrew/core/jq'] },
    },
    ...overrides,
  }
}

test('the proposal view offers Rebase draft only for stale drafts when request management is held', () => {
  assert.equal(consoleRouteForPath('/software/admission')?.id, 'policy')
  const renderFacts = (proposal, mayManage, notice = null) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(PolicyProposalFacts, {
          proposal,
          mayManage,
          notice,
        }),
      ),
    )

  const staleManager = renderFacts(sampleProposal(), true)
  assert.match(staleManager, /Based on an older revision/)
  assert.match(staleManager, /Admission has changed since this draft was saved/)
  assert.match(staleManager, />Rebase draft</)

  const staleReader = renderFacts(sampleProposal(), false)
  assert.match(staleReader, /Based on an older revision/)
  assert.doesNotMatch(staleReader, />Rebase draft</)

  for (const status of ['awaiting-activation', 'active', 'superseded']) {
    const markup = renderFacts(
      sampleProposal({
        status,
        activatedPolicyRevision:
          status === 'active' || status === 'superseded' ? 2 : null,
      }),
      true,
    )
    assert.doesNotMatch(markup, />Rebase draft</)
  }
})

test('rebasing a stale policy proposal sends the idempotency key and returns the next proposal or conflict notice', async () => {
  const proposal = sampleProposal()
  const holder = createIntentKeyHolder(() => 'rebase-intent-key')
  const seen = []
  const success = await rebasePolicyProposal(
    proposal,
    {
      rebaseRequest: async (requestId, idempotencyKey) => {
        seen.push([requestId, idempotencyKey])
        return {
          requestId,
          kind: 'formula',
          identity: 'homebrew/core/jq',
          globalPopularity: null,
          creator: { kind: 'console-user', userId: 'user-1' },
          justification: 'needed',
          state: 'approved',
          createdAt: 100,
          stateChangedAt: 110,
          stateChangedByUserId: 'user-1',
          rejectionReason: null,
          proposedPolicyRevisionId: 'proposal-rebased-2',
          activatedPolicyRevision: null,
        }
      },
    },
    holder,
  )
  assert.deepEqual(seen, [['request-1', 'rebase-intent-key']])
  assert.equal(success.ok, true)
  assert.equal(success.nextProposalId, 'proposal-rebased-2')
  assert.equal(success.notice.proposalId, 'proposal-rebased-2')
  assert.equal(success.notice.failed, false)

  const conflict = await rebasePolicyProposal(proposal, {
    rebaseRequest: async () => {
      throw ConsoleAPIError.fromHTTPStatus(409)
    },
  })
  assert.equal(conflict.ok, false)
  assert.equal(conflict.conflict, true)
  assert.equal(conflict.notice.proposalId, 'proposal-stale-1')
  assert.equal(conflict.notice.failed, true)
  assert.match(conflict.notice.text, /proposal or Admission policy changed/)
})
