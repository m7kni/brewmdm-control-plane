import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const api = await server.ssrLoadModule(
  '/src/features/version-locks/version-lock-api.ts',
)
const { VersionLocksPage, VersionLockSections, driftStatus } =
  await server.ssrLoadModule('/src/features/version-locks/VersionLocksPage.tsx')
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
test.after(async () => {
  await server.close()
})

test('version-lock parsers preserve separate assignment and conservative drift facts', () => {
  const digest = 'a'.repeat(64)
  const manifests = api.parseManifests({
    items: [
      {
        manifestId: '55555555-5555-4555-8555-555555555555',
        manifestDigest: digest,
        snapshotId: 'snapshot-a',
        createdAt: '2026-08-28T00:00:00Z',
      },
    ],
  })
  const assignments = api.parseAssignments({
    items: [
      {
        endpointId: '11111111-1111-4111-8111-111111111111',
        effectiveRevision: 3,
        manifestDigest: digest,
        snapshotId: 'snapshot-a',
        appliedReceiptAt: null,
      },
    ],
  })
  const drift = api.parseDrift({
    items: [
      {
        endpointId: '11111111-1111-4111-8111-111111111111',
        identity: 'homebrew/core/curl',
        status: 'exact',
        manifestDigest: 'b'.repeat(64),
        effectiveRevision: 2,
        groupId: null,
        observationId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
        collectedAt: '2026-08-28T12:00:00Z',
        observedAt: '2026-08-28T12:00:00Z',
      },
    ],
  })
  assert.equal(manifests[0].snapshotId, 'snapshot-a')
  assert.equal(assignments[0].appliedReceiptAt, null)
  assert.equal(drift[0].status, 'exact')
  assert.equal(drift[0].manifestDigest, 'b'.repeat(64))
  assert.equal(drift[0].effectiveRevision, 2)
  assert.equal(drift[0].observationId, 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa')
  assert.equal(drift[0].collectedAt, '2026-08-28T12:00:00Z')
})

test('version-lock drift requires a valid observation pair for a verdict', () => {
  const headless = {
    endpointId: '11111111-1111-4111-8111-111111111111',
    identity: 'homebrew/core/curl',
    status: 'unproven',
    manifestDigest: 'b'.repeat(64),
    effectiveRevision: 2,
    groupId: null,
    observationId: null,
    collectedAt: null,
    observedAt: null,
  }
  assert.deepEqual(api.parseDrift({ items: [headless] }), [headless])
  for (const fields of [
    { status: 'exact' },
    { observationId: undefined, collectedAt: undefined },
    { observationId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' },
    {
      observationId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      collectedAt: '2026-08-28T12:00:00',
      observedAt: '2026-08-28T12:00:00',
    },
    {
      observationId: 'not-a-uuid',
      collectedAt: '2026-08-28T12:00:00Z',
      observedAt: '2026-08-28T12:00:00Z',
    },
  ]) {
    assert.throws(() => api.parseDrift({ items: [{ ...headless, ...fields }] }))
  }
})

test('version-lock drift refuses absent or invalid comparator provenance', () => {
  const row = {
    endpointId: '11111111-1111-4111-8111-111111111111',
    identity: 'homebrew/core/curl',
    status: 'exact',
    manifestDigest: 'b'.repeat(64),
    effectiveRevision: 2,
    groupId: null,
    observationId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    collectedAt: '2026-08-28T12:00:00Z',
    observedAt: '2026-08-28T12:00:00Z',
  }
  for (const malformed of [
    { manifestDigest: undefined },
    { manifestDigest: 'not-a-digest' },
    { effectiveRevision: undefined },
    { effectiveRevision: 0 },
    { effectiveRevision: '2' },
    { groupId: undefined },
    { groupId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' },
    { effectiveRevision: null },
    { effectiveRevision: null, groupId: 'not-a-uuid' },
  ]) {
    assert.throws(() => api.parseDrift({ items: [{ ...row, ...malformed }] }))
  }
})

test('version locks are reachable from the Software navigation', async () => {
  const [manifest, router, navigation] = await Promise.all([
    import('node:fs/promises').then((fs) =>
      fs.readFile(
        new URL('../../app/route-manifest.ts', import.meta.url),
        'utf8',
      ),
    ),
    import('node:fs/promises').then((fs) =>
      fs.readFile(new URL('../../app/router.tsx', import.meta.url), 'utf8'),
    ),
    import('node:fs/promises').then((fs) =>
      fs.readFile(new URL('../../app/Navigation.tsx', import.meta.url), 'utf8'),
    ),
  ])
  assert.match(
    manifest,
    /id: 'version-locks', path: '\/software\/version-locks'.*navigation: true, section: 'Software'/,
  )
  assert.match(
    router,
    /path: 'software\/version-locks'.*features\/version-locks\/VersionLocksPage/s,
  )
  assert.match(
    navigation,
    /visibleTasks\(section, hasCapability, deviceGroupScoped\)/,
  )
  const { visibleTasks } = await server.ssrLoadModule(
    '/src/app/operator-navigation.ts',
  )
  const offered = (grant) =>
    visibleTasks('Software', (key) => key === grant, false)
      .flatMap(({ first, rest }) => [first, ...rest])
      .some((route) => route.id === 'version-locks')
  assert.equal(offered('fleet.read'), true)
  assert.equal(offered(null), false)
})

test('version-lock parser refuses an invented drift state', () => {
  assert.throws(() =>
    api.parseDrift({
      items: [
        {
          endpointId: '11111111-1111-4111-8111-111111111111',
          identity: 'homebrew/core/curl',
          status: 'ahead',
          manifestDigest: 'b'.repeat(64),
          effectiveRevision: 2,
          groupId: null,
          observationId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
          collectedAt: '2026-08-28T12:00:00Z',
          observedAt: '2026-08-28T12:00:00Z',
        },
      ],
    }),
  )
})

test('version-lock API sends the browser CSRF proof to each visibility endpoint', async () => {
  const digest = 'b'.repeat(64)
  const calls = []
  const responses = {
    '/api/v1/version-locks': {
      items: [
        {
          manifestId: '55555555-5555-4555-8555-555555555555',
          manifestDigest: digest,
          snapshotId: 'snapshot-a',
          createdAt: '2026-08-28T00:00:00Z',
        },
      ],
    },
    '/api/v1/version-locks/group-locks': { items: [] },
    '/api/v1/version-locks/assignments': { items: [] },
    '/api/v1/version-locks/drift': { items: [] },
  }
  const page = await api
    .createVersionLockApi({
      cookies: () => '__Host-brewmdm-csrf=csrf-proof',
      fetch: async (path, init) => {
        calls.push({ path, init })
        return { status: 200, json: async () => responses[path] }
      },
    })
    .page()

  assert.deepEqual(
    calls.map(({ path }) => path).sort(),
    Object.keys(responses).sort(),
  )
  for (const { init } of calls) {
    assert.deepEqual(init.headers, { 'X-CSRF-Token': 'csrf-proof' })
    assert.equal(init.credentials, 'same-origin')
    assert.equal(init.redirect, 'error')
  }
  assert.equal(page.manifests[0].manifestDigest, digest)
  assert.deepEqual(page.groupLocks, [])
  assert.deepEqual(page.assignments, [])
  assert.deepEqual(page.drift, [])
})

test('version-lock API refuses to send a request without the CSRF cookie', async () => {
  let calls = 0
  await assert.rejects(() =>
    api
      .createVersionLockApi({
        cookies: () => '',
        fetch: async () => {
          calls += 1
          return { status: 200, json: async () => ({ items: [] }) }
        },
      })
      .page(),
  )
  assert.equal(calls, 0)
})

const digestA = 'a'.repeat(64)
const endpoint = '11111111-1111-4111-8111-111111111111'

test('drift is one status word, and missing evidence is never drawn as exact', () => {
  assert.equal(driftStatus('exact'), 'ok')
  assert.equal(driftStatus('missing'), 'fail')
  assert.equal(driftStatus('different'), 'fail')
  assert.equal(driftStatus('unexpected'), 'warn')
  assert.equal(driftStatus('unproven'), 'info')
})

test('version-lock sections give each observed drift a word, shape and reason', () => {
  const sections = createElement(VersionLockSections, {
    page: {
      manifests: [
        {
          manifestId: 'm1',
          manifestDigest: digestA,
          snapshotId: 's1',
          createdAt: '2026-08-28T12:00:00Z',
        },
      ],
      groupLocks: [],
      assignments: [],
      drift: ['exact', 'missing', 'unexpected', 'unproven'].map((status) => ({
        endpointId: endpoint,
        identity: 'homebrew/core/' + status,
        status,
        manifestDigest: digestA,
        effectiveRevision: 1,
        groupId: null,
        observationId:
          status === 'unproven' ? null : 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
        collectedAt: status === 'unproven' ? null : '2026-08-27T12:00:00Z',
        observedAt: status === 'unproven' ? null : '2026-08-27T12:00:00Z',
      })),
    },
  })
  const markup = renderToStaticMarkup(
    createElement(MemoryRouter, null, sections),
  )
  for (const [status, word] of Object.entries({
    ok: 'Success',
    fail: 'Failure',
    warn: 'Warning',
    info: 'Information',
  })) {
    const badge =
      markup.split('data-status="' + status + '"')[1]?.split('</span>')[0] ?? ''
    assert.match(badge, /<svg[^>]*data-family="phosphor"/)
    assert.ok(badge.endsWith('</svg>' + word), 'Status should show ' + word)
  }
  assert.match(markup, /Drift: unproven/)
  assert.match(markup, /No observation/)
  assert.match(markup, /aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/)
  assert.match(markup, /datetime="2026-08-27T12:00:00\.000Z"/i)
  assert.match(markup, /No assignments/)
})

test('formula evidence keeps only the exact tapped identity', () => {
  const identity = 'homebrew/core/shared'
  const similarIdentities = [
    'homebrew/core/shared-extra',
    'fixture/other/shared',
  ]
  const drift = [identity, ...similarIdentities].map((name) => ({
    endpointId: endpoint,
    manifestDigest: digestA,
    effectiveRevision: 1,
    groupId: null,
    identity: name,
    status: 'different',
    observationId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    collectedAt: '2026-08-27T12:00:00Z',
    observedAt: '2026-08-27T12:00:00Z',
  }))
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(VersionLockSections, {
        page: { manifests: [], groupLocks: [], assignments: [], drift },
        formula: identity,
      }),
    ),
  )
  assert.match(markup, />homebrew\/core\/shared\s*</u)
  assert.match(markup, /aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/u)
  assert.match(markup, new RegExp(`/devices/${endpoint}\\?tab=software`))
  for (const other of similarIdentities)
    assert.ok(!markup.includes(other), other)
})

test('an empty version-lock page keeps each distinct empty explanation', () => {
  const markup = renderToStaticMarkup(
    createElement(VersionLockSections, {
      page: { manifests: [], groupLocks: [], assignments: [], drift: [] },
    }),
  )
  assert.match(markup, /No advisory manifest has been generated yet/)
  assert.match(markup, /selected for devices outside this console/)
  assert.match(
    markup,
    /needs an assigned manifest and attributable current device inventory/,
  )
})

function renderVersionLocks(capabilities, search = '') {
  return renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: [`/software/version-locks${search}`] },
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          sessionIdentity: {},
          capabilities,
        },
        createElement(VersionLocksPage),
      ),
    ),
  )
}

test('version-lock search restores the filter from the returning list URL', () => {
  const markup = renderVersionLocks(['fleet.read'], '?search=snapshot-from')
  assert.match(markup, /<input[^>]*type="search"[^>]*value="snapshot-from"/)
})

test('the version-lock page uses the shared page header and reports loading', () => {
  const markup = renderVersionLocks(['fleet.read'])
  assert.match(markup, /console-page-header__title/)
  assert.match(markup, /<h1[^>]*>Version locks<\/h1>/)
  assert.match(markup, /Software/)
  assert.match(markup, /Loading version-lock visibility/)
  assert.doesNotMatch(markup, /Generate a manifest/)
  const authorMarkup = renderVersionLocks(['fleet.read', 'brewfiles.manage'])
  assert.match(
    authorMarkup,
    /<button[^>]*>(?:(?!<\/button>)[\s\S])*Generate a manifest<\/button>/,
  )
  assert.doesNotMatch(authorMarkup, /Loading saved Brewfiles/)
})

test('author uploads the unchanged signed file using the selected Brewfile revision', async () => {
  const selected = '11111111-1111-4111-8111-111111111111'
  const snapshot = new File(['unchanged signed document'], 'packages.jws.json')
  const item = {
    manifestId: selected,
    manifestDigest: digestA,
    snapshotId: 'b'.repeat(64),
    createdAt: '2026-08-28T12:00:00Z',
  }
  const author = api.createVersionLockApi({
    cookies: () => '__Host-brewmdm-csrf=csrf-proof',
    fetch: async (path, init) => {
      assert.equal(
        path,
        `/api/v1/version-locks/brewfiles/${selected}/revisions/4`,
      )
      assert.equal(init.method, 'POST')
      assert.deepEqual(init.headers, {
        'X-CSRF-Token': 'csrf-proof',
        'Content-Type': 'application/json',
      })
      assert.equal(init.body, snapshot)
      return { status: 200, json: async () => item }
    },
  })
  assert.deepEqual(await author.author(selected, 4, snapshot), item)
})

const groupA = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
const groupLock = {
  groupId: groupA,
  groupName: 'Design laptops',
  revision: 2,
  manifestDigest: digestA,
  snapshotId: 'snapshot-a',
  sourceStale: false,
  changedAt: '2026-12-12T10:00:00Z',
  memberCount: 3,
  conflictCount: 0,
}

test('group locks parse a current or withdrawn lock and refuse broken shapes', () => {
  const withdrawn = { ...groupLock, manifestDigest: null, snapshotId: null }
  assert.deepEqual(api.parseGroupLocks({ items: [groupLock, withdrawn] }), [
    groupLock,
    withdrawn,
  ])
  for (const fields of [
    { groupId: 'not-a-uuid' },
    { groupName: '' },
    { revision: 0 },
    { manifestDigest: null },
    { snapshotId: null },
    { sourceStale: 'false' },
    { changedAt: null },
    { memberCount: -1 },
    { conflictCount: 1.5 },
  ]) {
    assert.throws(
      () => api.parseGroupLocks({ items: [{ ...groupLock, ...fields }] }),
      JSON.stringify(fields),
    )
  }
})

test('drift names a group lock as its source instead of a signed revision', () => {
  const row = {
    endpointId: endpoint,
    identity: 'homebrew/core/curl',
    status: 'unproven',
    manifestDigest: digestA,
    effectiveRevision: null,
    groupId: groupA,
    observationId: null,
    collectedAt: null,
    observedAt: null,
  }
  assert.deepEqual(api.parseDrift({ items: [row] }), [row])
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(VersionLockSections, {
        canOpenGroups: true,
        page: {
          manifests: [],
          groupLocks: [
            groupLock,
            {
              ...groupLock,
              groupId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
              groupName: 'Old builds',
              manifestDigest: null,
              snapshotId: null,
            },
            {
              ...groupLock,
              groupId: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
              groupName: 'Stale builds',
              sourceStale: true,
              conflictCount: 1,
            },
          ],
          assignments: [],
          drift: [row],
        },
      }),
    ),
  )
  assert.match(markup, /Group lock: Design laptops \(not yet delivered\)/)
  assert.match(markup, /Withdrawn/)
  assert.match(markup, /3 \(1 in conflict\)/)
  assert.match(markup, /Brewfile has changed since it was generated/)
  assert.match(markup, new RegExp(`/devices/groups/${groupA}`))
  assert.doesNotMatch(markup, /Change lock/)
  const withAction = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(VersionLockSections, {
        page: {
          manifests: [],
          groupLocks: [groupLock],
          assignments: [],
          drift: [],
        },
        onChangeLock: () => {},
      }),
    ),
  )
  assert.match(withAction, /Change lock/)
  assert.match(withAction, /Design laptops/)
})

test('an empty page explains that no group is locked', () => {
  const markup = renderToStaticMarkup(
    createElement(VersionLockSections, {
      page: { manifests: [], groupLocks: [], assignments: [], drift: [] },
    }),
  )
  assert.match(markup, /No device group is locked to a manifest yet/)
})

test('group lock changes send one closed PUT with the CSRF proof', async () => {
  const calls = []
  const lockApi = api.createVersionLockApi({
    cookies: () => '__Host-brewmdm-csrf=csrf-proof',
    fetch: async (path, init) => {
      calls.push({ path, init })
      return {
        status: 200,
        json: async () => ({
          groupId: groupA,
          revision: 3,
          manifestDigest: null,
          changed: true,
        }),
      }
    },
  })
  const result = await lockApi.setGroupLock(groupA, null, 2)
  assert.deepEqual(result, {
    groupId: groupA,
    revision: 3,
    manifestDigest: null,
    changed: true,
  })
  assert.equal(calls.length, 1)
  assert.equal(calls[0].path, `/api/v1/version-locks/group-locks/${groupA}`)
  assert.equal(calls[0].init.method, 'PUT')
  assert.deepEqual(calls[0].init.headers, {
    'X-CSRF-Token': 'csrf-proof',
    'Content-Type': 'application/json',
  })
  assert.deepEqual(JSON.parse(calls[0].init.body), {
    manifestDigest: null,
    expectedRevision: 2,
  })
  for (const [group, manifest, revision] of [
    ['not-a-uuid', null, 0],
    [groupA, 'not-a-digest', 0],
    [groupA, digestA, -1],
    [groupA, digestA, 1.5],
  ]) {
    await assert.rejects(() => lockApi.setGroupLock(group, manifest, revision))
  }
  assert.equal(calls.length, 1)
})

test('only policy activation offers to lock a group', () => {
  const button = /<button[^>]*>(?:(?!<\/button>)[\s\S])*Lock a group<\/button>/
  assert.doesNotMatch(renderVersionLocks(['fleet.read']), button)
  assert.match(renderVersionLocks(['fleet.read', 'policy.activate']), button)
})
