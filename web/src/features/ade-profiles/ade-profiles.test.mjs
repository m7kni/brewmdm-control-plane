import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
const apiModule = await server.ssrLoadModule(
  '/src/features/ade-profiles/ade-profiles-api.ts',
)
const words = await server.ssrLoadModule(
  '/src/features/ade-profiles/ade-profiles-presentation.ts',
)
const { ADEProfilesView, ChangeResult, DefineProfileForm } =
  await server.ssrLoadModule('/src/features/ade-profiles/ADEProfilesPage.tsx')
const { createOwnerApiClient } = await server.ssrLoadModule('/src/admin-api.ts')
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)

test.after(async () => {
  await server.close()
})

// The server's own replies: its wire test compares these files with its types.
const fixture = async (name) =>
  JSON.parse(
    await readFile(
      new URL(
        `../../../../internal/mdm/adeprofile/testdata/console/${name}.json`,
        import.meta.url,
      ),
      'utf8',
    ),
  )
const page = await fixture('page')
const partial = await fixture('change')
const options = await fixture('options')
const [assigned] = page.changes

function client(respond) {
  const calls = []
  const api = createOwnerApiClient({
    cookies: () => '__Host-brewmdm-csrf=profiles-csrf',
    onUnauthenticated: () => {},
    fetch: async (url, init) => {
      calls.push({ url: String(url), init })
      const [status, body] = respond(calls.length)
      return new Response(status === 204 ? null : JSON.stringify(body), {
        status,
        headers: { 'Content-Type': 'application/json' },
      })
    },
  }).adeProfiles
  return { api, calls }
}

test('ADE backup review and definitions-only restore use the same raw resource and change ID', async () => {
  const id = assigned.id
  const resource = '{\n  "kind": "ADEProfile"\n}'
  const review = {
    name: 'Pilot Macs',
    platform: 'macos',
    osMajor: 27,
    osMinor: 0,
    assignmentCount: 2,
    status: 'assignment-restore-blocked',
    planDigest: 'a'.repeat(64),
  }
  const result = {
    ...assigned,
    kind: 'define',
    outcome: 'pending',
    started: false,
    cause: null,
    deviceCount: 0,
    assignedCount: null,
    readback: null,
    resolvedAt: null,
  }
  const { api, calls } = client((n) =>
    n === 1 ? [200, review] : [202, result],
  )
  assert.deepEqual(await api.reviewBackup(id, resource), review)
  assert.equal(calls.length, 1)
  await api.restoreDefinition(id, resource, review.planDigest)
  assert.deepEqual(
    calls.map(({ url, init }) => [url, JSON.parse(init.body)]),
    [
      [`/api/v1/mdm/ade-profiles/restore/${id}`, { mode: 'plan', resource }],
      [
        `/api/v1/mdm/ade-profiles/restore/${id}`,
        {
          mode: 'definitions-only',
          resource,
          expectedPlanDigest: review.planDigest,
        },
      ],
    ],
  )
})

test('default preview reads platform counts, including zero, and rejects invalid counts', () => {
  const defaultEligibleDevices = { macos: 2, ios: 0, ipados: 1 }
  assert.deepEqual(
    apiModule.parseADEProfilePage({ ...page, defaultEligibleDevices })
      .defaultEligibleDevices,
    defaultEligibleDevices,
  )
  assert.throws(() =>
    apiModule.parseADEProfilePage({
      ...page,
      defaultEligibleDevices: { ...defaultEligibleDevices, macos: -1 },
    }),
  )
})

const draft = {
  ...words.emptyDraft,
  profileName: ' Office Macs ',
  release: '26.1',
  isSupervised: true,
  isMandatory: true,
  isMdmRemovable: false,
  awaitDeviceConfigured: true,
  skip: ['Siri', 'SIMSetup'],
}

test("the server's replies parse, and a reply that overstates a result is refused", () => {
  assert.deepEqual(apiModule.parseADEProfilePage(page), page)
  assert.deepEqual(apiModule.parseADEChangeDetail(partial), partial)
  assert.deepEqual(apiModule.parseADEProfileOptions(options), options)
  for (const [name, bad] of [
    ['a completed change with a device missing', { outcome: 'completed' }],
    ['a partial change with no device', { assignedCount: 0 }],
    ['a refusal without a cause', { outcome: 'refused', assignedCount: 0 }],
    ['free text as a cause', { cause: 'provider said no' }],
    ['a pending change with a result', { outcome: 'pending' }],
    ['an unknown key', { token: 'x' }],
  ])
    assert.throws(
      () => apiModule.parseADEChange({ ...assigned, ...bad }),
      undefined,
      name,
    )
  // The devices must account for the count the change claims.
  assert.throws(() =>
    apiModule.parseADEChangeDetail({
      ...partial,
      devices: partial.devices.map((device) => ({
        ...device,
        result: 'assigned',
      })),
    }),
  )
  assert.throws(() =>
    apiModule.parseADEChangeDetail({ ...partial, devices: [] }),
  )
  assert.throws(() =>
    apiModule.parseADEProfilePage({ ...page, status: 'no-token' }),
  )
})

test('a definition is sent once with every required answer and no idempotency header', async () => {
  const pending = {
    ...page.changes[1],
    outcome: 'pending',
    started: false,
    profileUuid: null,
    assignedCount: null,
    resolvedAt: null,
  }
  const { api, calls } = client(() => [202, pending])
  const input = words.draftInput(
    draft,
    options.setupItems.map(({ key }) => key),
  )
  await api.define(pending.id, input)
  assert.equal(calls.length, 1)
  assert.equal(calls[0].url, '/api/v1/mdm/ade-profiles')
  assert.equal(calls[0].init.method, 'POST')
  assert.deepEqual(
    [...new Headers(calls[0].init.headers)],
    [
      ['content-type', 'application/json'],
      ['x-csrf-token', 'profiles-csrf'],
    ],
  )
  // SIMSetup was chosen for another platform, so it is not sent. The
  // organisation's contact is asked for by leaving the fields out.
  assert.deepEqual(JSON.parse(calls[0].init.body), {
    changeId: pending.id,
    platform: 'macos',
    osMajor: 26,
    osMinor: 1,
    profileName: 'Office Macs',
    isSupervised: true,
    isMandatory: true,
    isMdmRemovable: false,
    awaitDeviceConfigured: true,
    skipSetupItems: ['Siri'],
    department: null,
  })
  const other = client(() => [202, { ...pending, id: assigned.id }])
  await assert.rejects(other.api.define(pending.id, input))
})

test('the console sets and clears only the selected platform default', async () => {
  const profileId = page.profiles[0].id
  const { api, calls } = client((n) => [
    200,
    { profileId: n === 1 ? profileId : null },
  ])
  await api.setDefault('macos', profileId)
  await api.setDefault('macos', null)
  assert.deepEqual(
    calls.map(({ url, init }) => [url, init.method, JSON.parse(init.body)]),
    [
      ['/api/v1/mdm/ade-profile-defaults/macos', 'POST', { profileId }],
      ['/api/v1/mdm/ade-profile-defaults/macos', 'POST', { profileId: null }],
    ],
  )
  const unrelated = client(() => [200, { profileId: null }])
  await assert.rejects(unrelated.api.setDefault('macos', profileId))
  const marked = {
    ...page,
    profiles: [{ ...page.profiles[0], isDefault: true }],
    changes: [{ ...assigned, automatic: true }],
  }
  assert.deepEqual(apiModule.parseADEProfilePage(marked), marked)
})

test('default changes, assignments and retirement use distinct success statuses', async () => {
  const { id } = page.profiles[0]
  await assert.rejects(
    client(() => [202, { profileId: id }]).api.setDefault('macos', id),
  )
  await assert.rejects(
    client(() => [200, assigned]).api.assign(assigned.id, id, ['U0VSSUFMLUE']),
  )
  const { api, calls } = client(() => [204, null])
  await api.retire(id)
  const [{ url, init }] = calls
  assert.equal(url, `/api/v1/mdm/ade-profiles/${id}/retirement`)
  assert.equal(init.method, 'POST')
  assert.deepEqual(JSON.parse(init.body), {})
  assert.deepEqual(
    [...new Headers(init.headers)],
    [
      ['content-type', 'application/json'],
      ['x-csrf-token', 'profiles-csrf'],
    ],
  )
  await assert.rejects(client(() => [200, {}]).api.retire(id))
})

test('the console reads retirement and definition settings without losing default attribution', () => {
  const combined = {
    ...page,
    profiles: [
      { ...page.profiles[0], isDefault: true, retired: false },
      {
        ...page.profiles[0],
        id: 'UFJPRklMRS1SRVRJUkVE',
        profileUuid: 'PROFILE-RETIRED',
        retired: true,
        observedDevices: 1,
        autoAdvanceSetup: true,
        language: 'en',
        region: 'GB',
      },
    ],
    changes: [{ ...assigned, automatic: true }],
  }
  assert.deepEqual(apiModule.parseADEProfilePage(combined), combined)
})

test('an assignment names the profile and devices it was given', async () => {
  const pending = {
    ...assigned,
    outcome: 'pending',
    started: false,
    assignedCount: null,
    readback: null,
    resolvedAt: null,
  }
  const { api, calls } = client(() => [202, pending])
  const devices = ['U0VSSUFMLUE', 'U0VSSUFMLUI']
  await api.assign(assigned.id, page.profiles[0].id, devices)
  assert.equal(calls.length, 1)
  assert.equal(calls[0].init.method, 'POST')
  assert.equal(
    calls[0].url,
    `/api/v1/mdm/ade-profiles/${page.profiles[0].id}/assignments`,
  )
  assert.deepEqual(JSON.parse(calls[0].init.body), {
    changeId: assigned.id,
    deviceIds: ['U0VSSUFMLUE', 'U0VSSUFMLUI'],
  })
})

test('a draft cannot be sent with a question unanswered or with an impossible pair', () => {
  const problem = (patch) => words.draftProblem({ ...draft, ...patch })
  assert.equal(problem({}), null)
  for (const field of [
    'isSupervised',
    'isMandatory',
    'isMdmRemovable',
    'awaitDeviceConfigured',
  ]) {
    assert.match(problem({ [field]: null }), /four questions/u)
    assert.equal(words.draftInput({ ...draft, [field]: null }, []), null)
    assert.equal(words.emptyDraft[field], null)
  }
  assert.match(problem({ isSupervised: false }), /needs supervision/u)
  assert.equal(problem({ isSupervised: false, isMdmRemovable: true }), null)
  assert.match(problem({ profileName: ' ' }), /profile name/u)
  for (const release of ['26', '26.', '026.0', '26.1.2', 'latest']) {
    assert.equal(
      problem({ release }),
      'Choose a Setup Assistant release.',
      release,
    )
    assert.equal(words.draftInput({ ...draft, release }, []), null, release)
  }
  // A contact of its own sends both fields, and an empty one means none.
  const own = words.draftInput(
    { ...draft, contact: 'custom', supportEmailAddress: 'a@example.test' },
    [],
  )
  assert.equal(own.supportEmailAddress, 'a@example.test')
  assert.equal(own.supportPhoneNumber, null)
})

const render = (element) =>
  renderToStaticMarkup(createElement(MemoryRouter, null, element))

const renderProfiles = (overrides = {}) =>
  render(
    createElement(ADEProfilesView, {
      page,
      canManage: false,
      search: '',
      platform: '',
      isContinuation: false,
      onClearFilters: () => {},
      onAssign: () => {},
      onOpenChange: () => {},
      ...overrides,
    }),
  )

test('a partial change is never worded as done, and an unknown one says it may have happened', () => {
  const html = render(
    createElement(ChangeResult, {
      detail: partial,
      profiles: page.profiles,
      unmatched: page.unmatched,
    }),
  )
  assert.match(html, /data-change-outcome="partial"/u)
  assert.match(html, /accepted 1 of 2 selected devices/u)
  assert.doesNotMatch(html, /Completed/u)
  assert.match(html, /SERIAL-A/u)
  // The device the assignment missed still names the profile it carries.
  assert.match(html, /Defined elsewhere \(FOREIGN-PROFILE\)/u)
  assert.match(html, /no recorded answer/u)
  const unknown = words.changeSummary({
    ...assigned,
    outcome: 'unknown',
    assignedCount: 0,
    cause: 'upstream',
  })
  assert.match(unknown, /may have made the change/u)
  assert.doesNotMatch(unknown, /nothing was changed/iu)
  for (const cause of apiModule.adeCauses) {
    const refused = { ...assigned, outcome: 'refused', cause }
    assert.ok(words.changeSummary(refused).length > 10, cause)
  }
})

test('ADE token recovery links distinguish missing and rejected credentials', () => {
  const missing = renderProfiles({
    page: { ...page, status: 'no-token', profiles: [], changes: [] },
  })
  assert.match(
    missing,
    /href="[^"]+\/guide\/self-hosting\/apple\/#automated-device-enrolment-the-service-and-its-token"/u,
  )
  const refused = { ...assigned, outcome: 'refused', cause: 'credential' }
  const renewal = /href="[^"]+\/runbooks\/ade-token-renewal\/"/u
  assert.match(
    renderProfiles({ page: { ...page, changes: [refused] } }),
    renewal,
  )
  const result = (cause) =>
    render(
      createElement(ChangeResult, {
        detail: { ...partial, ...refused, cause },
        profiles: page.profiles,
        unmatched: page.unmatched,
      }),
    )
  assert.match(result('credential'), renewal)
  assert.doesNotMatch(result('authority-lost'), renewal)
})

test('an assigned profile stays identifiable, wherever it was defined', () => {
  const label = (uuid) =>
    words.observedProfileLabel(uuid, page.profiles, page.unmatched)
  assert.equal(label('PROFILE-ONE'), 'Office Macs')
  assert.match(label('FOREIGN-PROFILE'), /Defined elsewhere/u)
  assert.equal(label('ELSEWHERE-ON-ANOTHER-PAGE'), 'ELSEWHERE-ON-ANOTHER-PAGE')
  assert.equal(label(null), 'No profile')
  const manager = renderProfiles({ canManage: true })
  const reader = renderProfiles()
  assert.match(manager, /Assign to devices/u)
  assert.doesNotMatch(reader, /Assign to devices/u)
  for (const html of [manager, reader]) {
    assert.match(html, /Office Macs/u)
    assert.match(html, /FOREIGN-PROFILE/u)
    // Connecting a token is another, separately qualified flow.
    assert.doesNotMatch(html, /type="file"|\.p7m|ade-onboarding/u)
  }
})

test('a filter miss does not erase evidence or masquerade as an empty account', () => {
  const missed = renderProfiles({ search: 'no such profile' })
  assert.match(missed, /No profiles match these filters/u)
  assert.doesNotMatch(missed, /<caption[^>]*>Automated enrolment profiles/u)
  assert.match(missed, /FOREIGN-PROFILE/u)
  assert.match(missed, /accepted 1 of 2 selected devices/u)

  const emptyPage = { ...page, profiles: [], changes: [], unmatched: [] }
  assert.match(
    renderProfiles({ page: emptyPage, search: 'no such profile' }),
    /No profile is recorded for this account/u,
  )
  assert.match(
    renderProfiles({ page: emptyPage, isContinuation: true }),
    /No profiles were returned for this page/u,
  )
  assert.match(
    renderProfiles({ page: { ...emptyPage, status: 'no-token' } }),
    /No server token is stored/u,
  )
})

test('the form starts with no answer chosen and cannot be sent', () => {
  const html = render(
    createElement(DefineProfileForm, {
      api: { options: () => new Promise(() => {}) },
      onRecorded: () => {},
    }),
  )
  assert.equal((html.match(/type="radio"/gu) ?? []).length, 10)
  // Only the contact source starts chosen.
  assert.equal((html.match(/checked=""/gu) ?? []).length, 1)
  assert.match(html, /disabled=""/u)
  assert.match(html, /remove button/u)
})

test('edit and duplicate start from the recorded definition and keep organisation defaults out', () => {
  const source = {
    ...page.profiles[0],
    supportEmailAddress: null,
    autoAdvanceSetup: true,
    language: 'en',
    region: 'GB',
  }
  const edit = words.draftFromProfile(source, false)
  const copy = words.draftFromProfile(source, true)
  assert.notEqual(copy.profileName, edit.profileName)
  const input = words.draftInput(edit, source.skipSetupItems)
  assert.equal(input.profileName, source.profileName)
  assert.equal(input.supportEmailAddress, null)
  assert.deepEqual(input.skipSetupItems, source.skipSetupItems)
  assert.deepEqual(
    [input.autoAdvanceSetup, input.language, input.region],
    [true, 'en', 'GB'],
  )
})

test('the release control only accepts choices, not typed versions', () => {
  const html = render(
    createElement(DefineProfileForm, {
      api: {
        options: () => new Promise(() => {}),
        releases: () => new Promise(() => {}),
      },
      onRecorded: () => {},
    }),
  )
  assert.match(html, /<select[^>]*id="ade-profile-release"/u)
  assert.doesNotMatch(html, /<input[^>]*id="ade-profile-release"/u)
})

test('each refusal says whether anything was recorded', () => {
  const at = (status, details) =>
    words.submissionFailure(ConsoleAPIError.fromHTTPStatus(status, details))
  const cause = 'Another profile change is still in progress.'
  assert.equal(at(409, { code: 'invalid-state', detail: cause }), cause)
  assert.match(at(403, { code: 'forbidden' }), /Nothing was recorded/u)
  for (const lost of [
    null,
    ConsoleAPIError.invalidResponse(),
    ConsoleAPIError.fromTransportFailure(new TypeError('network')),
  ]) {
    assert.match(words.submissionFailure(lost), /may have been recorded/u)
    assert.match(words.submissionFailure(lost), /recorded once/u)
  }
})

test('only devices the account still holds can be selected', () => {
  const device = (id, assignmentState) => ({ id, assignmentState })
  const selectable = words.selectableDevices([
    device('a', 'assigned'),
    device('b', 'no-longer-assigned'),
    device('c', 'unknown'),
  ])
  assert.deepEqual(
    selectable.map(({ id }) => id),
    ['a'],
  )
})

test('Setup Assistant sign-in sends account options only for Macs waiting for settings', () => {
  const options = {
    ...draft,
    requireSignIn: true,
    prefillPrimaryAccount: true,
    lockPrimaryAccount: true,
  }
  const input = words.draftInput(options, [])
  assert.equal(input.requireSignIn, true)
  assert.equal(input.prefillPrimaryAccount, true)
  assert.equal(input.lockPrimaryAccount, true)
  for (const patch of [
    { platform: 'ios' },
    { platform: 'ipados' },
    { awaitDeviceConfigured: false },
  ]) {
    const mobile = words.draftInput({ ...options, ...patch }, [])
    assert.equal(mobile.requireSignIn, true)
    assert.equal(mobile.prefillPrimaryAccount, undefined)
    assert.equal(mobile.lockPrimaryAccount, undefined)
  }
  assert.equal(words.draftInput(draft, []).requireSignIn, undefined)
})
