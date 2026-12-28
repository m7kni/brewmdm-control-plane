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
  '/src/features/third-party-patcher/third-party-patcher-api.ts',
)
const model = await server.ssrLoadModule(
  '/src/features/third-party-patcher/third-party-patcher.ts',
)
const devicePanel = await server.ssrLoadModule(
  '/src/features/third-party-patcher/DeviceAppAutoPatchPanel.tsx',
)
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const { consoleRoutes, consoleRouteForPath } = await server.ssrLoadModule(
  '/src/app/route-manifest.ts',
)
const { editorEntries } = await server.ssrLoadModule(
  '/src/features/settings-directory/settings-directory.ts',
)
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)

test.after(async () => {
  await server.close()
})

const control = (key, kind, preset, rest = {}) => ({
  key,
  group: 'deadlines',
  label: `Label ${key}`,
  help: '',
  kind,
  minimum: null,
  maximum: null,
  unit: '',
  choices: [],
  format: '',
  preset,
  when: [],
  whenUnmet: 'No effect.',
  ...rest,
})
const windows = { key: 'Windows', value: true, not: false }
const release = {
  tag: '1.5.5',
  revision: 'b3c6',
  packageSha256: 'aa',
  controls: [
    control('Windows', 'boolean', false),
    control('Style', 'choice', 'note', {
      choices: [
        { value: 'note', label: 'Notifications' },
        { value: 'large', label: 'A window' },
      ],
    }),
    control('Exit', 'boolean', true, { when: [windows] }),
    control('ExitSeconds', 'integer', 60, {
      minimum: 10,
      maximum: 3600,
      when: [windows, { key: 'Exit', value: true, not: false }],
    }),
    control('Menu', 'text', '30,60', {
      format: 'minutes',
      when: [windows, { key: 'Style', value: 'note', not: true }],
    }),
    control('Company', 'text', 'Org', {
      when: [{ key: '@offers', value: true, not: false }],
    }),
  ],
  keys: [
    { key: 'Windows', disposition: 'control', reason: '', type: 'boolean' },
  ],
  preset: {
    preset: 'patch-selected-titles',
    openWork: 'preserve',
    titles: [],
    values: { Windows: false, Style: 'note' },
    notifierProfile: true,
    availableSoftwareAccess: false,
  },
}
const title = (label, install = 'update', delayDays = null) => ({
  label,
  managedBy: 'patcher',
  install,
  delayDays,
})
const preview = {
  release: '1.5.5',
  settings: release.preset,
  issues: [],
  rendered: {
    profiles: [
      {
        payload: 'preferences',
        identifier: 'com.brewmdm.third-party-patcher.preferences',
        payloadType: 'com.gilburns.patcher',
        included: true,
        applies: 'Always.',
        access: [],
        sha256: 'a'.repeat(64),
        properties: [
          { key: 'Windows', type: 'boolean', value: false, source: 'control' },
        ],
      },
    ],
    omissions: [{ key: 'WebhookURLSlack', reason: 'A secret.' }],
    managedLabels: ['firefox'],
  },
}
const view = {
  groups: [{ id: 'deadlines', label: 'Deadlines' }],
  releases: [release],
  defaultRelease: '1.5.5',
  maximumTitles: 200,
  revisions: [
    {
      revision: 1,
      release: '1.5.5',
      savedAt: '2026-11-30T16:00:00Z',
      savedBy: 'u',
    },
  ],
  revisionsTruncated: false,
  publications: [],
  saveAvailable: true,
  publicationAvailable: false,
}

test('the page has a route, and Settings links to it', () => {
  const route = consoleRoutes.find(({ id }) => id === 'third-party-patcher')
  assert.equal(route?.capability, 'operations.read')
  const entry = editorEntries.find(({ id }) => id === 'third-party-patcher')
  assert.equal(consoleRouteForPath(entry.href)?.id, 'third-party-patcher')
  assert.equal(entry.capability, 'operations.read')
})

test('a control applies only while every condition holds', () => {
  const applies = (key, settings) =>
    model.controlApplies(
      release.controls.find((candidate) => candidate.key === key),
      settings,
    )
  assert.equal(applies('Exit', release.preset), false)
  const on = {
    ...release.preset,
    values: { ...release.preset.values, Windows: true },
  }
  assert.equal(applies('Exit', on), true)
  assert.equal(applies('Menu', on), false, 'a negated condition')
  assert.equal(
    applies('Menu', { ...on, values: { ...on.values, Style: 'large' } }),
    true,
  )
  assert.equal(applies('Company', on), false)
  assert.equal(
    applies('Company', { ...on, titles: [title('slack', 'offer')] }),
    true,
  )
  assert.equal(
    applies('Company', {
      ...on,
      titles: [
        { label: 'slack', managedBy: 'other', install: '', delayDays: null },
      ],
    }),
    false,
  )
})

test('turning a feature on fills its controls, and off drops them', () => {
  const on = model.settleValues(release, {
    ...release.preset,
    values: { Windows: true, Style: 'note' },
  })
  assert.deepEqual(on.values, {
    Windows: true,
    Style: 'note',
    Exit: true,
    ExitSeconds: 60,
  })
  const kept = model.settleValues(release, {
    ...on,
    values: { ...on.values, ExitSeconds: 90 },
  })
  assert.equal(kept.values.ExitSeconds, 90)
  const off = model.settleValues(release, {
    ...kept,
    values: { ...kept.values, Windows: false },
  })
  assert.deepEqual(off.values, { Windows: false, Style: 'note' })
})

test('types, ranges and formats are checked before anything is sent', () => {
  const error = (key, value) =>
    model.controlError(
      release.controls.find((candidate) => candidate.key === key),
      value,
    )
  for (const value of [9, 3601, 60.5, Number.NaN, '60', undefined])
    assert.notEqual(error('ExitSeconds', value), null, String(value))
  assert.equal(error('ExitSeconds', 10), null)
  assert.notEqual(error('Windows', 1), null)
  assert.notEqual(error('Style', 'ignore'), null)
  for (const value of ['', '60,30', '30,30', '1', 'a', '30, 60'])
    assert.notEqual(error('Menu', value), null, value)
  assert.equal(error('Menu', '5,30,10080'), null)
  const formatted = (format, value) =>
    model.controlError(control('x', 'text', '', { format }), value)
  assert.equal(formatted('time', '23:59'), null)
  assert.notEqual(formatted('time', '24:00'), null)
  assert.equal(formatted('rate', '500K'), null)
  assert.notEqual(formatted('rate', '500 KB'), null)
  assert.notEqual(formatted('colour', ''), null)
  assert.equal(formatted('colour', `${'#'}00A4C7`), null)
  assert.notEqual(formatted('path', '/a/../b'), null)
  assert.notEqual(formatted('link', 'http://example.test'), null)
  assert.equal(formatted('email', ''), null)
  assert.deepEqual(
    model.settingsErrors(release, {
      ...release.preset,
      values: { Windows: 'yes', Style: 'note' },
      titles: [title('zoom'), title('zoom'), title('Wild*')],
    }),
    {
      Windows: 'Choose on or off.',
      'title:0': 'This title is listed twice. Each title has one owner.',
      'title:1': 'This title is listed twice. Each title has one owner.',
      'title:2':
        'Use the label name: lower-case letters, digits, dots, hyphens and underscores.',
    },
  )
  assert.notEqual(model.titleError(title('zoom', 'update', 91), []), null)
  assert.notEqual(model.titleError(title('thirdpartypatcher'), []), null)
  assert.equal(
    model.titleError(title('zoom', 'update', 0), [title('zoom')]),
    null,
  )
})

test('an upgrade fills applicable defaults without silently removing unsupported values', () => {
  const upgraded = model.settleValues(release, {
    ...release.preset,
    values: { Windows: true, Style: 'note', Gone: false },
  })
  assert.deepEqual(upgraded.values, {
    Windows: true,
    Style: 'note',
    Exit: true,
    ExitSeconds: 60,
    Gone: false,
  })
  const edited = model.settleValues(release, {
    ...upgraded,
    values: { ...upgraded.values, ExitSeconds: 90 },
  })
  assert.deepEqual(model.unsupportedKeys(release, edited), ['Gone'])
  assert.deepEqual(
    model.settleValues(release, edited, { removeUnsupported: true }).values,
    { Windows: true, Style: 'note', Exit: true, ExitSeconds: 90 },
  )
})

test('an upgrade names each value the new release does not support', () => {
  assert.deepEqual(
    model.unsupportedKeys(release, {
      ...release.preset,
      values: { ...release.preset.values, Gone: true },
    }),
    ['Gone'],
  )
})

test('a comparison shows every difference in the words of the form', () => {
  const after = {
    ...preview,
    settings: {
      ...release.preset,
      openWork: 'ask',
      titles: [title('zoom', 'require', 3)],
      values: { Windows: true, Style: 'large' },
      availableSoftwareAccess: true,
    },
    rendered: {
      ...preview.rendered,
      profiles: [{ ...preview.rendered.profiles[0], sha256: 'b'.repeat(64) }],
    },
  }
  assert.deepEqual(
    model.compareRevisions(preview, preview, release.controls),
    [],
  )
  assert.deepEqual(model.compareRevisions(preview, after, release.controls), [
    { what: 'Open apps', from: 'Keep open work', to: 'Ask first' },
    {
      what: 'Title zoom',
      from: 'Not selected',
      to: 'Install if missing, and update, after 3 days',
    },
    { what: 'Label Style', from: 'Notifications', to: 'A window' },
    { what: 'Label Windows', from: 'Off', to: 'On' },
    { what: 'Available Software access', from: 'Off', to: 'On' },
    {
      what: 'Profile preferences',
      from: 'a'.repeat(12),
      to: 'b'.repeat(12),
    },
  ])
})

test('a blocking problem or an unrendered revision stops a publication', () => {
  assert.equal(model.publicationBlock(preview), null)
  assert.match(model.publicationBlock(null), /Open a saved revision/)
  assert.match(
    model.publicationBlock({ ...preview, rendered: null }),
    /cannot render/,
  )
  const issue = { code: 'c', severity: 'blocking', field: 'f', message: 'm' }
  assert.equal(
    model.publicationBlock({ ...preview, issues: [issue] }),
    'Resolve 1 problem first.',
  )
  assert.equal(
    model.publicationBlock({
      ...preview,
      issues: [{ ...issue, severity: 'note' }],
    }),
    null,
  )
})

function client(status, body) {
  const calls = []
  return {
    calls,
    api: api.createThirdPartyPatcherApi({
      cookies: () => '__Host-brewmdm-csrf=token',
      fetch: async (path, init) => {
        calls.push({
          path,
          method: init.method,
          headers: init.headers,
          body: init.body === undefined ? undefined : JSON.parse(init.body),
        })
        return new Response(JSON.stringify(body), {
          status,
          headers: { 'Content-Type': 'application/json' },
        })
      },
    }),
  }
}

test('each request has the expected path, body and headers', async () => {
  const revision = { ...view.revisions[0], preview }
  const read = client(200, view)
  assert.deepEqual((await read.api.view()).revisions, view.revisions)
  assert.deepEqual(read.calls[0], {
    path: '/api/v1/settings/third-party-patcher',
    method: 'GET',
    headers: { 'X-CSRF-Token': 'token' },
    body: undefined,
  })
  const saved = client(201, revision)
  await saved.api.save('1.5.5', release.preset, 4)
  assert.deepEqual(saved.calls[0], {
    path: '/api/v1/settings/third-party-patcher/revisions',
    method: 'POST',
    headers: { 'X-CSRF-Token': 'token', 'Content-Type': 'application/json' },
    body: { release: '1.5.5', settings: release.preset, expectedRevision: 4 },
  })
  const publication = client(201, {
    publication: 8,
    revision: 2,
    release: '1.5.5',
    publishedAt: '2026-11-30T16:00:00Z',
    publishedBy: 'u',
    preferencesSha256: 'a',
    notificationsSha256: '',
    accessSha256: '',
  })
  const previewed = model.previewDigests(preview.rendered)
  assert.equal((await publication.api.publish(2, 7, previewed)).publication, 8)
  assert.deepEqual(publication.calls[0].body, {
    revision: 2,
    expectedPublication: 7,
    preferencesSha256: 'a'.repeat(64),
    notificationsSha256: '',
    accessSha256: '',
  })
})

test('the App Auto-Patch preview only shows the group and preference just requested', async () => {
  const groupId = '33333333-3333-4333-8333-333333333333'
  const enrolmentId = '44444444-4444-4444-8444-444444444444'
  const mac = { enrolmentId, deviceName: 'Fixture Mac' }
  const scope = {
    groupId,
    revision: 2,
    asOf: '2099-01-01T00:00:00Z',
    macs: [mac],
  }
  const bare = {
    release: '4.1.0-160',
    ignoreExternalDrives: false,
    installerSha256: 'b'.repeat(64),
    contentSha256: 'd'.repeat(64),
    replacementNotice: 'Installing removes 3.x.',
    approvals: ['It can show notifications.'],
    titlePreferencesSha256: '',
    settings: {},
    preferences: {
      domain: 'xyz.techitout.appAutoPatch',
      identifier: 'com.example.preview.preferences',
      sha256: 'c'.repeat(64),
    },
    scope: null,
    titles: [],
  }
  const unassigned = client(200, bare)
  assert.deepEqual(await unassigned.api.previewAppAutoPatch(false), bare)
  assert.deepEqual(unassigned.calls[0].body, {
    release: '4.1.0-160',
    ignoreExternalDrives: false,
  })

  const targeted = client(200, { ...bare, scope })
  assert.deepEqual(
    (await targeted.api.previewAppAutoPatch(false, groupId)).scope,
    scope,
  )
  assert.deepEqual(targeted.calls[0].body, {
    release: '4.1.0-160',
    ignoreExternalDrives: false,
    groupId,
  })

  const empty = { ...scope, macs: [] }
  assert.deepEqual(
    (
      await client(200, { ...bare, scope: empty }).api.previewAppAutoPatch(
        false,
        groupId,
      )
    ).scope,
    empty,
  )
  for (const response of [
    bare,
    { ...bare, ignoreExternalDrives: true, scope },
    { ...bare, scope: { ...scope, groupId: enrolmentId } },
    { ...bare, scope: { ...scope, macs: [mac, mac] } },
    { ...bare, scope, replacementNotice: undefined },
    { ...bare, scope, replacementNotice: '' },
    { ...bare, scope, approvals: undefined },
    { ...bare, scope, approvals: [] },
    { ...bare, scope, approvals: [''] },
    { ...bare, scope, contentSha256: undefined },
    { ...bare, scope, titlePreferencesSha256: undefined },
    { ...bare, scope, titlePreferencesSha256: 'f'.repeat(63) },
    { ...bare, scope, contentSha256: 'd'.repeat(63) },
    { ...bare, scope, contentSha256: 'D'.repeat(64) },
    { ...bare, scope, contentSha256: 'g'.repeat(64) },
  ]) {
    await assert.rejects(
      client(200, response).api.previewAppAutoPatch(false, groupId),
      ConsoleAPIError,
    )
  }
})

test('the App Auto-Patch settings are sent, echoed and recorded as they were chosen', async () => {
  const settings = {
    deferralMinutes: 1440,
    deadlineDays: 3,
    notifications: false,
    updateWithoutLogin: true,
  }
  const response = {
    release: '4.1.0-160',
    ignoreExternalDrives: true,
    installerSha256: 'b'.repeat(64),
    contentSha256: 'd'.repeat(64),
    replacementNotice: 'Installing removes 3.x.',
    approvals: ['It can show notifications.'],
    titlePreferencesSha256: '',
    settings,
    preferences: {
      domain: 'xyz.techitout.appAutoPatch',
      identifier: 'com.example.preview.preferences',
      sha256: 'c'.repeat(64),
    },
    scope: null,
    titles: [],
  }
  const preview = (answer, asked = settings) => {
    const fixture = client(200, answer)
    return {
      calls: fixture.calls,
      result: fixture.api.previewAppAutoPatch(true, undefined, [], asked),
    }
  }
  const sent = preview(response)
  const reviewed = await sent.result
  assert.deepEqual(reviewed.settings, settings)
  assert.deepEqual(sent.calls[0].body, {
    release: '4.1.0-160',
    ignoreExternalDrives: true,
    settings,
  })
  // A digest that covers other settings than the ones chosen is not theirs.
  for (const echoed of [
    undefined,
    {},
    { ...settings, deferralMinutes: 60 },
    { ...settings, notifications: true },
    { ...settings, updateWithoutLogin: false },
    { ...settings, updateWithoutLogin: undefined },
    { ...settings, updateWithoutLogin: 'on' },
    { ...settings, deadlineDays: 7 },
  ])
    await assert.rejects(
      preview({ ...response, settings: echoed }).result,
      ConsoleAPIError,
    )
  await assert.rejects(preview(response, {}).result, ConsoleAPIError)

  const change = client(200, { id: '66666666-6666-4666-8666-666666666666' })
  await change.api.changeAssignment(
    {
      targetKind: 'group',
      targetId: '33333333-3333-4333-8333-333333333333',
    },
    undefined,
    { preview: reviewed, follow: false },
  )
  assert.deepEqual(change.calls[0].body.review.settings, settings)
})

test('a Mac shows App Auto-Patch without making up what it has not reported', async () => {
  const mac = {
    enrolmentId: '44444444-4444-4444-8444-444444444444',
    deviceName: 'Fixture Mac',
    state: 'assigned',
    contentSha256: 'd'.repeat(64),
    rolloutState: 'eligible',
    rolloutReason: '',
    rolloutFailure: null,
    observedInstallation: 'managed',
    installedBuild: '160',
    patcherLeftBehind: false,
    definitionFiles: 'installed',
    definitionFilesObservedAt: null,
    definitionFilesCurrent: true,
    installedRelease: '4.1.0',
    titles: [
      {
        itemId: '55555555-5555-4555-8555-555555555555',
        displayName: 'Fixture Tool',
        state: 'active',
        publisherChange: null,
      },
    ],
    lastReportAt: '2026-12-22T03:00:00Z',
  }
  const read = client(200, mac)
  assert.deepEqual(await read.api.device(mac.enrolmentId), mac)
  assert.equal(
    read.calls[0].path,
    `/api/v1/mdm/enrolments/${mac.enrolmentId}/app-auto-patch`,
  )
  for (const broken of [
    { ...mac, enrolmentId: '77777777-7777-4777-8777-777777777777' },
    { ...mac, deviceName: undefined },
    { ...mac, titles: undefined },
    { ...mac, titles: [{ ...mac.titles[0], state: 'released' }] },
    { ...mac, titles: [{ ...mac.titles[0], publisherChange: undefined }] },
    { ...mac, lastReportAt: undefined },
    { ...mac, rolloutFailure: undefined },
    { ...mac, rolloutFailure: { domain: null, code: 1, reason: '' } },
  ])
    await assert.rejects(
      client(200, broken).api.device(mac.enrolmentId),
      ConsoleAPIError,
    )

  const facts = (value) =>
    Object.fromEntries(
      [
        ...renderToStaticMarkup(
          createElement(devicePanel.DeviceAppAutoPatchFacts, { mac: value }),
        ).matchAll(/<dt[^>]*>(.*?)<\/dt><dd[^>]*>(.*?)<\/dd>/gu),
      ].map(([, label, text]) => [label, text.replace(/<[^>]*>/gu, '')]),
    )
  const known = facts(mac)
  assert.equal(known.Assignment, 'Assigned')
  assert.equal(known.Installed, 'Installed, release 4.1.0 (build 160)')
  assert.equal(known['Titles managed'], 'Fixture Tool (may be updated)')
  assert.match(known['Last report'], /2026/u)

  const awaitingInventory = {
    ...mac,
    rolloutReason: 'installer-pending',
    observedInstallation: 'absent',
    installedBuild: '',
    installedRelease: '',
    definitionFilesObservedAt: '2026-12-22T03:00:00Z',
    titles: [],
  }
  const pending = facts(awaitingInventory)
  assert.equal(pending.Installed, 'Missing from the Mac’s app list')
  assert.match(
    pending.Rollout,
    /^In progress\. .*app list.*Spotlight.*mdutil -s \/System\/Volumes\/Data/u,
  )
  assert.doesNotMatch(pending.Rollout, /Failed|sudo/u)
  assert.equal(pending['Titles managed'], 'None')
  for (const change of [
    { definitionFiles: 'helper-pending' },
    { definitionFilesCurrent: false },
    { observedInstallation: 'managed' },
    { rolloutReason: 'inventory-required' },
  ]) {
    assert.doesNotMatch(
      facts({ ...awaitingInventory, ...change }).Rollout,
      /Spotlight/u,
    )
  }

  const change =
    'The publisher changed. The app is signed by team AWEYX923UX, not 6EPAF2X3PR.'
  const changed = facts({
    ...mac,
    titles: [{ ...mac.titles[0], publisherChange: change }],
  })
  assert.equal(changed['Titles managed'], 'Fixture Tool (publisher changed)')
  assert.equal(changed['Replace Fixture Tool'], change)

  const unvisited = facts({
    ...mac,
    state: 'unassigned',
    rolloutState: '',
    observedInstallation: '',
    installedBuild: '',
    installedRelease: '',
    definitionFiles: '',
    titles: [],
    lastReportAt: null,
  })
  assert.deepEqual(unvisited, {
    Assignment: 'Not assigned',
    Installed: 'Not known',
    Rollout: 'Nothing sent',
    'Titles managed': 'None',
    'Definition files': 'Not sent',
    'Last report': 'Not reported',
  })

  const failed = (rolloutReason, rolloutFailure) =>
    facts({ ...mac, rolloutReason, rolloutFailure }).Rollout
  const refusal = {
    domain: 'NSOSStatusErrorDomain',
    code: '-67050',
    reason: '',
    at: '2026-12-23T15:00:00Z',
  }
  const refused = failed('installer-install-failed', refusal)
  assert.match(
    refused,
    /^Failed\. .*NSOSStatusErrorDomain -67050\. Answered .*2026.*\.$/u,
  )
  assert.doesNotMatch(refused, /Spotlight|replace the assignment/u)
  assert.match(
    failed('installer-install-failed', { ...refusal, domain: 'other' }),
    /error: Unlisted error domain -67050\. Answered /u,
  )
  assert.match(
    failed('installer-install-failed', {
      domain: null,
      code: null,
      reason: 'The device rejected the command.',
      at: refusal.at,
    }),
    /^Failed\. .* The device rejected the command\. Answered /u,
  )
  for (const [step, name] of [
    ['definitions-install-failed', 'the definition files'],
    ['installer-install-failed', 'App Auto-Patch'],
  ]) {
    const message = failed(step, refusal)
    assert.ok(message.startsWith(`Failed. The Mac could not install ${name}.`))
    assert.match(message, /check .*install\.log.*NSOSStatusErrorDomain -67050/i)
    assert.doesNotMatch(message, /replace the assignment/u)
  }
  const usedUp = failed('definitions-attempts-exhausted', refusal)
  assert.match(usedUp, /^Failed\. .*-67050\. .*replace the assignment/u)
  assert.doesNotMatch(
    failed('definitions-attempts-exhausted', null),
    /Spotlight/u,
  )
  assert.match(
    failed('installer-not-seen', null),
    /^Failed\. .*Spotlight.*mdutil -i on \/System\/Volumes\/Data on the Mac\.$/u,
  )
  assert.match(
    failed('installer-attempts-exhausted', null),
    /Spotlight.*replace the assignment/u,
  )
  assert.deepEqual(
    (
      await client(200, { ...mac, rolloutFailure: refusal }).api.device(
        mac.enrolmentId,
      )
    ).rolloutFailure,
    refusal,
  )

  const leaving = facts({
    ...mac,
    state: 'unassigned',
    rolloutState: 'withdrawal-pending',
    rolloutReason: 'patcher-installed',
    titles: [],
  })
  assert.match(leaving.Rollout, /^Withdrawal pending\. .*Remove the app/u)
})

test('App Auto-Patch only presents the catalogue bindings requested for update', async () => {
  const title = {
    itemId: '55555555-5555-4555-8555-555555555555',
    patcherLabel: 'fixture-tool',
  }
  const checked = {
    ...title,
    displayName: 'Fixture Tool',
    targetBundleIdentifier: 'com.example.tool',
    publisherTeamId: 'ABCDEFGHIJ',
    install: 'update',
  }
  const response = {
    release: '4.1.0-160',
    ignoreExternalDrives: false,
    installerSha256: 'b'.repeat(64),
    contentSha256: 'd'.repeat(64),
    replacementNotice: 'Installing removes 3.x.',
    approvals: ['It can show notifications.'],
    titlePreferencesSha256: '',
    settings: {},
    preferences: {
      domain: 'xyz.techitout.appAutoPatch',
      identifier: 'com.example.preview.preferences',
      sha256: 'c'.repeat(64),
    },
    scope: null,
    titles: [checked],
  }
  const fixture = client(200, response)
  assert.deepEqual(
    (await fixture.api.previewAppAutoPatch(false, undefined, [title])).titles,
    [checked],
  )
  assert.deepEqual(fixture.calls[0].body, {
    release: '4.1.0-160',
    ignoreExternalDrives: false,
    titles: [title],
  })
  const chrome = { ...title, patcherLabel: 'googlechromepkg' }
  const browser = {
    ...checked,
    ...chrome,
    targetBundleIdentifier: 'com.google.Chrome',
  }
  const mixedCase = client(200, { ...response, titles: [browser] })
  assert.deepEqual(
    (await mixedCase.api.previewAppAutoPatch(false, undefined, [chrome]))
      .titles,
    [browser],
  )
  for (const titles of [
    [],
    [{ ...checked, targetBundleIdentifier: 'com..example' }],
    [{ ...checked, targetBundleIdentifier: 'com.example/Tool' }],
    [{ ...checked, patcherLabel: 'different-label' }],
    [{ ...checked, install: 'require' }],
  ]) {
    await assert.rejects(
      client(200, { ...response, titles }).api.previewAppAutoPatch(
        false,
        undefined,
        [title],
      ),
      ConsoleAPIError,
    )
  }
})

test('assignments keep the rollout decision apart from the desired scope', async () => {
  const snapshot = {
    optedIn: true,
    truncated: false,
    assignments: [
      {
        id: '66666666-6666-4666-8666-666666666666',
        targetKind: 'group',
        targetId: '33333333-3333-4333-8333-333333333333',
        name: 'Fixture Macs',
        effect: 'include',
        publicationPolicy: 'fixed',
        contentSha256: 'd'.repeat(64),
        needsReview: false,
        settings: { deferralMinutes: 1440, notifications: false },
        deliveryReady: true,
        activeMacs: 1,
      },
    ],
    macs: [
      {
        enrolmentId: '44444444-4444-4444-8444-444444444444',
        deviceName: 'Fixture Mac',
        state: 'assigned',
        contentSha256: 'd'.repeat(64),
        rolloutState: 'held',
        rolloutReason: 'independent-installation',
        rolloutFailure: null,
        observedInstallation: 'independent',
        installedBuild: '',
        patcherLeftBehind: false,
        definitionFiles: 'incomplete',
        definitionFilesObservedAt: '2026-12-22T03:00:00.123456Z',
        definitionFilesCurrent: false,
      },
    ],
  }
  assert.deepEqual(await client(200, snapshot).api.assignments(), snapshot)
  for (const mac of [
    { ...snapshot.macs[0], deviceName: undefined },
    { ...snapshot.macs[0], rolloutState: 'installed' },
    { ...snapshot.macs[0], observedInstallation: undefined },
    { ...snapshot.macs[0], patcherLeftBehind: undefined },
    { ...snapshot.macs[0], definitionFiles: 'acknowledged' },
    { ...snapshot.macs[0], definitionFilesObservedAt: undefined },
  ]) {
    await assert.rejects(
      client(200, { ...snapshot, macs: [mac] }).api.assignments(),
      ConsoleAPIError,
    )
  }
})

test('a publication is bound to every digest of the preview that was read', () => {
  const [preferences] = preview.rendered.profiles
  assert.deepEqual(
    model.previewDigests({
      ...preview.rendered,
      profiles: [
        preferences,
        { ...preferences, payload: 'notifications', sha256: 'b' },
        { ...preferences, payload: 'available-software-access', sha256: 'c' },
      ],
    }),
    {
      preferencesSha256: 'a'.repeat(64),
      notificationsSha256: 'b',
      accessSha256: 'c',
    },
  )
})

test('a changed preview and a changed profile are told apart', async () => {
  const failure = async (status, error, action = 'publish') => {
    try {
      const { api: patcher } = client(status, { error })
      if (action === 'save') await patcher.save('1.5.5', release.preset, 1)
      else await patcher.publish(1, 0, model.previewDigests(preview.rendered))
    } catch (caught) {
      return model.failureMessage(caught, action)
    }
    return null
  }
  assert.match(
    await failure(409, 'preview-changed'),
    /This request did not publish anything\. Open the revision again/,
  )
  assert.match(
    await failure(409, 'invalid-state'),
    /^This request made no change\. Refresh and check the published revision before publishing again\./,
  )
  assert.match(
    await failure(409, 'invalid-state', 'save'),
    /^This request made no change\. Refresh and check Revisions before saving again\./,
  )
  assert.match(await failure(403, 'forbidden'), /not allowed/)
  assert.match(await failure(409, undefined), /do not know.*Refresh/)
  assert.match(await failure(503, 'unavailable'), /do not know.*Refresh/)
})

test('unconfirmed writes direct the operator to the recorded result', async () => {
  for (const operation of ['save', 'publish']) {
    for (const response of ['lost', 'broken JSON', 'wrong shape']) {
      const apiClient = api.createThirdPartyPatcherApi({
        cookies: () => '__Host-brewmdm-csrf=token',
        fetch: async () => {
          if (response === 'lost') throw new TypeError('connection closed')
          return new Response(response === 'broken JSON' ? '{' : '{}', {
            status: 201,
          })
        },
      })
      await assert.rejects(
        operation === 'save'
          ? apiClient.save('1.5.5', release.preset, 4)
          : apiClient.publish(2, 7, model.previewDigests(preview.rendered)),
        (error) => {
          const guidance = model.failureMessage(error, operation)
          assert.match(guidance, /do not know/)
          assert.match(
            guidance,
            operation === 'save'
              ? /Refresh and check Revisions/
              : /Refresh and check Published revision/,
          )
          return true
        },
      )
    }
  }
})

const lost = new TypeError('connection closed')

test('only a read that started after the write failed shows its result', () => {
  for (const [action, other, warning] of [
    ['save', 'publish', /whether the revision was saved/],
    ['publish', 'save', /whether the revision was published/],
  ]) {
    // Reads 1 to 3 had started when the write failed; 2 and 3 were still open.
    const writes = model.holdFailedWrite({}, action, lost, 3)
    for (const shown of [1, 2, 3])
      assert.match(
        model.lastKnownWrites(writes, shown)[action].warning,
        warning,
      )
    assert.equal(model.lastKnownWrites(writes, 4)[action], undefined)
    assert.equal(model.lastKnownWrites(writes, 1)[other], undefined)
  }
})

test('confirmed writes leave only their own records last known until a newer read', () => {
  for (const [action, other] of [
    ['save', 'publish'],
    ['publish', 'save'],
  ]) {
    const writes = model.holdConfirmedWrite({}, action, 3)
    for (const shown of [1, 3]) {
      const lastKnown = model.lastKnownWrites(writes, shown)
      assert.equal(lastKnown[action]?.warning, null)
      assert.equal(lastKnown[other], undefined)
    }
    assert.equal(model.lastKnownWrites(writes, 4)[action], undefined)
    assert.equal(model.recoveredSaveGuidance(writes, 4), null)
  }
})

test('a recovered read after an unconfirmed save calls for review before retry', () => {
  const writes = model.holdFailedWrite({}, 'save', lost, 3)
  assert.equal(model.recoveredSaveGuidance(writes, 3), null)
  assert.match(
    model.recoveredSaveGuidance(writes, 4) ?? '',
    /Check Revisions.*If you find your saved settings, open that revision instead of saving again/,
  )
  assert.equal(
    model.recoveredSaveGuidance(
      model.holdFailedWrite({}, 'publish', lost, 3),
      4,
    ),
    null,
  )
})

test('an unconfirmed write outlasts a refused one and a second one starts again', () => {
  const save = model.holdFailedWrite({}, 'save', lost, 1)
  const refused = new api.PatcherRefusal([])
  assert.equal(model.holdFailedWrite(save, 'save', refused, 2), save)
  assert.deepEqual(model.holdFailedWrite({}, 'save', refused, 1), {})

  const both = model.holdFailedWrite(save, 'publish', lost, 2)
  assert.match(model.lastKnownWrites(both, 1).save.warning, /saved/)
  assert.match(model.lastKnownWrites(both, 1).publish.warning, /published/)
  assert.equal(model.lastKnownWrites(both, 2).save, undefined)
  assert.match(model.lastKnownWrites(both, 2).publish.warning, /published/)

  const again = model.holdFailedWrite(both, 'save', lost, 4)
  assert.match(model.lastKnownWrites(again, 4).save.warning, /saved/)
  assert.equal(model.lastKnownWrites(again, 5).save, undefined)
})

test('a refusal carries its issues, and a malformed answer is refused', async () => {
  const issues = [
    {
      code: 'unsupported-preference',
      severity: 'invalid',
      field: 'Gone',
      message: 'Release 1.6.0 does not read Gone.',
    },
  ]
  const refused = client(422, { error: 'invalid-settings', issues })
  await assert.rejects(
    refused.api.save('1.6.0', release.preset, 1),
    (error) =>
      error instanceof api.PatcherRefusal && error.issues[0].field === 'Gone',
  )
  await assert.rejects(
    client(409, { error: 'invalid-state' }).api.publish(
      1,
      0,
      model.previewDigests(preview.rendered),
    ),
    (error) => error instanceof ConsoleAPIError && error.cause.status === 409,
  )
  for (const broken of [
    { ...view, releases: [{ ...release, controls: [{ key: 'x' }] }] },
    { ...view, saveAvailable: 'yes' },
    { ...view, revisions: [{ revision: 'one' }] },
  ])
    await assert.rejects(client(200, broken).api.view(), ConsoleAPIError)
})

test('App Auto-Patch device panel hides the fleet-only settings link from scoped sessions', () => {
  const renderPanel = (props) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(
          CapabilityProvider,
          {
            role: 'custom',
            ownerAuthority: false,
            sessionIdentity: {},
            ...props,
          },
          createElement(devicePanel.DeviceAppAutoPatchPanel, {
            enrolmentId: '44444444-4444-4444-8444-444444444444',
            api: { device: () => new Promise(() => {}) },
          }),
        ),
      ),
    )
  const href = /href="\/settings\/third-party-patcher"/u
  assert.match(
    renderPanel({ capabilities: ['fleet.read', 'operations.read'] }),
    href,
  )
  assert.doesNotMatch(renderPanel({ capabilities: ['fleet.read'] }), href)
  assert.doesNotMatch(
    renderPanel({
      deviceGroupScoped: true,
      capabilities: ['fleet.read', 'operations.read'],
    }),
    href,
  )
  assert.doesNotMatch(
    renderPanel({
      capabilities: ['fleet.read', 'operations.read'],
      assignments: [
        {
          id: '11111111-1111-4111-8111-111111111111',
          customRoleId: '22222222-2222-4222-8222-222222222222',
          limited: false,
          capabilities: ['fleet.read'],
        },
        {
          id: '33333333-3333-4333-8333-333333333333',
          customRoleId: '44444444-4444-4444-8444-444444444444',
          limited: true,
          capabilities: ['operations.read'],
        },
      ],
    }),
    href,
  )
})
