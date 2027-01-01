import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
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
  '/src/features/mdm-posture/posture-api.ts',
)
const presentation = await server.ssrLoadModule(
  '/src/features/mdm-posture/presentation.ts',
)
const devicePage = await server.ssrLoadModule(
  '/src/features/mdm-posture/MDMPostureDevicePage.tsx',
)
const fleetPage = await server.ssrLoadModule(
  '/src/features/mdm-posture/MDMPosturePage.tsx',
)
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
test.after(async () => {
  await server.close()
})

const fixture = (name) =>
  JSON.parse(readFileSync(new URL(`./${name}.fixture.json`, import.meta.url)))
const clone = (value) => structuredClone(value)

// Answers each fleet read from the pages by cursor and records its path.
async function withFleetPages(pages, run) {
  const saved = [globalThis.document, globalThis.fetch]
  const paths = []
  globalThis.document = { cookie: '__Host-brewmdm-csrf=fixture' }
  globalThis.fetch = async (path) => {
    paths.push(path)
    return Response.json(pages[path.split('cursor=')[1] ?? ''])
  }
  try {
    await run(paths)
  } finally {
    ;[globalThis.document, globalThis.fetch] = saved
  }
}

test('the fleet is loaded page by page', async () => {
  const whole = fixture('fleet')
  const [a, b] = [whole.devices[1].enrolmentId, whole.devices[3].enrolmentId]
  const page = (from, to, nextCursor) => ({
    ...clone(whole),
    complete: nextCursor === null,
    nextCursor,
    counts: from === 0 ? whole.counts : null,
    devices: clone(whole.devices.slice(from, to)),
  })
  const pages = { '': page(0, 2, a), [a]: page(2, 4, b), [b]: page(4, 6, null) }
  await withFleetPages(pages, async (paths) => {
    assert.deepEqual(await api.loadFleet(), api.parseFleet(whole))
    const base = '/api/v1/posture/devices'
    assert.deepEqual(paths, [
      base,
      `${base}?cursor=${a}`,
      `${base}?cursor=${b}`,
    ])
  })
  // One page alone is not the fleet, and a cursor must advance.
  assert.throws(() => api.parseFleet(pages['']))
  await withFleetPages({ ...pages, [a]: page(2, 4, a) }, async (paths) => {
    await assert.rejects(api.loadFleet())
    assert.equal(paths.length, 2)
  })
  // The first page may not count fewer devices than it lists.
  const short = page(0, 2, a)
  short.counts = { ...short.counts, nonCompliant: 0 }
  await withFleetPages({ '': short }, () => assert.rejects(api.loadFleet()))
})

test('posture totals keep the first read when devices change between pages', async () => {
  const whole = fixture('fleet')
  const [first, ...later] = whole.devices
  const cursor = first.enrolmentId
  // A non-compliant enrolment leaves between the count and the next read.
  later.splice(
    later.findIndex((device) => device.verdict.state === 'non-compliant'),
    1,
  )
  await withFleetPages(
    {
      '': { ...whole, devices: [first], complete: false, nextCursor: cursor },
      [cursor]: { ...whole, devices: later, counts: null },
    },
    async () => {
      const result = await api.loadFleet()
      assert.equal(result.devices.length, whole.devices.length - 1)
      assert.deepEqual(result.counts, whole.counts)
    },
  )
})

test('a shortened visible posture page retains its selection on continuation', async () => {
  const whole = fixture('fleet')
  const [first, ...later] = whole.devices
  const cursor = first.enrolmentId
  const targets = whole.devices.map(({ enrolmentId }) => [
    'enrolmentId',
    enrolmentId,
  ])
  const path = `/api/v1/posture/devices?${new URLSearchParams(targets)}`
  await withFleetPages(
    {
      '': { ...whole, devices: [first], complete: false, nextCursor: cursor },
      [cursor]: { ...whole, devices: later, counts: null },
    },
    async (paths) => {
      const result = await api.loadVisiblePosture(
        targets,
        new AbortController().signal,
      )
      assert.deepEqual(paths, [path, `${path}&cursor=${cursor}`])
      assert.deepEqual(result.devices, api.parseFleet(whole).devices)
    },
  )
})

test('the captured fleet, device and grant bodies parse', () => {
  const fleet = api.parseFleet(fixture('fleet'))
  assert.equal(fleet.devices.length, 6)
  assert.deepEqual(fleet.counts, {
    compliant: 1,
    nonCompliant: 3,
    stale: 1,
    unknown: 1,
    evaluationError: 0,
  })
  assert.equal(fleet.factMaxAgeSeconds, 86400)
  assert.deepEqual(
    fleet.policies.map((policy) => [policy.id, policy.rules.length]),
    [
      ['macos', 9],
      ['ios', 4],
    ],
  )
  assert.deepEqual(
    fleet.devices.map((device) => device.verdict.reason),
    [
      'excepted',
      'value-mismatch',
      'fact-stale',
      'device-offline',
      'value-mismatch',
      'reference-missing',
    ],
  )
  assert.deepEqual(
    fleet.devices.map((device) => device.platform),
    ['macos', 'macos', 'macos', 'macos', 'ios', 'ios'],
  )
  const view = api.parseDeviceView(fixture('device'))
  assert.equal(view.device.verdict.state, 'non-compliant')
  assert.equal(view.exceptions[0].state, 'revoked')
  const excepted = api.parseDeviceView(fixture('device-excepted'))
  const encryption = excepted.device.verdict.rules.find(
    (rule) => rule.ruleId === 'storage-encryption',
  )
  assert.equal(encryption.state, 'excepted')
  assert.equal(encryption.evidence[0].observed, false)
  assert.equal(
    api.parseExceptionResponse(fixture('grant')).ruleId,
    'storage-encryption',
  )
})

test('only the exact device detail accepts the closed declaration observation', () => {
  const view = fixture('device')
  assert.equal(api.parseDeviceView(view).invalidDeclaration, undefined)
  const evidence = {
    class: 'configuration',
    identifier: '😀'.repeat(128),
    observedAt: '2026-11-01T10:00:00.123456Z',
    focusKey: 'b'.repeat(64),
  }
  assert.deepEqual(
    api.parseDeviceView({ ...view, invalidDeclaration: evidence })
      .invalidDeclaration,
    evidence,
  )
  for (const invalidDeclaration of [
    null,
    { ...evidence, class: 'loader' },
    { ...evidence, identifier: `${evidence.identifier}a` },
    { ...evidence, observedAt: '2026-02-31T10:00:00Z' },
    { ...evidence, focusKey: 'B'.repeat(64) },
    { ...evidence, reportId: 'private' },
  ]) {
    assert.throws(() => api.parseDeviceView({ ...view, invalidDeclaration }))
  }
  assert.throws(() =>
    api.parseFleet({ ...fixture('fleet'), invalidDeclaration: evidence }),
  )
})

test('an unknown key, a wrong count or an inconsistent exception is refused', () => {
  const extra = clone(fixture('fleet'))
  extra.devices[0].verdict.score = 1
  assert.throws(
    () => api.parseFleet(extra),
    undefined,
    'an unknown verdict key',
  )
  const miscounted = clone(fixture('fleet'))
  miscounted.counts.compliant = 6
  assert.throws(
    () => api.parseFleet(miscounted),
    undefined,
    'counts that do not tally',
  )
  const unlisted = clone(fixture('fleet'))
  unlisted.devices[1].verdict.state = 'passing'
  assert.throws(() => api.parseFleet(unlisted), undefined, 'an unknown state')
  const exceptionless = clone(fixture('device-excepted'))
  for (const rule of exceptionless.device.verdict.rules)
    if (rule.state === 'excepted') rule.exception = null
  assert.throws(
    () => api.parseDeviceView(exceptionless),
    undefined,
    'an excepted rule with no exception',
  )
  const halfRevoked = clone(fixture('device'))
  halfRevoked.exceptions[0].revokedBy = null
  assert.throws(
    () => api.parseDeviceView(halfRevoked),
    undefined,
    'a revocation time without its actor',
  )
  const noBounds = clone(fixture('fleet'))
  delete noBounds.exceptionMaximumSeconds
  assert.throws(() => api.parseFleet(noBounds), undefined, 'a missing bound')
})

test('an excepted rule is never shown green and reasons state the server bounds', () => {
  assert.equal(presentation.stateTones.excepted, 'info')
  assert.notEqual(
    presentation.stateTones.excepted,
    presentation.stateTones.compliant,
  )
  const bounds = {
    factMaxAgeSeconds: 86400,
    offlineNonCompliantSeconds: 604800,
    exceptionMaximumSeconds: 7776000,
  }
  assert.equal(
    presentation.reasonText('fact-stale', bounds),
    'The newest report is older than 24 hours.',
  )
  assert.equal(
    presentation.reasonText('device-offline', bounds),
    'Not seen for more than 7 days.',
  )
  assert.match(
    presentation.reasonText('fact-not-collected', bounds),
    /does not count towards the device verdict/u,
  )
})

test('the expiry is the end of the chosen UTC day and the picker stops at the maximum', () => {
  assert.equal(api.expiryFor('2026-12-01'), '2026-12-01T23:59:59Z')
  assert.equal(api.expiryFor('2026-13-01'), null)
  assert.equal(api.expiryFor('tomorrow'), null)
  const now = new Date('2026-10-30T12:00:00Z')
  // 90 days later is 2027-01-28T12:00:00Z; the end of that day is past the
  // maximum, so the last offered day is the one before.
  assert.equal(devicePage.latestExpiryDate(now, 7776000), '2027-01-27')
  assert.equal(
    devicePage.latestExpiryDate(
      new Date('2026-10-30T00:00:00Z'),
      86400 + 86399,
    ),
    '2026-10-31',
  )
})

test('compliance that rests on an exception is labelled apart from plain compliance', () => {
  const fleet = api.parseFleet(fixture('fleet'))
  const excepted = fleet.devices[0].verdict
  assert.equal(presentation.verdictLabel(excepted), 'Compliant with exceptions')
  assert.equal(presentation.verdictTone(excepted), 'info')
  assert.match(
    presentation.verdictReasonText(excepted, fleet),
    /set aside by an Owner exception/u,
  )
  const plain = { ...excepted, reason: 'satisfied' }
  assert.equal(presentation.verdictLabel(plain), 'Compliant')
  assert.equal(presentation.verdictTone(plain), 'success')
})

test('a platform and an iOS rule are worded, and the old macOS words are unchanged', () => {
  assert.equal(presentation.platformLabel('macos'), 'macOS')
  assert.equal(presentation.platformLabel('ios'), 'iOS and iPadOS')
  assert.equal(presentation.platformLabel('tvos'), 'tvos')
  assert.equal(presentation.ruleLabel('passcode-required'), 'Passcode set')
  assert.equal(presentation.ruleLabel('jailbreak-blocked'), 'Not jailbroken')
  assert.equal(presentation.ruleLabel('firewall'), 'Firewall on')
})

test('a not-applicable rule parses, is neutral, and is neither a pass nor a gap', () => {
  const view = clone(fixture('device'))
  const rule = view.device.verdict.rules[0]
  rule.state = 'not-applicable'
  rule.reason = 'not-applicable'
  const parsed = api.parseDeviceView(view)
  assert.equal(parsed.device.verdict.rules[0].state, 'not-applicable')
  assert.equal(presentation.ruleStateLabels['not-applicable'], 'Not applicable')
  assert.equal(presentation.stateTones['not-applicable'], 'neutral')
  assert.notEqual(
    presentation.stateTones['not-applicable'],
    presentation.stateTones.compliant,
  )
  const bounds = {
    factMaxAgeSeconds: 86400,
    offlineNonCompliantSeconds: 604800,
    exceptionMaximumSeconds: 7776000,
  }
  assert.match(
    presentation.reasonText('not-applicable', bounds),
    /does not apply/u,
  )
  // The state and its reason travel together: neither alone is accepted.
  const stateOnly = clone(view)
  stateOnly.device.verdict.rules[0].reason = 'satisfied'
  assert.throws(() => api.parseDeviceView(stateOnly), undefined, 'state only')
  const reasonOnly = clone(fixture('device'))
  reasonOnly.device.verdict.rules[0].reason = 'not-applicable'
  assert.throws(
    () => api.parseDeviceView(reasonOnly),
    undefined,
    'a reason on a rule that applies',
  )
})

test('an unsupported control is visible on the device record without being a pass', () => {
  const view = fixture('device')
  const rule = view.device.verdict.rules.find(
    (item) => item.ruleId === 'gatekeeper-app-source',
  )
  const parsed = api.parseDeviceView(view)
  const markup = render(devicePage.RuleResults, { view: parsed })
  assert.match(markup, /App sources restricted<\/strong>.*Not yet supported/u)
  assert.match(markup, /does not count towards the device verdict/u)
  rule.reason = 'fact-missing'
  assert.throws(
    () => api.parseDeviceView(view),
    undefined,
    'missing is not unsupported',
  )
})

test('a rule switched off by the Owner parses, is shown as such and is never green', () => {
  const fleet = api.parseFleet(fixture('fleet'))
  const macos = fleet.policies.find((policy) => policy.id === 'macos')
  assert.deepEqual(
    macos.rules.filter((rule) => rule.switchedOff).map((rule) => rule.id),
    ['password-expiration'],
  )
  const switched = fleet.devices[1].verdict.rules.find(
    (rule) => rule.ruleId === 'password-expiration',
  )
  assert.equal(switched.state, 'switched-off')
  assert.equal(presentation.ruleStateLabels['switched-off'], 'Switched off')
  assert.equal(presentation.stateTones['switched-off'], 'neutral')
  assert.notEqual(
    presentation.stateTones['switched-off'],
    presentation.stateTones.compliant,
  )
  assert.match(
    presentation.reasonText('switched-off', fleet),
    /never counts as compliant/u,
  )
  // Compliance on the rules still assessed is labelled apart from plain
  // compliance, and a device with nothing assessed is unknown.
  const onSwitched = { ...fleet.devices[0].verdict, reason: 'switched-off' }
  assert.equal(
    presentation.verdictLabel(onSwitched),
    'Compliant with rules switched off',
  )
  assert.equal(presentation.verdictTone(onSwitched), 'info')
  const nothingAssessed = {
    ...fleet.devices[0].verdict,
    state: 'unknown',
    reason: 'switched-off',
  }
  assert.equal(presentation.verdictLabel(nothingAssessed), 'Unknown')
  assert.match(
    presentation.verdictReasonText(nothingAssessed, fleet),
    /nothing was assessed/u,
  )
  // The state and its reason travel together, and the switch is required.
  const stateOnly = clone(fixture('fleet'))
  stateOnly.devices[1].verdict.rules[5].reason = 'fact-not-collected'
  assert.throws(() => api.parseFleet(stateOnly), undefined, 'state only')
  const noSwitch = clone(fixture('fleet'))
  delete noSwitch.policies[0].rules[0].switchedOff
  assert.throws(() => api.parseFleet(noSwitch), undefined, 'no switch member')
})

test('iOS OS currency says when its reference is missing and its source is worded', () => {
  const fleet = api.parseFleet(fixture('fleet'))
  const osCurrent = fleet.devices[4].verdict.rules.find(
    (rule) => rule.ruleId === 'os-current',
  )
  assert.equal(osCurrent.state, 'unknown')
  assert.equal(osCurrent.reason, 'reference-missing')
  assert.match(
    presentation.reasonText('reference-missing', fleet),
    /cannot pass/u,
  )
  assert.equal(
    presentation.sourceLabels['mdm-os-observation'],
    'Reported OS version',
  )
})

test('a rule switch response parses only with every member', () => {
  const body = {
    schemaVersion: 1,
    switch: {
      policyId: 'macos',
      ruleId: 'password-required',
      switchedOff: true,
      changedBy: '11111111-1111-4111-8111-111111111111',
      changedAt: '2026-10-30T12:00:00Z',
    },
  }
  assert.equal(api.parseRuleSwitchResponse(body).switchedOff, true)
  const extra = clone(body)
  extra.switch.reason = 'not collected'
  assert.throws(() => api.parseRuleSwitchResponse(extra), undefined, 'extra')
  const textual = clone(body)
  textual.switch.switchedOff = 'true'
  assert.throws(() => api.parseRuleSwitchResponse(textual), undefined, 'text')
})

test('the iOS update delay is read with the fleet, unset until an Owner sets it', () => {
  const fleet = api.parseFleet(fixture('fleet'))
  assert.deepEqual(fleet.iosUpdateDelay, {
    delayDays: null,
    changedBy: null,
    changedAt: null,
    maximumDays: 90,
  })
  const set = clone(fixture('fleet'))
  set.iosUpdateDelay = clone(fixture('ios-update-delay')).iosUpdateDelay
  assert.equal(api.parseFleet(set).iosUpdateDelay.delayDays, 7)
  const missing = clone(fixture('fleet'))
  delete missing.iosUpdateDelay
  assert.throws(() => api.parseFleet(missing), undefined, 'no setting')
  for (const [name, mutate] of Object.entries({
    'an unknown member': (v) => (v.reason = 'patch window'),
    'a negative delay': (v) => (v.delayDays = -1),
    'a delay past the bound': (v) => (v.delayDays = 91),
    'a fractional delay': (v) => (v.delayDays = 7.5),
    'a text delay': (v) => (v.delayDays = '7'),
    'a delay with nobody who set it': (v) => {
      v.delayDays = 7
    },
    'who without when': (v) =>
      (v.changedBy = '11111111-1111-4111-8111-111111111111'),
    'no bound': (v) => (v.maximumDays = 0),
  })) {
    const bad = clone(fixture('fleet'))
    mutate(bad.iosUpdateDelay)
    assert.throws(() => api.parseFleet(bad), undefined, name)
  }
})

test('the macOS update delay is read with the fleet beside the iOS one', () => {
  const fleet = api.parseFleet(fixture('fleet'))
  assert.deepEqual(fleet.macosUpdateDelay, {
    delayDays: 14,
    changedBy: '11111111-1111-4111-8111-111111111111',
    changedAt: '2026-10-29T09:00:00Z',
    maximumDays: 90,
  })
  // The two settings are separate: the iOS one stays unset.
  assert.equal(fleet.iosUpdateDelay.delayDays, null)
  const missing = clone(fixture('fleet'))
  delete missing.macosUpdateDelay
  assert.throws(() => api.parseFleet(missing), undefined, 'no macOS setting')
  for (const [name, mutate] of Object.entries({
    'an unknown member': (v) => (v.reason = 'patch window'),
    'a delay past the bound': (v) => (v.delayDays = 91),
    'a delay with nobody who set it': (v) => {
      v.changedBy = null
      v.changedAt = null
    },
  })) {
    const bad = clone(fixture('fleet'))
    mutate(bad.macosUpdateDelay)
    assert.throws(() => api.parseFleet(bad), undefined, name)
  }
  const body = fixture('macos-update-delay')
  assert.equal(api.parseMacOSUpdateDelayResponse(body).delayDays, 7)
  // Each response names its own platform's setting.
  assert.throws(
    () => api.parseMacOSUpdateDelayResponse(fixture('ios-update-delay')),
    undefined,
    'an iOS body',
  )
  assert.throws(
    () => api.parseIOSUpdateDelayResponse(body),
    undefined,
    'a macOS body',
  )
})

test('an update delay response carries the delay it set and every member', () => {
  const body = fixture('ios-update-delay')
  const setting = api.parseIOSUpdateDelayResponse(body)
  assert.equal(setting.delayDays, 7)
  assert.equal(setting.maximumDays, 90)
  const unset = clone(body)
  unset.iosUpdateDelay.delayDays = null
  unset.iosUpdateDelay.changedBy = null
  unset.iosUpdateDelay.changedAt = null
  assert.throws(
    () => api.parseIOSUpdateDelayResponse(unset),
    undefined,
    'a set response with no delay',
  )
  const extra = clone(body)
  extra.iosUpdateDelay.previousDays = 3
  assert.throws(
    () => api.parseIOSUpdateDelayResponse(extra),
    undefined,
    'extra',
  )
  const version = clone(body)
  version.schemaVersion = 2
  assert.throws(() => api.parseIOSUpdateDelayResponse(version), undefined, 'v2')
})

test('the typed delay is a whole number of days within the server bound', () => {
  const read = fleetPage.delayFromDraft
  assert.equal(read('0', 90), 0)
  assert.equal(read('7', 90), 7)
  assert.equal(read('90', 90), 90)
  for (const bad of [
    '',
    ' 7',
    '7 ',
    '-1',
    '7.5',
    '1e1',
    '91',
    'seven',
    '0x10',
    '9999999999',
  ])
    assert.equal(read(bad, 90), null, bad)
})

const testBounds = {
  factMaxAgeSeconds: 86400,
  offlineNonCompliantSeconds: 604800,
  exceptionMaximumSeconds: 7776000,
}

test('a device that could not be evaluated parses, is counted apart and is never green', () => {
  const fleet = clone(fixture('fleet'))
  const verdict = fleet.devices[1].verdict
  const before = verdict.state
  verdict.state = 'evaluation-error'
  verdict.reason = 'evaluation-failed'
  for (const rule of verdict.rules) {
    rule.state = 'evaluation-error'
    rule.reason = 'evaluation-failed'
    rule.evidence = []
    delete rule.exception
  }
  assert.equal(before, 'non-compliant')
  fleet.counts.nonCompliant -= 1
  fleet.counts.evaluationError = 1
  const parsed = api.parseFleet(fleet)
  assert.equal(parsed.counts.evaluationError, 1)
  assert.equal(
    presentation.verdictLabel(parsed.devices[1].verdict),
    'Not evaluated',
  )
  assert.equal(presentation.verdictTone(parsed.devices[1].verdict), 'warn')
  assert.notEqual(
    presentation.stateTones['evaluation-error'],
    presentation.stateTones.compliant,
  )
  assert.match(
    presentation.verdictReasonText(parsed.devices[1].verdict, testBounds),
    /not evaluated\. This is not a pass/u,
  )
  // The tally must cover the evaluation error.
  const miscounted = clone(fleet)
  miscounted.counts.evaluationError = 0
  assert.throws(() => api.parseFleet(miscounted), undefined, 'miscounted')
  // The state and its reason travel together.
  const wrongReason = clone(fleet)
  wrongReason.devices[1].verdict.reason = 'value-mismatch'
  assert.throws(() => api.parseFleet(wrongReason), undefined, 'device reason')
  const ruleReason = clone(fleet)
  ruleReason.devices[1].verdict.rules[0].reason = 'satisfied'
  assert.throws(() => api.parseFleet(ruleReason), undefined, 'rule reason')
})

test('a cohort exception names its group, and the fleet lists cohort exceptions', () => {
  const fleet = api.parseFleet(fixture('fleet'))
  assert.deepEqual(
    fleet.cohortExceptions.map((exception) => [
      exception.groupName,
      exception.ruleId,
      exception.state,
    ]),
    [['Servers', 'storage-encryption', 'active']],
  )
  const view = clone(fixture('device-excepted'))
  const rule = view.device.verdict.rules.find(
    (candidate) => candidate.exception !== null,
  )
  assert.equal(rule.exception.scope, 'device')
  assert.equal(
    presentation.exceptionScopeText(
      api
        .parseDeviceView(view)
        .device.verdict.rules.find(
          (candidate) => candidate.ruleId === rule.ruleId,
        ).exception,
    ),
    'Exception',
  )
  rule.exception.scope = 'cohort'
  rule.exception.groupId = '77777777-7777-4777-8777-777777777771'
  const cohort = api
    .parseDeviceView(view)
    .device.verdict.rules.find((candidate) => candidate.ruleId === rule.ruleId)
  assert.equal(cohort.exception.groupId, '77777777-7777-4777-8777-777777777771')
  assert.match(
    presentation.exceptionScopeText(cohort.exception),
    /^Device group exception/u,
  )
  const noGroup = clone(view)
  noGroup.device.verdict.rules.find(
    (candidate) => candidate.ruleId === rule.ruleId,
  ).exception.groupId = null
  assert.throws(
    () => api.parseDeviceView(noGroup),
    undefined,
    'cohort with no group',
  )
  const deviceWithGroup = clone(view)
  deviceWithGroup.device.verdict.rules.find(
    (candidate) => candidate.ruleId === rule.ruleId,
  ).exception.scope = 'device'
  assert.throws(
    () => api.parseDeviceView(deviceWithGroup),
    undefined,
    'device naming a group',
  )
  const otherScope = clone(view)
  otherScope.device.verdict.rules.find(
    (candidate) => candidate.ruleId === rule.ruleId,
  ).exception.scope = 'fleet'
  assert.throws(
    () => api.parseDeviceView(otherScope),
    undefined,
    'unknown scope',
  )
  const record = clone(fixture('fleet'))
  record.cohortExceptions[0].note = 'servers'
  assert.throws(() => api.parseFleet(record), undefined, 'an extra cohort key')
  const badRevision = clone(fixture('fleet'))
  badRevision.cohortExceptions[0].groupRevision = 0
  assert.throws(() => api.parseFleet(badRevision), undefined, 'no revision')
  const noChange = clone(fixture('fleet'))
  delete noChange.cohortExceptions[0].groupChanged
  assert.throws(() => api.parseFleet(noChange), undefined, 'no groupChanged')
  const revoked = clone(fixture('fleet'))
  revoked.cohortExceptions[0].state = 'revoked'
  assert.throws(
    () => api.parseFleet(revoked),
    undefined,
    'revoked with no revoker',
  )
})

test('check policies cross the wire once and verdicts refer to them by index', () => {
  const id = '66666666-6666-4666-8666-666666666666'
  const fleet = fixture('fleet')
  fleet.checkPolicies = [{ id, name: 'Laptops', revision: 3 }]
  fleet.devices[0].verdict.appliedPolicies = [0]
  const parsed = api.parseFleet(fleet)
  assert.deepEqual(parsed.devices[0].verdict.appliedPolicies, [
    { id, name: 'Laptops', revision: 3 },
  ])
  // An index outside the table is a malformed response, never a silent gap.
  const dangling = structuredClone(fleet)
  dangling.devices[0].verdict.appliedPolicies = [1]
  assert.throws(() => api.parseFleet(dangling))
  const noTable = structuredClone(fixture('fleet'))
  delete noTable.checkPolicies
  assert.throws(() => api.parseFleet(noTable))

  const view = fixture('device')
  view.checkPolicies = [{ id, name: 'Laptops', revision: 3 }]
  view.device.verdict.appliedPolicies = [0]
  view.device.verdict.rules[0].sources = [0]
  const device = api.parseDeviceView(view)
  assert.deepEqual(device.device.verdict.rules[0].sources, [id])
  view.device.verdict.rules[0].sources = [5]
  assert.throws(() => api.parseDeviceView(view))
})

// The four Homebrew health rules of one Mac, as the server sends them.
const homebrewResults = [
  [
    'agent-reporting',
    'non-compliant',
    'value-mismatch',
    'agent-check-in',
    false,
  ],
  [
    'homebrew-policy-conformance',
    'compliant',
    'satisfied',
    'agent-policy-application',
    true,
  ],
  [
    'critical-vulnerabilities',
    'unknown',
    'fact-invalid',
    'advisory-findings',
    null,
  ],
  ['homebrew-current', 'unknown', 'reference-missing', null, null],
].map(([ruleId, state, reason, source, observed]) => ({
  ruleId,
  fact: ruleId,
  expected: 'true',
  state,
  reason,
  evidence:
    source === null
      ? []
      : [
          {
            source,
            observedAt: '2026-10-20T12:00:00Z',
            ageSeconds: 864000,
            observed,
          },
        ],
  exception: null,
  sources: [],
}))
const homebrewWords = [
  /Agent reporting/u,
  /Agent check-in: past the limit, 10 days old/u,
  /has not reported within the time set in Settings/u,
  /Homebrew policy applied/u,
  /Agent policy report: applied, 10 days old/u,
  /No overdue critical vulnerability/u,
  /Vulnerability refresh: some packages not checked, 10 days old/u,
  /could not check every package/u,
  /Homebrew up to date/u,
  /No minimum Homebrew release is set in Settings/u,
]
const render = (component, props, path = '/', capabilities = ['fleet.read']) =>
  renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: [path] },
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          sessionIdentity: {},
          capabilities,
        },
        createElement(component, props),
      ),
    ),
  ).replaceAll('&#x27;', "'")

// The fleet read sends each result without what its policies and asOf give.
const fleetWithHomebrew = () => {
  const body = fixture('fleet')
  const policy = body.policies[0]
  const verdict = body.devices[0].verdict
  const testRules = new Set(homebrewResults.map(({ ruleId }) => ruleId))
  policy.rules = policy.rules.filter((rule) => !testRules.has(rule.id))
  policy.rules.push(
    ...homebrewResults.map(({ ruleId, fact }) => ({
      id: ruleId,
      fact,
      expect: 'true',
      collected: true,
      switchedOff: false,
    })),
  )
  verdict.rules = verdict.rules.filter((rule) => !testRules.has(rule.ruleId))
  verdict.rules.push(
    ...homebrewResults.map(({ ruleId, state, reason, evidence }) => ({
      ruleId,
      state,
      reason,
      evidence: evidence.map(({ source, observedAt, observed }) => ({
        source,
        observedAt,
        observed,
      })),
    })),
  )
  return body
}

test('a fleet device carries every member a device read does', () => {
  // The two captured bodies hold the same device's encryption at one time.
  const captured = fixture('device').device
  const fleet = api.parseFleet(fixture('fleet'))
  const fromFleet = fleet.devices.find(
    (item) => item.enrolmentId === captured.enrolmentId,
  ).verdict
  const fromDevice = api.parseDeviceView(fixture('device')).device.verdict
  const encryption = (verdict) =>
    verdict.rules.find((rule) => rule.ruleId === 'storage-encryption')
  assert.notEqual(encryption(fromDevice).evidence.length, 0)
  assert.deepEqual(encryption(fromFleet), encryption(fromDevice))
  assert.deepEqual(
    Object.keys(fromFleet).sort(),
    Object.keys(fromDevice).sort(),
  )
  assert.equal(fromFleet.evaluatedAt, fleet.asOf)
  assert.equal(fromFleet.policyVersion, fleet.policies[0].version)
  // An excepted rule's exception is the table's, and no other rule has one.
  const excepted = api
    .parseFleet(fixture('fleet'))
    .devices[0].verdict.rules.filter((rule) => rule.state === 'excepted')
  assert.deepEqual(
    excepted.map((rule) => rule.exception),
    excepted.map((_, index) => fixture('fleet').exceptions[index]),
  )
  assert.notEqual(excepted.length, 0)
  // An observation after asOf has no age below zero.
  const ahead = fixture('fleet')
  const observed = ahead.devices[0].verdict.rules.find(
    (rule) => rule.evidence.length > 0,
  )
  observed.evidence[0].observedAt = '2026-10-30T12:00:05Z'
  assert.equal(
    api
      .parseFleet(ahead)
      .devices[0].verdict.rules.find((rule) => rule.ruleId === observed.ruleId)
      .evidence[0].ageSeconds,
    0,
  )
})

test('a fleet body its own tables do not explain is refused', () => {
  for (const [name, change] of Object.entries({
    'a rule its policy does not list': (body) => {
      body.devices[0].verdict.rules[0].ruleId = 'jailbreak-blocked'
    },
    'a policy the fleet does not list': (body) => {
      body.devices[0].verdict.policyId = 'windows'
    },
    'an exception outside the table': (body) => {
      body.devices[0].verdict.rules.find(
        (rule) => rule.state === 'excepted',
      ).exception = body.exceptions.length
    },
    'an excepted rule with no exception': (body) => {
      delete body.devices[0].verdict.rules.find(
        (rule) => rule.state === 'excepted',
      ).exception
    },
    'an exception on a rule not excepted': (body) => {
      body.devices[0].verdict.rules.find(
        (rule) => rule.state !== 'excepted',
      ).exception = 0
    },
    'a null exception': (body) => {
      body.devices[0].verdict.rules.find(
        (rule) => rule.state !== 'excepted',
      ).exception = null
    },
    'a repeated fact': (body) => {
      body.devices[0].verdict.rules[0].fact = 'firewall-enabled'
    },
    'a bad exception': (body) => {
      body.exceptions[0].scope = 'fleet'
    },
  })) {
    const body = fixture('fleet')
    change(body)
    assert.throws(() => api.parseFleet(body), undefined, name)
  }
})

test('homebrew-current says why it ships off, and what it is judged against when on', () => {
  const rule = { id: 'homebrew-current', collected: true, switchedOff: true }
  const off = presentation.ruleStatusText(rule)
  assert.match(off, /as it ships/u)
  assert.doesNotMatch(off, /Owner/u)
  const on = presentation.ruleStatusText({ ...rule, switchedOff: false })
  assert.match(on, /always unknown/u)
  for (const text of [
    off,
    on,
    presentation.ruleReasonText('homebrew-current', 'switched-off', {}),
  ])
    assert.match(text, /the minimum Homebrew release in Settings/u)
})

test('homebrew-current words every result against the minimum release', () => {
  const body = fixture('device')
  const result = (state, reason, observed) => ({
    ...homebrewResults[3],
    state,
    reason,
    evidence: [
      {
        source: 'homebrew-inventory',
        observedAt: '2026-10-30T12:00:00Z',
        ageSeconds: 3600,
        observed,
      },
    ],
  })
  for (const [state, reason, observed, words] of [
    [
      'compliant',
      'satisfied',
      true,
      [
        /no older than the minimum release/u,
        /Homebrew inventory: at or above the minimum release, 1 h old/u,
      ],
    ],
    [
      'non-compliant',
      'value-mismatch',
      false,
      [
        /Homebrew is older than the minimum release/u,
        /Homebrew inventory: below the minimum release/u,
      ],
    ],
    [
      'unknown',
      'fact-invalid',
      null,
      [
        /names no exact release/u,
        /Homebrew inventory: no exact release reported/u,
      ],
    ],
    ['stale', 'fact-stale', true, [/last Homebrew inventory is too old/u]],
  ]) {
    const view = structuredClone(body)
    view.device.verdict.rules.push(result(state, reason, observed))
    const markup = render(devicePage.RuleResults, {
      view: api.parseDeviceView(view),
    })
    for (const text of words) assert.match(markup, text)
  }
})

test('the fleet details show each Homebrew rule with its state, reason and evidence', () => {
  const body = fleetWithHomebrew()
  const fleet = api.parseFleet(body)
  const markup = render(fleetPage.PostureDetail, {
    device: fleet.devices[0],
    fleet,
  })
  for (const words of homebrewWords) assert.match(markup, words)
})

test('the device record shows each Homebrew rule with its state, reason and evidence', () => {
  const body = fixture('device')
  body.device.verdict.rules.push(...homebrewResults)
  const markup = render(devicePage.RuleResults, {
    view: api.parseDeviceView(body),
  })
  for (const words of homebrewWords) assert.match(markup, words)
})

test('the device Compliance rule shows required and observed OS versions', () => {
  const body = fixture('device')
  body.device.verdict.rules.push({
    ruleId: 'os-current',
    fact: 'os-version-current',
    expected: 'true',
    state: 'non-compliant',
    reason: 'value-mismatch',
    minimumOSVersion: '27.10',
    maximumOSVersion: '27.12',
    evidence: [
      {
        source: 'mdm-os-observation',
        observedAt: '2026-10-30T11:00:00Z',
        ageSeconds: 3600,
        observed: false,
        osVersion: '27.9',
      },
    ],
    exception: null,
    sources: [],
  })
  const markup = render(devicePage.RuleResults, {
    view: api.parseDeviceView(body),
  })
  assert.match(markup, /Minimum OS 27\.10, maximum 27\.12/u)
  assert.match(markup, /OS 27\.9/u)
  assert.match(markup, /1 h old/u)
  const withoutEvidence = structuredClone(body)
  const rule = withoutEvidence.device.verdict.rules.at(-1)
  Object.assign(rule, {
    state: 'unknown',
    reason: 'fact-missing',
    evidence: [],
  })
  const missing = render(devicePage.RuleResults, {
    view: api.parseDeviceView(withoutEvidence),
  })
  assert.match(missing, /Minimum OS 27\.10, maximum 27\.12/u)
  assert.doesNotMatch(missing, /OS 27\.9/u)
})

test('fleet and device posture distinguish stale Homebrew values from missing evidence', () => {
  const fleetBody = fleetWithHomebrew()
  const deviceBody = fixture('device')
  const fleetRules = fleetBody.devices[0].verdict.rules
  const deviceRules = deviceBody.device.verdict.rules
  const missingRule = {
    ruleId: 'agent-reporting',
    state: 'unknown',
    reason: 'fact-missing',
    evidence: [],
  }
  Object.assign(
    fleetRules.find((rule) => rule.ruleId === missingRule.ruleId),
    missingRule,
  )
  deviceRules.push({ ...homebrewResults[0], ...missingRule })
  const staleRules = [
    ['critical-vulnerabilities', 'advisory-findings'],
    ['homebrew-current', 'homebrew-inventory'],
  ]
  for (const [ruleId, source] of staleRules) {
    const evidence = {
      source,
      observedAt: '2026-10-20T12:00:00Z',
      observed: true,
    }
    const result = { ruleId, state: 'stale', reason: 'fact-stale' }
    Object.assign(
      fleetRules.find((rule) => rule.ruleId === ruleId),
      result,
      { evidence: [evidence] },
    )
    deviceRules.push({
      ...homebrewResults.find((rule) => rule.ruleId === ruleId),
      ...result,
      evidence: [{ ...evidence, ageSeconds: 864000 }],
    })
  }
  const fleet = api.parseFleet(fleetBody)
  for (const markup of [
    render(fleetPage.PostureDetail, { device: fleet.devices[0], fleet }),
    render(devicePage.RuleResults, { view: api.parseDeviceView(deviceBody) }),
  ]) {
    assert.match(markup, /Unknown[^.]*[. ]+No BrewMDM agent is linked/u)
    assert.match(markup, /has not made an authenticated check-in/u)
    assert.doesNotMatch(markup, /Agent check-in:/u)
    assert.match(
      markup,
      /Vulnerability refresh: stale evidence \(nothing overdue, 10 days old\)/u,
    )
    assert.match(
      markup,
      /Homebrew inventory: stale evidence \(at or above the minimum release, 10 days old\)/u,
    )
  }
})

test('a Homebrew rule with no fact is unknown in its own words, never a pass', () => {
  const fleet = api.parseFleet(fixture('fleet'))
  assert.match(
    presentation.ruleReasonText('agent-reporting', 'fact-missing', fleet),
    /No BrewMDM agent is linked.*or the agent has not made an authenticated check-in/u,
  )
  assert.match(
    presentation.ruleReasonText(
      'homebrew-policy-conformance',
      'reference-missing',
      fleet,
    ),
    /No Homebrew policy is assigned/u,
  )
  // A verdict decided by a Homebrew rule is explained in that rule's words,
  // not as a missing update catalogue.
  const verdict = {
    ...fleet.devices[0].verdict,
    state: 'unknown',
    reason: 'reference-missing',
    rules: [homebrewResults[3]],
  }
  assert.match(
    presentation.verdictReasonText(verdict, fleet),
    /minimum Homebrew release/u,
  )
  // Any other rule keeps the general wording.
  assert.equal(
    presentation.ruleReasonText('os-current', 'reference-missing', fleet),
    presentation.reasonText('reference-missing', fleet),
  )
})

test('posture details lead from a reported failure to the matching rule observation', async () => {
  const { complianceDeviceRedirect } = await server.ssrLoadModule(
    '/src/app/route-manifest.ts',
  )
  const fleet = api.parseFleet(fixture('fleet'))
  const device = fleet.devices[1]
  const returnTo = '/compliance/device-posture?fixture=posture#results'
  const markup = render(fleetPage.PostureDetail, { device, fleet, returnTo })
  const recordLink = markup.match(
    /href="([^"]+#posture-result-storage-encryption)"/u,
  )?.[1]
  assert.ok(recordLink, 'open the failed rule on the device record')
  const target = new URL(
    recordLink.replaceAll('&amp;', '&'),
    'https://console.invalid',
  )
  assert.equal(target.pathname, `/compliance/devices/${device.enrolmentId}`)
  const resolved = new URL(
    complianceDeviceRedirect(target.pathname, target.search, target.hash),
    target,
  )
  assert.equal(resolved.pathname, `/devices/enrolments/${device.enrolmentId}`)
  assert.equal(resolved.searchParams.get('tab'), 'compliance')
  assert.equal(resolved.searchParams.get('returnTo'), returnTo)
  assert.equal(
    resolved.searchParams.get('compliance'),
    'posture.storage-encryption:failing',
  )
  assert.equal(resolved.hash, target.hash)
  const view = api.parseDeviceView(fixture('device'))
  const record = render(
    devicePage.RuleResults,
    { view },
    `${resolved.pathname}${resolved.search}${resolved.hash}`,
  )
  assert.match(
    record,
    /Opened from FileVault on: failing.*current result for macOS/u,
  )
  assert.match(
    record,
    /id="posture-result-storage-encryption"[^>]*>[\s\S]*?MDM security query reported off[^<]*MDM channel/u,
  )
  const observedAt = view.device.verdict.rules.find(
    (rule) => rule.ruleId === 'storage-encryption',
  ).evidence[0].observedAt
  assert.ok(record.includes(`dateTime="${new Date(observedAt).toISOString()}"`))
})

test('the posture drawer opens the exact rule result even when no observation exists', async () => {
  const { complianceDeviceRedirect } = await server.ssrLoadModule(
    '/src/app/route-manifest.ts',
  )
  const body = fixture('fleet')
  const missingRule = body.devices[1].verdict.rules.find(
    (rule) => rule.ruleId === 'storage-encryption',
  )
  Object.assign(missingRule, {
    reason: 'fact-missing',
    state: 'unknown',
    evidence: [],
  })
  const fleet = api.parseFleet(body)
  const returnTo = '/compliance/device-posture?fixture=scope#results'
  for (const [device, ruleId, expectedOutcome] of [
    [
      fleet.devices[1],
      'storage-encryption',
      'posture.storage-encryption:unknown',
    ],
    [fleet.devices[0], 'agent-reporting', null],
    [fleet.devices[5], 'os-current', 'posture.os-current:unknown'],
  ]) {
    const markup = render(fleetPage.PostureDetail, { device, fleet, returnTo })
    const links = [...markup.matchAll(/href="([^"]+)"[^>]*>([^<]+)<\/a>/gu)]
    const resultLink = links.find(([, href]) =>
      href.endsWith(`#posture-result-${ruleId}`),
    )
    assert.ok(resultLink, `${ruleId} has a device result even without a report`)
    assert.doesNotMatch(resultLink[2], /observation/u)
    for (const retired of [
      'gatekeeper-app-source',
      'password-required',
      'password-expiration',
    ]) {
      assert.ok(
        !links.some(([, href]) => href.endsWith(`#posture-result-${retired}`)),
      )
    }
    const target = new URL(
      resultLink[1].replaceAll('&amp;', '&'),
      'https://console.invalid',
    )
    const resolved = new URL(
      complianceDeviceRedirect(target.pathname, target.search, target.hash),
      target,
    )
    assert.equal(resolved.pathname, `/devices/enrolments/${device.enrolmentId}`)
    assert.equal(resolved.searchParams.get('tab'), 'compliance')
    assert.equal(resolved.searchParams.get('returnTo'), returnTo)
    assert.equal(resolved.searchParams.get('compliance'), expectedOutcome)
    assert.equal(resolved.hash, `#posture-result-${ruleId}`)
    const record = render(
      devicePage.RuleResults,
      {
        view: {
          ...fleet,
          device,
          policy: fleet.policies.find(
            (policy) => policy.platform === device.platform,
          ),
        },
      },
      `${resolved.pathname}${resolved.search}${resolved.hash}`,
    )
    const result = record.match(
      new RegExp(`id="posture-result-${ruleId}"[^>]*>[\\s\\S]*?</li>`, 'u'),
    )?.[0]
    assert.ok(
      result,
      'the link reaches the matching rule in the Compliance tab',
    )
    if (expectedOutcome === null) {
      assert.match(result, /Excepted/u)
    } else {
      assert.match(result, /Observation unavailable/u)
      assert.doesNotMatch(result, /<time/u)
    }
  }
})

test('the fleet OS currency finding keeps the named result alongside the unset setting', async () => {
  const { complianceDeviceRedirect } = await server.ssrLoadModule(
    '/src/app/route-manifest.ts',
  )
  const fleet = api.parseFleet(fixture('fleet'))
  const location = '/compliance/device-posture?fixture=scope#results'
  for (const [platform, device, settingKey] of [
    ['ios', fleet.devices[5], 'iosUpdateDelay'],
    ['macos', fleet.devices[3], 'macosUpdateDelay'],
  ]) {
    const finding = {
      ...device,
      verdict: {
        ...device.verdict,
        state: 'unknown',
        reason: 'reference-missing',
      },
    }
    const renderDelay = (delayDays) => {
      const markup = render(
        fleetPage.FleetView,
        {
          fleet: {
            ...fleet,
            devices: [finding],
            [settingKey]: { ...fleet[settingKey], delayDays },
          },
          mayManage: false,
          busy: false,
        },
        location,
      )
      const cell =
        [...markup.matchAll(/<td\b[^>]*>[\s\S]*?<\/td>/gu)]
          .map(([value]) => value)
          .find((value) => value.includes('latest-release reference')) ?? ''
      return { markup, cell }
    }
    const { markup, cell } = renderDelay(null)
    const link = cell.match(/href="([^"]+#posture-result-os-current)"/u)?.[1]
    assert.ok(
      link,
      `${platform}: the unset delay must not replace the named device result and reason`,
    )
    const target = new URL(
      link.replaceAll('&amp;', '&'),
      'https://console.invalid',
    )
    const resolved = new URL(
      complianceDeviceRedirect(target.pathname, target.search, target.hash),
      target,
    )
    assert.equal(resolved.pathname, `/devices/enrolments/${device.enrolmentId}`)
    assert.equal(resolved.searchParams.get('tab'), 'compliance')
    assert.equal(
      resolved.searchParams.get('compliance'),
      'posture.os-current:unknown',
    )
    assert.equal(resolved.searchParams.get('returnTo'), location)
    assert.equal(resolved.hash, '#posture-result-os-current')
    const setting = cell.match(
      /href="([^"]+#posture-(?:ios|macos)-update-delay-setting)"/u,
    )?.[1]
    assert.equal(
      setting,
      `/compliance/device-posture#posture-${platform}-update-delay-setting`,
    )
    assert.doesNotMatch(
      markup,
      /<h2 id="posture-(?:ios|macos)-update-delay-setting">/u,
    )
    const settings = render(
      fleetPage.PostureManagement,
      {
        fleet,
        mayManage: false,
        mayManageUpdateDelay: false,
        busy: false,
        onToggle: () => {},
        onSaveDelay: () => {},
        onRevokeCohort: () => {},
      },
      setting,
    )
    assert.ok(
      settings.includes(`<h2 id="posture-${platform}-update-delay-setting">`),
    )
    const configured = renderDelay(0).cell
    assert.match(configured, /#posture-result-os-current/u)
    assert.doesNotMatch(
      configured,
      /posture-(?:ios|macos)-update-delay-setting/u,
    )
  }
})

test('a posture count context keeps the requested outcome separate from a missing report', () => {
  const body = fixture('device')
  const rule = body.device.verdict.rules.find(
    (rule) => rule.ruleId === 'storage-encryption',
  )
  Object.assign(rule, {
    reason: 'fact-missing',
    state: 'unknown',
    evidence: [],
  })
  const markup = render(
    devicePage.RuleResults,
    { view: api.parseDeviceView(body) },
    '/devices/enrolments/22222222-2222-4222-8222-222222222222?tab=compliance&compliance=posture.storage-encryption:failing',
  )
  assert.match(
    markup,
    /Opened from FileVault on: failing.*current result for macOS/u,
  )
  const result =
    markup.match(
      /id="posture-result-storage-encryption"[\s\S]*?<\/li>/u,
    )?.[0] ?? ''
  assert.match(result, /Unknown.*No report of this fact has been received/u)
  assert.match(result, /Observation unavailable/u)
  assert.doesNotMatch(result, /<time/u)
  assert.doesNotMatch(result, /MDM security query reported/u)
  assert.match(
    result,
    /href="\/compliance\/device-posture#posture-rule-macos-storage-encryption"/u,
  )
})

test('posture details route an unset OS delay and a scoped exception to configuration, not a report', () => {
  const body = fixture('fleet')
  const cohort = body.cohortExceptions[0]
  cohort.ruleId = 'agent-reporting'
  body.exceptions[0] = {
    id: cohort.id,
    expiresAt: cohort.expiresAt,
    scope: 'cohort',
    groupId: cohort.groupId,
  }
  const fleet = api.parseFleet(body)
  const details = (device) => render(fleetPage.PostureDetail, { device, fleet })
  const ios = fleet.devices.find((device) => device.platform === 'ios')
  assert.match(
    details(ios),
    /href="\/compliance\/device-posture#posture-ios-update-delay-setting"/u,
  )
  assert.match(details(ios), /No update delay is set for iOS and iPadOS/u)
  const behindMac = fleet.devices.find(
    (device) =>
      device.platform === 'macos' &&
      device.verdict.rules.some(
        (rule) =>
          rule.ruleId === 'os-current' && rule.reason === 'reference-missing',
      ),
  )
  assert.doesNotMatch(details(behindMac), /No update delay is set/u)
  const excepted = details(fleet.devices[0])
  assert.ok(
    excepted.includes(
      `href="/compliance/device-posture#posture-group-exceptions-${cohort.id}"`,
    ),
  )
  assert.match(excepted, /Device group exception \(Servers\)<\/a> expires/u)
})

test('following a device exception preserves the Compliance tab and incoming rule context', () => {
  const view = api.parseDeviceView(fixture('device-excepted'))
  const path = `/devices/enrolments/${view.device.enrolmentId}`
  const query = new URLSearchParams({
    tab: 'compliance',
    compliance: 'posture.storage-encryption:failing',
    returnTo: '/devices?fixture=filtered#results',
  })
  const markup = render(
    devicePage.RuleResults,
    { view },
    `${path}?${query}#posture-result-storage-encryption`,
  )
  const link = markup.match(/href="([^"]+)"[^>]*>Exception<\/a>/u)?.[1]
  assert.ok(link, 'the device verdict links to its exception')
  const target = new URL(
    link.replaceAll('&amp;', '&'),
    'https://console.invalid',
  )
  assert.equal(target.pathname, path)
  assert.deepEqual([...target.searchParams], [...query])
  assert.equal(target.hash, '#posture-device-exceptions')
})

test('an honoured group exception outside recent history links to the history section', () => {
  const body = fixture('fleet')
  const recent = body.cohortExceptions[0]
  const exception = {
    id: '88888888-8888-4888-8888-888888888889',
    expiresAt: body.exceptions[0].expiresAt,
    scope: 'cohort',
    groupId: recent.groupId,
  }
  body.exceptions[0] = exception
  const fleet = api.parseFleet(body)
  const markup = render(fleetPage.PostureDetail, {
    device: fleet.devices[0],
    fleet,
  })
  assert.match(
    markup,
    /href="\/compliance\/device-posture#posture-group-exceptions"[^>]*>Device group exception/u,
  )
  assert.ok(
    markup.includes(
      `dateTime="${new Date(exception.expiresAt).toISOString()}"`,
    ),
    'the exception keeps its reported expiry',
  )
})

test('missing OS reference stays visible without the update catalogue grant', () => {
  const fleet = api.parseFleet(fixture('fleet'))
  const device = fleet.devices.find(
    (candidate) =>
      candidate.platform === 'macos' &&
      candidate.verdict.rules.some(
        (rule) =>
          rule.ruleId === 'os-current' && rule.reason === 'reference-missing',
      ),
  )
  assert.ok(device, 'a Mac without a latest-release reference')
  const restricted = render(fleetPage.PostureDetail, { device, fleet })
  const allowed = render(fleetPage.PostureDetail, { device, fleet }, '/', [
    'fleet.read',
    'operations.read',
  ])
  for (const markup of [restricted, allowed]) {
    assert.match(markup, /latest-release reference .* is not available/u)
  }
  assert.doesNotMatch(restricted, /href="\/compliance\/os-updates"/u)
  assert.match(allowed, /href="\/compliance\/os-updates"/u)
})

test('an edited period is worded exactly, never rounded', () => {
  const worded = (factMaxAgeSeconds, offlineNonCompliantSeconds) => {
    const bounds = {
      factMaxAgeSeconds,
      offlineNonCompliantSeconds,
      exceptionMaximumSeconds: 7776000,
    }
    return [
      presentation.reasonText('fact-stale', bounds),
      presentation.reasonText('device-offline', bounds),
    ]
  }
  assert.deepEqual(worded(5400, 129600), [
    'The newest report is older than 90 minutes.',
    'Not seen for more than 36 hours.',
  ])
  assert.deepEqual(worded(3600, 172800), [
    'The newest report is older than 1 hour.',
    'Not seen for more than 2 days.',
  ])
  assert.equal(presentation.periodText(90061), '90061 seconds')
})

test('the fleet posture page leads an administrator to the two periods in Settings', async () => {
  const { CapabilityProvider } = await server.ssrLoadModule(
    '/src/auth/CapabilityContext.tsx',
  )
  const markup = (capabilities) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        { initialEntries: ['/compliance/device-posture'] },
        createElement(
          CapabilityProvider,
          {
            role: 'owner',
            ownerAuthority: true,
            sessionIdentity: {},
            capabilities,
          },
          createElement(fleetPage.MDMPosturePage),
        ),
      ),
    )
  const href =
    'href="/settings/features#setting-compliance.evidenceMaximumAgeSeconds"'
  assert.ok(markup(['fleet.read', 'governance.read']).includes(href))
  assert.equal(markup(['fleet.read']).includes(href), false)
})

test('update delay forms open for fleet-wide Operators and stay read-only for scoped Operators (#93 AC2)', async () => {
  const { CapabilityProvider } = await server.ssrLoadModule(
    '/src/auth/CapabilityContext.tsx',
  )
  const sampleFleet = api.parseFleet(fixture('fleet'))
  const renderFleet = ({ mayManage, mayManageUpdateDelay }) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        { initialEntries: ['/compliance/device-posture'] },
        createElement(
          CapabilityProvider,
          {
            role: 'operator',
            ownerAuthority: false,
            sessionIdentity: {},
            capabilities: ['fleet.read', 'operations.create'],
          },
          createElement(fleetPage.PostureManagement, {
            fleet: sampleFleet,
            mayManage,
            mayManageUpdateDelay,
            busy: false,
            onToggle: () => {},
            onSaveDelay: () => {},
            onRevokeCohort: () => {},
          }),
        ),
      ),
    )
  const fleetOperator = renderFleet({
    mayManage: false,
    mayManageUpdateDelay: true,
  })
  assert.match(fleetOperator, /aria-label="iOS and iPadOS update delay"/u)
  assert.match(fleetOperator, /aria-label="macOS update delay"/u)
  assert.match(
    fleetOperator,
    /Only an Owner or Admin can switch a rule off or on\./u,
  )
  const scopedOperator = renderFleet({
    mayManage: false,
    mayManageUpdateDelay: false,
  })
  assert.doesNotMatch(
    scopedOperator,
    /aria-label="iOS and iPadOS update delay"/u,
  )
  assert.doesNotMatch(scopedOperator, /aria-label="macOS update delay"/u)
  assert.match(
    scopedOperator,
    /requires fleet-wide operations editing rights\./u,
  )
})

test('device and fleet posture parsers enforce remediation episode and status shapes', () => {
  const deviceFixture = fixture('device')
  const macId = '44444444-4444-4444-8444-444444444444'
  const episode = {
    episodeId: '55555555-5555-4555-8555-555555555555',
    policyId: '66666666-6666-4666-8666-666666666666',
    policyName: 'Mac baseline',
    policyRevision: 1,
    scriptId: '77777777-7777-4777-8777-777777777777',
    scriptRevision: 2,
    attempts: 1,
    retryCap: 0,
    status: 'exhausted',
    startedAt: '2026-10-30T11:00:00Z',
    lastAttemptAt: '2026-10-30T11:05:00Z',
    lastOutcome: 'exited',
    lastExitCode: 1,
  }
  const parsed = api.parseDeviceView({
    ...deviceFixture,
    device: {
      ...deviceFixture.device,
      deviceId: macId,
      remediationStatus: 'exhausted',
    },
    remediations: [episode],
  })
  assert.equal(parsed.device.remediationStatus, 'exhausted')
  assert.deepEqual(parsed.remediations, [episode])
  assert.throws(() =>
    api.parseDeviceView({
      ...deviceFixture,
      device: { ...deviceFixture.device, deviceId: null },
      remediations: [episode],
    }),
  )
  assert.throws(() =>
    api.parseDeviceView({
      ...deviceFixture,
      device: { ...deviceFixture.device, deviceId: macId },
      remediations: [{ ...episode, attempts: 2, retryCap: 0 }],
    }),
  )
  assert.throws(() =>
    api.parseDeviceView({
      ...deviceFixture,
      device: {
        ...deviceFixture.device,
        deviceId: macId,
        remediationStatus: 'bogus',
      },
    }),
  )
})

test('device posture views hide fleet-only posture links from scoped sessions', () => {
  const renderWithScope = (component, props, options) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        {
          initialEntries: [
            '/devices/enrolments/22222222-2222-4222-8222-222222222222?tab=compliance',
          ],
        },
        createElement(
          CapabilityProvider,
          {
            role: 'custom',
            ownerAuthority: false,
            sessionIdentity: {},
            ...options,
          },
          createElement(component, props),
        ),
      ),
    )

  for (const nativeRecord of [true, false]) {
    const fleetHeader = renderWithScope(
      devicePage.DevicePostureSection,
      { lookupId: '22222222-2222-4222-8222-222222222222', nativeRecord },
      { capabilities: ['fleet.read'] },
    )
    assert.match(fleetHeader, /href="\/compliance\/device-posture"/u)
    const scopedHeader = renderWithScope(
      devicePage.DevicePostureSection,
      { lookupId: '22222222-2222-4222-8222-222222222222', nativeRecord },
      { capabilities: ['fleet.read'], deviceGroupScoped: true },
    )
    assert.doesNotMatch(scopedHeader, /href="\/compliance\/device-posture"/u)
  }

  const fleet = api.parseFleet(fixture('fleet'))
  const mac = fleet.devices.find(
    (candidate) =>
      candidate.platform === 'macos' &&
      candidate.verdict.rules.some(
        (rule) =>
          rule.ruleId === 'os-current' && rule.reason === 'reference-missing',
      ),
  )
  assert.ok(mac)
  const osRule = mac.verdict.rules.find((rule) => rule.ruleId === 'os-current')
  const regularRule = mac.verdict.rules.find(
    (rule) => rule.ruleId !== 'os-current' && rule.exception === null,
  )
  assert.ok(regularRule)

  const ruleProps = (rule) => ({
    device: mac,
    rule,
    bounds: fleet,
    deviceExceptionHref:
      '/devices/enrolments/22222222-2222-4222-8222-222222222222?tab=compliance#posture-device-exceptions',
  })

  assert.match(
    renderWithScope(devicePage.RuleEvidenceDetails, ruleProps(regularRule), {
      capabilities: ['fleet.read'],
    }),
    /href="\/compliance\/device-posture#posture-rule-/u,
  )
  const scopedRegular = renderWithScope(
    devicePage.RuleEvidenceDetails,
    ruleProps(regularRule),
    { capabilities: ['fleet.read'], deviceGroupScoped: true },
  )
  assert.doesNotMatch(scopedRegular, /href="\/compliance\/device-posture/u)
  assert.doesNotMatch(scopedRegular, /Open posture rule/u)

  const cohortRule = {
    ...regularRule,
    exception: {
      id: '88888888-8888-4888-8888-888888888889',
      expiresAt: '2099-01-01T00:00:00Z',
      scope: 'cohort',
      groupId: '99999999-9999-4999-8999-999999999999',
    },
  }
  assert.match(
    renderWithScope(devicePage.RuleEvidenceDetails, ruleProps(cohortRule), {
      capabilities: ['fleet.read'],
    }),
    /href="\/compliance\/device-posture#posture-group-exceptions"/u,
  )
  const scopedCohort = renderWithScope(
    devicePage.RuleEvidenceDetails,
    ruleProps(cohortRule),
    { capabilities: ['fleet.read'], deviceGroupScoped: true },
  )
  assert.doesNotMatch(scopedCohort, /href="\/compliance\/device-posture/u)
  assert.match(scopedCohort, /Device group exception/u)

  const deviceRule = {
    ...regularRule,
    exception: {
      id: '88888888-8888-4888-8888-888888888890',
      expiresAt: '2099-01-01T00:00:00Z',
      scope: 'device',
    },
  }
  assert.match(
    renderWithScope(devicePage.RuleEvidenceDetails, ruleProps(deviceRule), {
      capabilities: ['fleet.read'],
      deviceGroupScoped: true,
    }),
    /href="[^"]*#posture-device-exceptions"/u,
  )

  const fleetOs = renderWithScope(
    devicePage.RuleEvidenceDetails,
    ruleProps(osRule),
    { capabilities: ['fleet.read', 'operations.read'] },
  )
  assert.match(
    fleetOs,
    /href="\/compliance\/device-posture#posture-macos-update-delay-setting"/u,
  )
  assert.match(fleetOs, /href="\/compliance\/os-updates"/u)
  const scopedOs = renderWithScope(
    devicePage.RuleEvidenceDetails,
    ruleProps(osRule),
    {
      capabilities: ['fleet.read', 'operations.read'],
      deviceGroupScoped: true,
    },
  )
  assert.doesNotMatch(scopedOs, /href="\/compliance\/device-posture/u)
  assert.doesNotMatch(scopedOs, /href="\/compliance\/os-updates"/u)
  assert.match(scopedOs, /latest-release reference/u)
})
