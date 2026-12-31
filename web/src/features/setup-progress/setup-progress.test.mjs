import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const withAccess = (element, capabilities, deviceGroupScoped = false) =>
  createElement(
    CapabilityProvider,
    {
      role: 'custom',
      ownerAuthority: false,
      sessionIdentity: {},
      capabilities,
      deviceGroupScoped,
    },
    element,
  )
test.after(() => server.close())
const api = await server.ssrLoadModule(
  '/src/features/setup-progress/setup-progress-api.ts',
)
const model = await server.ssrLoadModule(
  '/src/features/setup-progress/setup-progress-model.ts',
)
const panel = await server.ssrLoadModule(
  '/src/features/setup-progress/SetupProgressPanel.tsx',
)

const enrolmentId = '11111111-1111-4111-8111-111111111111'
const task = (name, overrides = {}) => ({
  task: name,
  state: 'waiting',
  reason: 'waiting-for-enrolment',
  nextStep: 'wait',
  evidencedAt: null,
  source: null,
  software: null,
  ...overrides,
})
const software = {
  name: 'Example Tool',
  bundleIdentifier: 'com.example.tool',
  expectedVersion: '1.2.3',
  observedVersion: null,
  required: 1,
  observed: 0,
  truncated: false,
}
const progress = (tasks = {}) => ({
  enrolmentId,
  generation: '22222222-2222-4222-8222-222222222222',
  generationStartedAt: '2026-11-30T09:00:00Z',
  readAt: '2026-11-30T10:00:00Z',
  lastContactAt: '2026-11-30T09:59:00Z',
  agentLastContactAt: null,
  agentRequired: false,
  tasks: api.setupTaskNames.map((name) => task(name, tasks[name])),
  homebrewSequence: null,
})
const step = (name, overrides = {}) => ({
  step: name,
  state: 'not-requested',
  reason: null,
  requestedVersion: null,
  installedVersion: null,
  requestedAt: null,
  observedAt: null,
  ...overrides,
})
const sequence = (steps = {}) =>
  api.sequenceSteps.map((name) => step(name, steps[name]))

// The server's vocabulary is the contract: a code it can send that the console
// does not word would fail the whole record read.
test('the console words every reason and next step the server can send', () => {
  const path = '../../../../internal/mdm/setupprogress/types.go'
  const source = readFileSync(new URL(path, import.meta.url), 'utf8')
  const codes = (prefix) => {
    const pattern = new RegExp(`^\\t${prefix}\\w+\\s+= "([a-z-]+)"$`, 'gm')
    return [...source.matchAll(pattern)].map((match) => match[1]).sort()
  }
  assert.ok(codes('Reason').length > 30)
  assert.deepEqual([...api.setupReasons].sort(), codes('Reason'))
  assert.deepEqual([...api.setupNextSteps].sort(), codes('Next'))
  assert.deepEqual([...api.setupTaskNames].sort(), codes('Task'))
  assert.deepEqual([...api.setupTaskStates].sort(), codes('State'))
  assert.deepEqual([...api.setupSources].sort(), codes('Source'))
  assert.deepEqual(Object.keys(model.reasonText).sort(), codes('Reason'))
  assert.deepEqual(Object.keys(model.nextStepText).sort(), codes('Next'))
})

test('failure, expiry and lack of contact have their own label and tone', () => {
  const states = ['done', 'waiting', 'failed', 'expired', 'no-contact']
  assert.equal(
    new Set(states.map((state) => model.stateLabels[state])).size,
    states.length,
  )
  assert.equal(
    new Set(states.map((state) => model.stateTones[state])).size,
    states.length,
  )
})

test('a progress document is read strictly', async () => {
  assert.deepEqual(api.parseSetupProgress(progress()), progress())
  const unproven = {
    ...progress({
      enrolment: {
        state: 'unknown',
        reason: 'enrolment-generation-unproven',
        nextStep: 'check-connection',
      },
    }),
    generation: null,
    generationStartedAt: null,
  }
  assert.deepEqual(api.parseSetupProgress(unproven), unproven)
  const bad = {
    'a missing task': { ...progress(), tasks: progress().tasks.slice(1) },
    'tasks out of order': {
      ...progress(),
      tasks: [...progress().tasks].reverse(),
    },
    'an unknown state': progress({ policy: { state: 'ready' } }),
    'an unknown reason': progress({ policy: { reason: 'fine' } }),
    'an unknown step': progress({ policy: { nextStep: 'erase' } }),
    'an extra key': { ...progress(), ready: true },
    'a bad time': progress({ policy: { evidencedAt: 'yesterday' } }),
    'more observed than required': progress({
      software: { software: { ...software, observed: 2 } },
    }),
  }
  for (const [name, value] of Object.entries(bad))
    assert.throws(() => api.parseSetupProgress(value), undefined, name)

  const paths = []
  const client = api.createSetupProgressAPI(async (path) => {
    paths.push(path)
    return progress()
  })
  await client.forEnrolment(enrolmentId)
  await client.forDevice(enrolmentId)
  assert.deepEqual(paths, [
    `/api/v1/mdm/enrolments/${enrolmentId}/setup-progress`,
    `/api/v1/devices/${enrolmentId}/setup-progress`,
  ])
  await assert.rejects(
    client.forEnrolment('33333333-3333-4333-8333-333333333333'),
  )
  const absent = api.createSetupProgressAPI(async () => null)
  assert.equal(await absent.forDevice(enrolmentId), null)
})

test('the software line names the item, both versions and how many are required', () => {
  assert.equal(model.softwareText(software), 'Example Tool 1.2.3.')
  assert.equal(
    model.softwareText({ ...software, observedVersion: '1.2.0' }),
    'Example Tool 1.2.3. Inventory reported 1.2.0.',
  )
  assert.equal(
    model.softwareText({
      ...software,
      required: 25,
      observed: 3,
      truncated: true,
    }),
    'Example Tool 1.2.3. 3 of 25 required items observed; more are required than are shown.',
  )
})

function view(read, scoped = false) {
  return renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      withAccess(
        createElement(panel.SetupProgressView, {
          read,
          refreshing: false,
          onRefresh: () => {
            throw new Error('Rendering must not read')
          },
        }),
        ['fleet.read', 'policy.read', 'device.approve'],
        scoped,
      ),
    ),
  )
}

test('a Mac managed through MDM only shows its tasks and waits for no agent', () => {
  const markup = view({
    kind: 'ready',
    progress: progress({
      enrolment: {
        state: 'done',
        reason: 'enrolled',
        nextStep: 'none',
        evidencedAt: '2026-11-30T09:00:00Z',
      },
      agent: {
        state: 'not-required',
        reason: 'agent-not-required',
        nextStep: 'none',
      },
      policy: {
        state: 'failed',
        reason: 'policy-refused',
        nextStep: 'review-configuration',
        source: 'management',
      },
      software: {
        reason: 'software-acknowledged',
        source: 'catalogue',
        software,
      },
    }),
  })
  for (const text of [
    'Enrolment',
    'BrewMDM agent',
    'First policy',
    'Required software',
    'Not required',
    'Failed',
    'Acknowledgement is not installation.',
  ])
    assert.ok(markup.includes(text), text)
  assert.match(
    markup,
    new RegExp(`href="/devices/enrolments/${enrolmentId}\\?tab=configuration"`),
  )
})

test('group-scoped setup keeps instructions and local evidence without fleet-only links', () => {
  const read = {
    kind: 'ready',
    progress: progress({
      enrolment: { nextStep: 're-enrol' },
      agent: { nextStep: 'approve-agent' },
      policy: { nextStep: 'review-policy' },
      software: { nextStep: 'review-delivery' },
    }),
  }
  const permitted = view(read)
  assert.match(permitted, /href="\/devices\/enrolment"/u)
  assert.match(permitted, /href="\/software\/admission"/u)
  const scoped = view(read, true)
  assert.doesNotMatch(
    scoped,
    /href="\/(?:devices\/enrolment"|software\/admission")/u,
  )
  assert.match(
    scoped,
    /href="\/devices\/enrolments\/[^"]+\?tab=configuration&amp;section=packages"/u,
  )
  assert.ok(scoped.includes(model.nextStepText['review-policy']))
})

test('loading and failure never show a task as done', () => {
  for (const kind of ['loading', 'failed'])
    assert.doesNotMatch(view({ kind }), />Done</)
  assert.match(view({ kind: 'failed' }), /Retry setup tasks/)
})

test('every next step that names a page links to it', () => {
  for (const step of api.setupNextSteps) {
    const href = model.nextStepHref(
      step,
      { enrolmentId },
      { hasCapability: () => true, deviceGroupScoped: false },
    )
    const atTheMac = [
      'none',
      'wait',
      'finish-setup-assistant',
      'check-connection',
      'check-agent',
    ].includes(step)
    assert.equal(href === null, atTheMac, step)
  }
  for (const step of [
    'send-agent-package',
    'review-agent-package',
    'review-delivery',
  ]) {
    assert.equal(
      model.nextStepHref(
        step,
        { enrolmentId },
        { hasCapability: () => false, deviceGroupScoped: true },
      ),
      null,
    )
    assert.equal(
      model.nextStepHref(
        step,
        { enrolmentId },
        { hasCapability: () => true, deviceGroupScoped: false },
      ),
      `/devices/enrolments/${enrolmentId}?tab=configuration&section=packages`,
    )
  }
})

// #3418: the fresh-Mac sequence words every code the server can send.
test('the console words every Homebrew sequence code the server can send', () => {
  const path = '../../../../internal/mdm/appinstall/homebrew_sequence.go'
  const source = readFileSync(new URL(path, import.meta.url), 'utf8')
  const codes = (prefix) => {
    const pattern = new RegExp(`^\\t${prefix}\\w+\\s+= "([a-z-]+)"$`, 'gm')
    return [...source.matchAll(pattern)].map((match) => match[1]).sort()
  }
  assert.deepEqual([...api.sequenceSteps].sort(), codes('Step'))
  assert.deepEqual(
    [...api.sequenceStates, ...api.sequenceReasons].sort(),
    codes('Sequence'),
  )
  assert.deepEqual(Object.keys(model.sequenceStepLabels).sort(), codes('Step'))
  assert.deepEqual(
    [
      ...Object.keys(model.sequenceStateLabels),
      ...Object.keys(model.sequenceReasonText),
    ].sort(),
    codes('Sequence'),
  )
})

test('a Homebrew sequence is read strictly', () => {
  const held = {
    ...progress(),
    homebrewSequence: sequence({
      preparation: {
        state: 'installed',
        installedVersion: '1.0.0',
        observedAt: '2026-11-30T09:30:00Z',
      },
      homebrew: { state: 'sent', requestedVersion: '7.0.21' },
      agent: { state: 'held', reason: 'waiting-for-homebrew' },
    }),
  }
  assert.deepEqual(api.parseSetupProgress(held), held)
  const bad = {
    'a missing step': { ...progress(), homebrewSequence: sequence().slice(1) },
    'steps out of order': {
      ...progress(),
      homebrewSequence: sequence().reverse(),
    },
    'a held step without a reason': {
      ...progress(),
      homebrewSequence: sequence({ agent: { state: 'held' } }),
    },
    'a reason on a step that is not held': {
      ...progress(),
      homebrewSequence: sequence({
        agent: { state: 'sent', reason: 'waiting-for-homebrew' },
      }),
    },
    'an unknown reason': {
      ...progress(),
      homebrewSequence: sequence({
        agent: { state: 'held', reason: 'later' },
      }),
    },
    'no sequence key': (() => {
      const { homebrewSequence: _, ...rest } = progress()
      return rest
    })(),
  }
  for (const [name, value] of Object.entries(bad))
    assert.throws(() => api.parseSetupProgress(value), undefined, name)
})

test('the device page shows where the Mac is in the sequence and why a step waits', () => {
  const markup = view({
    kind: 'ready',
    progress: {
      ...progress({
        agent: {
          state: 'waiting',
          reason: 'agent-package-waiting-for-homebrew',
          nextStep: 'wait',
        },
      }),
      homebrewSequence: sequence({
        preparation: {
          state: 'installed',
          installedVersion: '1.0.0',
          observedAt: '2026-11-30T09:30:00Z',
        },
        homebrew: { state: 'failed', requestedVersion: '7.0.21' },
        agent: { state: 'held', reason: 'homebrew-failed' },
      }),
    },
  })
  for (const text of [
    'Homebrew sequence',
    'Preparation package',
    'The Mac reports version 1.0.0 installed.',
    'The Mac reported that the install failed.',
    'Held',
    'Waits because the Mac reported that Homebrew failed to install.',
    'held until the Mac reports Homebrew installed',
  ])
    assert.ok(markup.includes(text), text)
  assert.doesNotMatch(
    view({ kind: 'ready', progress: progress() }),
    /Homebrew sequence/,
  )
})
