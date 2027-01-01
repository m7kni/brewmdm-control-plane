import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})

const api = await server.ssrLoadModule(
  '/src/features/managed-scripts/managed-scripts-api.ts',
)
const { groupReadsAgentFacts } = await server.ssrLoadModule(
  '/src/features/managed-scripts/agent-fact-groups.ts',
)
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)
const { diffRevisionSettings, diffScriptLines } = await server.ssrLoadModule(
  '/src/features/managed-scripts/line-diff.ts',
)
const { RunRequestReceipts, ScriptAssignmentsEditor } =
  await server.ssrLoadModule(
    '/src/features/managed-scripts/ManagedScriptDetailPage.tsx',
  )
const { ScriptRevisionContent } = await server.ssrLoadModule(
  '/src/features/managed-scripts/ScriptRevisionContent.tsx',
)
const { ManagedScriptsPage } = await server.ssrLoadModule(
  '/src/features/managed-scripts/ManagedScriptsPage.tsx',
)
const { DeviceScriptRunsSection, RunScriptOnDeviceAction } =
  await server.ssrLoadModule(
    '/src/features/managed-scripts/DeviceScriptRunsSection.tsx',
  )
const { RunScriptNowDialog } = await server.ssrLoadModule(
  '/src/features/managed-scripts/RunScriptNowDialog.tsx',
)
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const { SectionTabs, shellBreadcrumbs } = await server.ssrLoadModule(
  '/src/app/Navigation.tsx',
)
const { consoleRouteForPath, consoleRoutes } = await server.ssrLoadModule(
  '/src/app/route-manifest.ts',
)

test.after(async () => {
  await server.close()
})

test('managed script API client enforces CSRF headers, omits Content-Type on GET, and encodes failure filters', async () => {
  const calls = []
  const client = api.createManagedScriptsApiClient({
    cookies: () => '__Host-brewmdm-csrf=fixture-csrf',
    fetch: async (url, init) => {
      calls.push({ url, init })
      if (String(url).endsWith('/archive')) {
        return new Response(null, { status: 204 })
      }
      return new Response(
        JSON.stringify({ items: [], assignments: [], requests: [] }),
        {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        },
      )
    },
  })

  await client.list()
  await client.scriptRuns('11111111-1111-4111-8111-111111111111', {
    failed: true,
    limit: 25,
  })
  await client.deviceRuns('22222222-2222-4222-8222-222222222222', {
    failed: true,
  })
  await client.setAssignments('11111111-1111-4111-8111-111111111111', [
    {
      groupId: '33333333-3333-4333-8333-333333333333',
      approvedRevision: 4,
      frequency: 'on-demand',
      intervalSeconds: 900,
      retryCount: 3,
    },
    {
      groupId: '44444444-4444-4444-8444-444444444444',
      approvedRevision: 4,
      frequency: 'recurring',
      intervalSeconds: 3600,
      retryCount: 2,
    },
  ])
  await client.runNow(
    '11111111-1111-4111-8111-111111111111',
    ['22222222-2222-4222-8222-222222222222'],
    4,
  )
  await client.archive('11111111-1111-4111-8111-111111111111')

  assert.equal(calls.length, 6)
  // Every GET carries X-CSRF-Token and omits Content-Type.
  for (const call of calls.slice(0, 3)) {
    assert.equal(call.init.method, 'GET')
    assert.equal(call.init.headers['X-CSRF-Token'], 'fixture-csrf')
    assert.equal(call.init.headers['Content-Type'], undefined)
  }
  assert.equal(
    calls[1].url,
    '/api/v1/scripts/11111111-1111-4111-8111-111111111111/runs?failed=true&limit=25',
  )
  assert.equal(
    calls[2].url,
    '/api/v1/devices/22222222-2222-4222-8222-222222222222/script-runs?failed=true',
  )
  const script = '/api/v1/scripts/11111111-1111-4111-8111-111111111111'
  assert.deepEqual(
    calls.slice(3).map(({ url }) => url),
    [`${script}/assignments`, `${script}/runs`, `${script}/archive`],
  )
  for (const call of calls.slice(3))
    assert.equal(call.init.headers['X-CSRF-Token'], 'fixture-csrf')
  // PUT assignments normalises on-demand intervalSeconds and retryCount to 0.
  assert.equal(calls[3].init.method, 'PUT')
  assert.equal(calls[3].init.headers['Content-Type'], 'application/json')
  assert.deepEqual(JSON.parse(calls[3].init.body), {
    assignments: [
      {
        groupId: '33333333-3333-4333-8333-333333333333',
        approvedRevision: 4,
        frequency: 'on-demand',
        intervalSeconds: 0,
        retryCount: 0,
      },
      {
        groupId: '44444444-4444-4444-8444-444444444444',
        approvedRevision: 4,
        frequency: 'recurring',
        intervalSeconds: 3600,
        retryCount: 2,
      },
    ],
  })
  // Run now sends deviceIds and the approved revision.
  assert.equal(calls[4].init.method, 'POST')
  assert.deepEqual(JSON.parse(calls[4].init.body), {
    deviceIds: ['22222222-2222-4222-8222-222222222222'],
    approvedRevision: 4,
  })
  // Archive sends exact {} and accepts 204.
  assert.equal(calls[5].init.method, 'POST')
  assert.equal(calls[5].init.body, '{}')
})

test('Run now distinguishes the accepted revision from the selection and preserves each Mac’s expiry', () => {
  const selected = { name: 'Fixture', latestRevision: 4 }
  const requests = [
    {
      id: 'request-one',
      deviceId: 'mac-one',
      scriptRevision: 5,
      expiresAt: '2026-12-15T15:00:00.000Z',
      agentUpdateNeeded: false,
    },
    {
      id: 'request-two',
      deviceId: 'mac-two',
      scriptRevision: 5,
      expiresAt: '2026-12-15T13:30:00.000Z',
      agentUpdateNeeded: true,
    },
  ]
  const single = api.runRequestSummary(selected, [requests[0]])
  assert.match(single, /r5.*r4/u)
  assert.ok(single.includes(requests[0].id))
  assert.ok(single.includes(requests[0].expiresAt))
  assert.match(api.runRequestSummary(selected, requests), /r5.*2 Macs/u)
  assert.doesNotMatch(api.runRequestSummary(selected, []), /r4/u)
  // A Mac whose agent cannot run scripts yet is named as such.
  assert.doesNotMatch(single, /newer agent/u)
  assert.match(
    api.runRequestSummary(selected, [requests[1]]),
    /This Mac needs a newer agent/u,
  )
  assert.match(
    api.runRequestSummary(selected, requests),
    /1 of these Macs needs a newer agent/u,
  )

  const html = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(RunRequestReceipts, { requests }),
    ),
  )
  const rows = html.split('</tr>')
  for (const request of requests) {
    const row = rows.find((item) =>
      item.includes(`/devices/${request.deviceId}`),
    )
    assert.ok(row?.includes(request.id))
    assert.ok(row.includes(request.expiresAt))
    assert.ok(row.includes('r5'))
    assert.equal(
      row.includes('Update the agent to run scripts'),
      request.agentUpdateNeeded,
    )
  }
})

test('script draft validation enforces managed-script-limits.v1.json bounds and refuses secret parameter names', () => {
  const valid = {
    name: 'Check disk',
    description: 'Reports free disk space',
    ...api.defaultScriptDraft(),
    body: 'df -h /',
    parameters: [{ name: 'PARAM_TARGET_PATH', value: '/' }],
  }
  assert.equal(api.validateCreateScript(valid), null)
  // A new script runs as root unless its author chooses the signed-in user. The
  // older contexts are history: they cannot be written, assigned or run.
  assert.equal(api.defaultScriptDraft().executionContext, 'root')
  assert.deepEqual(
    api.scriptRunAsChoices.map((choice) => choice.label),
    ['Root', 'Signed-in user'],
  )
  assert.equal(api.defaultScriptDraft().timeoutMilliseconds, 300_000)
  const approved = { latestRevisionApproved: true }
  for (const { value: executionContext } of api.scriptRunAsChoices) {
    const script = { ...valid, executionContext }
    assert.equal(api.validateScriptDraft(script), null, executionContext)
    assert.equal(api.canRunNowAs({ ...script, ...approved }, false), true)
    assert.equal(
      api.canRunNowAs({ ...script, latestRevisionApproved: false }, false),
      false,
    )
  }
  for (const executionContext of ['daemon-non-root', 'coordinator-root']) {
    assert.equal(
      api.canRunNowAs({ ...approved, executionContext }, true),
      false,
      executionContext,
    )
    assert.match(
      api.validateScriptDraft({ ...valid, executionContext }) ?? '',
      /Choose who this script runs as/u,
    )
    assert.match(api.executionContextLabel(executionContext), /no longer runs/u)
  }
  assert.equal(api.executionContextLabel('root'), 'Root')
  assert.equal(api.executionContextLabel('signed-in-user'), 'Signed-in user')
  assert.match(api.runNowNotice(true, 'root'), /runs as root/u)
  assert.match(
    api.runNowNotice(true, 'signed-in-user'),
    /signed-in user.*waits up to 24 hours.*cannot change it, but can stop it or alter its output.*not proof/u,
  )
  assert.doesNotMatch(api.runNowNotice(true, undefined), /runs as/u)
  // No interpreter owns a name that starts PARAM_, so no other name is taken.
  for (const name of ['GREETING', 'ERRNO', 'ZLE_RPROMPT_INDENT', 'PARAM_'])
    assert.match(
      api.validateCreateScript({
        ...valid,
        parameters: [{ name, value: 'x' }],
      }),
      /must start with PARAM_/u,
    )
  // The value of a source is the server's to fill in, so it is empty here.
  for (const { value: source, label } of api.parameterSources) {
    assert.equal(
      api.validateScriptDraft({
        ...valid,
        parameters: [{ name: 'PARAM_FACT', value: '', source }],
      }),
      null,
    )
    assert.equal(api.parameterSourceLabel(source), label)
  }
  // A stored revision the server leaves out is reported on its page.
  assert.equal(api.undeliverableReason(valid), null)
  assert.match(
    api.undeliverableReason({
      ...valid,
      parameters: [{ name: 'TARGET_PATH', value: '/' }],
    }),
    /Macs do not receive this revision/u,
  )
  // Parameters travel as variables, so they change nothing in a Python body.
  assert.equal(
    api.validateScriptDraft({
      ...valid,
      interpreter: 'python3',
      body: '# coding: gbk\nfrom __future__ import annotations; import os\n',
    }),
    null,
  )
  assert.match(
    api.validateScriptDraft({
      ...valid,
      body: String.fromCharCode(0xfeff) + 'true',
    }) ?? '',
    /byte order mark/u,
  )
  assert.equal(
    api.validateScriptDraft({
      ...valid,
      body: 'x'.repeat(api.managedScriptLimits.protocol.bodyBytes),
    }),
    null,
  )

  assert.match(
    api.validateCreateScript({
      ...valid,
      parameters: [{ name: 'PARAM_API_TOKEN', value: 'redacted' }],
    }) ?? '',
    /secret/u,
  )
  assert.match(
    api.validateCreateScript({
      ...valid,
      body: 'x'.repeat(api.managedScriptLimits.protocol.bodyBytes + 1),
    }) ?? '',
    /limit/u,
  )
  assert.match(
    api.validateCreateScript({
      ...valid,
      timeoutMilliseconds:
        api.managedScriptLimits.protocol.timeoutMillisecondsMaximum + 1000,
    }) ?? '',
    /Time-out/u,
  )
  assert.match(
    api.validateAssignmentInputs([
      {
        groupId: '33333333-3333-4333-8333-333333333333',
        frequency: 'recurring',
        intervalSeconds:
          api.managedScriptLimits.protocol.intervalSecondsMinimum - 1,
        retryCount: 0,
      },
    ]) ?? '',
    /interval/u,
  )
  assert.equal(
    api.inferInterpreterFromFile('check.py', 'print("ok")'),
    'python3',
  )
  assert.equal(
    api.inferInterpreterFromFile('script.txt', '#!/bin/bash\necho hi'),
    'bash',
  )
  assert.equal(api.inferInterpreterFromFile('cleanup.sh', 'true'), 'zsh')
})

// Expected decisions from the server's auditexport.SensitiveKey rules, which
// managedscript uses to accept or refuse each parameter name.
for (const [name, serverRefuses] of [
  ['PARAM_ACCESS_KEY', true],
  ['PARAM_AUTHOR', false],
  ['PARAM_BEARER_HEADER', false],
  ['PARAM_CERT_PATH', false],
  ['PARAM_CHALLENGE', true],
  ['PARAM_CIPHERTEXT', true],
  ['PARAM_JWT_ISSUER', false],
  ['PARAM_OAUTH_CLIENT', false],
  ['PARAM_PIN', true],
  ['PARAM_PINCODE', true],
  ['PARAM_PPK', true],
  ['PARAM_PSK', true],
  ['PARAM_PWD', true],
  ['PARAM_SESSION_TIMEOUT', false],
  ['PARAM_SHARED_KEY', true],
  ['PARAM_WPA_PSK', true],
  ['PARAM_WRAPPED_VALUE', true],
]) {
  test(`script parameter name agrees with the server: ${name}`, () => {
    const error = api.validateScriptDraft({
      ...api.defaultScriptDraft(),
      body: 'true',
      parameters: [{ name, value: 'fixture' }],
    })
    if (serverRefuses)
      assert.match(
        error ?? '',
        /looks like a secret name/u,
        `server refuses ${name} as a secret name`,
      )
    else assert.equal(error, null, `server accepts ${name}`)
  })
}

test('a group rule is traced to the facts an agent reports, through other groups', async () => {
  const term = (fact, value = 'x') => ({
    predicate: { fact, op: 'present', value },
  })
  const rules = {
    formula: term('installed_package'),
    cask: { any: [term('platform'), { not: term('installed_cask') }] },
    advisory: { all: [term('open_vulnerability')] },
    attribute: term('custom_attribute.33333333-3333-4333-8333-333333333333'),
    nested: { all: [term('platform'), term('device_group', 'cask')] },
    plain: { all: [term('platform'), term('device_group', 'chosen')] },
    // Two groups may name each other. The walk must still end.
    first: term('device_group', 'second'),
    second: term('device_group', 'first'),
  }
  const api = {
    readRule: async (id) => {
      if (id === 'broken') throw ConsoleAPIError.fromHTTPStatus(503)
      // A group of chosen members has no rule.
      if (!(id in rules)) throw ConsoleAPIError.fromHTTPStatus(404)
      return rules[id]
    },
  }
  for (const id of ['formula', 'cask', 'advisory', 'attribute', 'nested'])
    assert.equal(await groupReadsAgentFacts(id, api), true, id)
  for (const id of ['plain', 'chosen', 'first'])
    assert.equal(await groupReadsAgentFacts(id, api), false, id)
  await assert.rejects(groupReadsAgentFacts('broken', api))
})

test('run status and duration helpers format start/end and outcomes clearly', () => {
  const ended = api.runEndedAt({
    startedAt: '2026-12-13T10:00:00Z',
    endedAt: '',
    durationMilliseconds: 2500,
  })
  assert.equal(ended, '2026-12-13T10:00:02.500Z')
  assert.deepEqual(
    api.runStatusSummary({
      outcome: 'exited',
      exitCode: 0,
      signal: null,
      refusalReason: null,
    }),
    { label: 'Exited 0', tone: 'success' },
  )
  assert.deepEqual(
    api.runStatusSummary({
      outcome: 'exited',
      exitCode: 127,
      signal: null,
      refusalReason: null,
    }),
    { label: 'Exited 127', tone: 'danger' },
  )
  assert.deepEqual(
    api.runStatusSummary({
      outcome: 'refused',
      exitCode: null,
      signal: null,
      refusalReason: 'containment-unavailable',
    }),
    { label: 'Refused (containment unavailable)', tone: 'danger' },
  )
  for (const [outcome, label, detail] of [
    [
      'interrupted',
      'Interrupted',
      'The Mac stopped during the script. It may have finished.',
    ],
    [
      'interpreter-unavailable',
      'Interpreter unavailable',
      'this Mac has its own /etc/zshenv. Use bash for this script.',
    ],
    ['start-failed', 'Could not start', 'could not start the script'],
    ['not-started', 'Not started', 'did not start the script'],
  ]) {
    const run = { outcome, mayStillBeRunning: false }
    assert.equal(api.runStatusSummary(run).label, label)
    assert.ok(api.runOutcomeDetail(run).includes(detail), outcome)
  }
  // Python comes only from Apple's tools, so both places name them.
  assert.match(api.interpreterHint('python3'), /Command Line Tools/u)
  assert.equal(api.interpreterHint('zsh'), undefined)
  assert.equal(api.interpreterHint('bash'), undefined)
  assert.match(
    api.runOutcomeDetail({
      outcome: 'interpreter-unavailable',
      mayStillBeRunning: false,
    }),
    /uses Python, check that Apple's Command Line Tools are installed/u,
  )
  assert.match(
    api.runOutcomeDetail({ outcome: 'timed-out', mayStillBeRunning: true }),
    /may still be running/u,
  )
  assert.equal(
    api.runOutcomeDetail({ outcome: 'exited', mayStillBeRunning: false }),
    null,
  )
  assert.equal(api.runAsLabel({ runAs: 'root' }), 'Root')
  assert.equal(api.runAsLabel({ runAs: 'signed-in-user' }), 'Signed-in user')
  assert.equal(api.runAsLabel({ runAs: null }), 'Not recorded')
  // With nobody signed in, a script waits until it expires. That is no failure.
  const waited = {
    outcome: 'not-started',
    runAs: 'signed-in-user',
    mayStillBeRunning: false,
  }
  assert.deepEqual(api.runStatusSummary(waited), {
    label: 'Not started',
    tone: 'neutral',
  })
  assert.match(api.runOutcomeDetail(waited), /not a failure/u)
  assert.equal(api.frequencyLabel('recurring', 3600), 'Every 1 hour')
  assert.equal(api.frequencyLabel('once', null), 'Once')
  assert.equal(api.frequencyLabel('on-demand', null), 'On demand')
})

test('Scripts is reachable under Configuration only with scripts.run and has record breadcrumbs', () => {
  const listRoute = consoleRoutes.find(
    (route) => route.id === 'managed-scripts',
  )
  assert.equal(listRoute?.path, '/library/scripts')
  assert.equal(listRoute?.section, 'Library')
  assert.equal(listRoute?.capability, 'scripts.run')
  assert.equal(
    consoleRouteForPath('/library/scripts/11111111-1111-4111-8111-111111111111')
      ?.id,
    'managed-script-detail',
  )

  const ownerTabs = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: ['/library/scripts'] },
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          sessionIdentity: {},
          capabilities: ['fleet.read', 'scripts.run'],
        },
        createElement(SectionTabs),
      ),
    ),
  )
  assert.match(ownerTabs, /href="\/library\/scripts"/u)
  assert.match(ownerTabs, />Scripts and checks<\/a>/u)

  const readerTabs = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: ['/library'] },
      createElement(
        CapabilityProvider,
        {
          role: 'admin',
          ownerAuthority: false,
          sessionIdentity: {},
          capabilities: ['fleet.read'],
        },
        createElement(SectionTabs),
      ),
    ),
  )
  assert.doesNotMatch(readerTabs, /href="\/library\/scripts"/u)

  const trail = shellBreadcrumbs(
    '/library/scripts/11111111-1111-4111-8111-111111111111',
    () => true,
  )
  assert.deepEqual(
    trail.map((item) => [item.label, item.href]),
    [
      ['Configuration', '/library'],
      ['Scripts and checks', '/library/scripts'],
      ['Script detail', null],
    ],
  )
})

test('ManagedScriptsPage enforces capability and RunScriptOnDeviceAction starts closed without fetching', () => {
  const denied = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(
        CapabilityProvider,
        {
          role: 'admin',
          ownerAuthority: false,
          sessionIdentity: {},
          capabilities: ['fleet.read'],
        },
        createElement(ManagedScriptsPage),
      ),
    ),
  )
  assert.match(denied, /scripts\.run/u)

  const allowed = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          sessionIdentity: {},
          capabilities: ['scripts.run', 'scripts.manage'],
        },
        createElement(ManagedScriptsPage, {
          client: {
            list: async () => ({ items: [] }),
            create: async () => {
              throw new Error('unexpected')
            },
          },
        }),
      ),
    ),
  )
  assert.match(allowed, /Upload script/u)

  const unexpected = () => {
    throw new Error('Opening a device record must not fetch scripts')
  }
  const actionMarkup = renderToStaticMarkup(
    createElement(RunScriptOnDeviceAction, {
      deviceId: '22222222-2222-4222-8222-222222222222',
      deviceName: 'Studio Mac',
      client: { list: unexpected, runNow: unexpected },
    }),
  )
  assert.match(actionMarkup, /Run script now/u)
  assert.doesNotMatch(actionMarkup, /role="dialog"/u)

  const runsMarkup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(DeviceScriptRunsSection, {
        deviceId: '22222222-2222-4222-8222-222222222222',
        deviceName: 'Studio Mac',
      }),
    ),
  )
  assert.match(runsMarkup, /Managed scripts/u)
  assert.match(runsMarkup, /Failures only/u)
  assert.match(runsMarkup, /Run script now/u)
})

test('RunScriptNowDialog names the current revision for a rerun and enforces approval and archive refusals', () => {
  const fixedScript = {
    id: '11111111-1111-4111-8111-111111111111',
    name: 'Disk check',
    latestRevision: 4,
    interpreter: 'zsh',
    executionContext: 'root',
    latestRevisionApproved: true,
    archivedAt: null,
  }
  const renderDialog = (capabilities, scriptOverrides = {}, extra = {}) =>
    renderToStaticMarkup(
      createElement(
        CapabilityProvider,
        {
          role: capabilities.includes('scripts.manage') ? 'admin' : 'operator',
          ownerAuthority: false,
          sessionIdentity: {},
          capabilities,
        },
        createElement(RunScriptNowDialog, {
          open: true,
          devices: [
            {
              id: '22222222-2222-4222-8222-222222222222',
              name: 'Studio Mac',
            },
          ],
          fixedScript: { ...fixedScript, ...scriptOverrides },
          client: {
            runNow: async () => {
              throw new Error('unexpected')
            },
          },
          onClose: () => {},
          onQueued: () => {},
          ...extra,
        }),
      ),
    )

  const approvedMarkup = renderDialog(
    ['scripts.run'],
    {},
    { sourceRevision: 2 },
  )
  assert.match(
    approvedMarkup,
    /Run &quot;Disk check&quot; \(r4\) on Studio Mac\?/u,
  )
  assert.match(approvedMarkup, /Script \(r4\)/u)
  assert.match(approvedMarkup, /Queues a request to run revision r4/u)
  assert.match(
    approvedMarkup,
    /The failed run used r2; this queues the current revision r4\./u,
  )
  assert.doesNotMatch(approvedMarkup, /disabled=""[^>]*>Run now</u)

  const unapprovedOperator = renderDialog(['scripts.run'], {
    latestRevisionApproved: false,
  })
  assert.match(
    unapprovedOperator,
    /Revision r4 is not approved, so you cannot run it yet/u,
  )
  assert.match(unapprovedOperator, /disabled=""[^>]*>Run now</u)

  const unapprovedManager = renderDialog(['scripts.run', 'scripts.manage'], {
    latestRevisionApproved: false,
  })
  assert.doesNotMatch(unapprovedManager, /is not approved/u)
  assert.doesNotMatch(unapprovedManager, /disabled=""[^>]*>Run now</u)

  const archived = renderDialog(['scripts.run', 'scripts.manage'], {
    archivedAt: '2026-12-20T10:00:00Z',
  })
  assert.match(archived, /archived and can no longer be run/u)
  assert.match(archived, /disabled=""[^>]*>Run now</u)
})

test('line-diff and settings-diff helpers summarize script body hunks and revision metadata changes', () => {
  assert.deepEqual(
    diffScriptLines('echo one\necho two', 'echo one\necho two'),
    [],
  )
  assert.deepEqual(
    diffScriptLines('echo one\r\necho two', 'echo one\necho two'),
    [],
  )

  const oldBody = [
    'line 1',
    'line 2',
    'line 3',
    'line 4',
    'line 5',
    'line 6',
    'line 7',
    'line 8',
    'line 9',
    'line 10',
  ].join('\n')
  const newBody = [
    'line 1',
    'line 2 changed',
    'line 3',
    'line 4',
    'line 5',
    'line 6',
    'line 7',
    'line 8',
    'line 9',
    'line 10 added',
    'line 11',
  ].join('\n')
  const hunks = diffScriptLines(oldBody, newBody, 1)
  assert.equal(hunks.length, 2)
  assert.deepEqual(
    hunks[0].lines.map((line) => `${line.kind}:${line.text}`),
    [
      'context:line 1',
      'removed:line 2',
      'added:line 2 changed',
      'context:line 3',
    ],
  )
  assert.deepEqual(
    hunks[1].lines.map((line) => `${line.kind}:${line.text}`),
    [
      'context:line 9',
      'removed:line 10',
      'added:line 10 added',
      'added:line 11',
    ],
  )

  const prev = {
    revision: 1,
    createdAt: '2026-12-13T10:00:00Z',
    interpreter: 'zsh',
    executionContext: 'root',
    body: oldBody,
    parameters: [
      { name: 'PARAM_KEEP', value: 'same' },
      { name: 'PARAM_DROP', value: 'gone' },
      { name: 'PARAM_EDIT', value: 'old' },
    ],
    timeoutMilliseconds: 30_000,
    outputBytesPerStream: 4096,
  }
  const next = {
    ...prev,
    revision: 2,
    interpreter: 'bash',
    executionContext: 'signed-in-user',
    body: newBody,
    parameters: [
      { name: 'PARAM_KEEP', value: 'same' },
      { name: 'PARAM_EDIT', value: '', source: 'device_name' },
      { name: 'PARAM_ADD', value: 'new' },
    ],
    timeoutMilliseconds: 90_000,
    outputBytesPerStream: 8192,
  }
  assert.deepEqual(diffRevisionSettings(prev, next), [
    { field: 'Interpreter', before: 'zsh', after: 'bash' },
    { field: 'Runs as', before: 'Root', after: 'Signed-in user' },
    { field: 'Time-out', before: '30 s', after: '1 m 30 s' },
    {
      field: 'Output cap per stream',
      before: '4096 B',
      after: '8192 B',
    },
    {
      field: 'Parameter PARAM_EDIT',
      before: 'old',
      after: 'Device name, filled in for each Mac',
    },
    { field: 'Parameter PARAM_ADD', before: 'Not set', after: 'new' },
    { field: 'Parameter PARAM_DROP', before: 'gone', after: 'Removed' },
  ])
  assert.deepEqual(diffRevisionSettings(prev, prev), [])
})

const scriptAssignments = (props) =>
  createElement(
    CapabilityProvider,
    {
      role: props.scopedRunner ? 'custom' : 'admin',
      ownerAuthority: false,
      deviceGroupScoped: props.scopedRunner === true,
      sessionIdentity: {},
      capabilities: props.scopedRunner
        ? ['scripts.run']
        : ['scripts.run', 'device-groups.read'],
    },
    createElement(ScriptAssignmentsEditor, props),
  )

test('ScriptRevisionContent and ScriptAssignmentsEditor expose comparison and previous assignment prefill controls', () => {
  const r1 = {
    revision: 1,
    createdAt: '2026-12-13T10:00:00Z',
    interpreter: 'zsh',
    executionContext: 'root',
    body: 'echo hello',
    parameters: [],
    timeoutMilliseconds: 30_000,
    outputBytesPerStream: 4096,
  }
  const r2 = { ...r1, revision: 2, body: 'echo world' }

  const withoutPrev = renderToStaticMarkup(
    createElement(ScriptRevisionContent, { revision: r1 }),
  )
  assert.doesNotMatch(withoutPrev, /Compare with/u)

  const withPrev = renderToStaticMarkup(
    createElement(ScriptRevisionContent, {
      revision: r2,
      previousRevision: r1,
    }),
  )
  assert.match(withPrev, /Compare with r1/u)

  const previous = [
    {
      id: '33333333-3333-4333-8333-333333333333',
      groupId: '44444444-4444-4444-8444-444444444444',
      groupName: 'Pilot Macs',
      frequency: 'recurring',
      intervalSeconds: 3600,
      retryCount: 2,
      assignedAt: '2026-12-13T10:00:00Z',
    },
  ]

  const prefillable = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      scriptAssignments({
        scriptId: '11111111-1111-4111-8111-111111111111',
        archived: false,
        canEdit: true,
        libraryOnly: false,
        runAs: 'root',
        approvedRevision: 2,
        assignments: [],
        previousAssignments: previous,
        client: { setAssignments: async () => ({ assignments: [] }) },
        onSaved: () => {},
      }),
    ),
  )
  assert.match(prefillable, /Load previous assignments/u)
  assert.match(prefillable, /Pilot Macs/u)

  const alreadyAssigned = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      scriptAssignments({
        scriptId: '11111111-1111-4111-8111-111111111111',
        archived: false,
        canEdit: true,
        libraryOnly: false,
        runAs: 'root',
        approvedRevision: 2,
        assignments: previous,
        previousAssignments: previous,
        client: { setAssignments: async () => ({ assignments: [] }) },
        onSaved: () => {},
      }),
    ),
  )
  assert.doesNotMatch(alreadyAssigned, /Load previous assignments/u)
})

test('scoped script runners omit script bodies and unrelated assignment text', () => {
  const withoutBody = renderToStaticMarkup(
    createElement(ScriptRevisionContent, {
      revision: {
        revision: 1,
        createdAt: '2026-12-13T10:00:00Z',
        interpreter: 'zsh',
        executionContext: 'root',
        parameters: [{ name: 'PARAM_MODE', value: 'check' }],
        timeoutMilliseconds: 30_000,
        outputBytesPerStream: 4096,
      },
    }),
  )
  assert.match(withoutBody, /PARAM_MODE/u)
  assert.doesNotMatch(withoutBody, /<pre/u)

  const scopedAssignments = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      scriptAssignments({
        scriptId: '11111111-1111-4111-8111-111111111111',
        archived: false,
        canEdit: false,
        scopedRunner: true,
        approvedForRun: true,
        libraryOnly: false,
        runAs: 'root',
        approvedRevision: 1,
        assignments: [],
        previousAssignments: [],
        client: { setAssignments: async () => ({ assignments: [] }) },
        onSaved: () => {},
      }),
    ),
  )
  assert.match(scopedAssignments, /approved for Run now on Macs in your scope/u)
  assert.doesNotMatch(scopedAssignments, /Review assignments/u)
})

test('scheduled run API client, start-time parsing, receipts and readable intervals', async () => {
  const calls = []
  const scriptId = '11111111-1111-4111-8111-111111111111'
  const deviceId = '22222222-2222-4222-8222-222222222222'
  const requestId = '33333333-3333-4333-8333-333333333333'
  const startsAt = '2027-01-15T10:30:00.000Z'
  const client = api.createManagedScriptsApiClient({
    cookies: () => '__Host-brewmdm-csrf=fixture-csrf',
    fetch: async (url, init) => {
      calls.push({ url, init })
      if (String(url).endsWith('/cancel')) {
        return new Response(null, { status: 204 })
      }
      return new Response(JSON.stringify({ items: [], requests: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })
    },
  })

  await client.runNow(scriptId, [deviceId], 2, startsAt)
  await client.scheduledRuns(scriptId, {
    limit: 20,
    after: startsAt,
    afterId: requestId,
  })
  await client.cancelScheduledRun(scriptId, requestId)

  assert.equal(calls.length, 3)
  assert.equal(calls[0].init.method, 'POST')
  assert.deepEqual(JSON.parse(calls[0].init.body), {
    deviceIds: [deviceId],
    approvedRevision: 2,
    startsAt,
  })
  assert.equal(calls[1].init.method, 'GET')
  assert.equal(calls[1].init.headers['Content-Type'], undefined)
  assert.equal(
    calls[1].url,
    `/api/v1/scripts/${scriptId}/scheduled-runs?limit=20&after=${encodeURIComponent(startsAt)}&afterId=${requestId}`,
  )
  assert.equal(calls[2].init.method, 'POST')
  assert.equal(
    calls[2].url,
    `/api/v1/scripts/${scriptId}/scheduled-runs/${requestId}/cancel`,
  )
  assert.equal(calls[2].init.body, '{}')

  const nowMs = Date.parse('2027-01-15T10:00:00Z')
  assert.ok('error' in api.parseFutureStartTime('', nowMs))
  assert.ok('error' in api.parseFutureStartTime('not-a-date', nowMs))
  assert.ok('error' in api.parseFutureStartTime('2027-01-15T10:00:00Z', nowMs))
  assert.ok('error' in api.parseFutureStartTime('2027-01-15T09:59:00Z', nowMs))
  const parsed = api.parseFutureStartTime('2027-01-15T10:30:00Z', nowMs)
  assert.deepEqual(parsed, { iso: startsAt })

  const scheduledSummary = api.runRequestSummary(
    { name: 'Nightly cleanup', latestRevision: 2 },
    [
      {
        id: requestId,
        deviceId,
        scriptRevision: 2,
        startsAt,
        expiresAt: '2027-01-16T10:30:00.000Z',
        agentUpdateNeeded: false,
      },
    ],
  )
  assert.match(
    scheduledSummary,
    /^Scheduled "Nightly cleanup" \(r2\) for 1 Mac starting at 2027-01-15T10:30:00\.000Z\./u,
  )

  const receiptsHtml = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(RunRequestReceipts, {
        requests: [
          {
            id: requestId,
            deviceId,
            scriptRevision: 2,
            startsAt,
            expiresAt: '2027-01-16T10:30:00.000Z',
            agentUpdateNeeded: false,
          },
        ],
      }),
    ),
  )
  assert.match(receiptsHtml, /Starts/u)

  assert.equal(api.frequencyLabel('recurring', 900), 'Every 15 minutes')
  assert.equal(api.frequencyLabel('recurring', 7200), 'Every 2 hours')
  assert.equal(api.frequencyLabel('recurring', 172800), 'Every 2 days')
  assert.equal(api.frequencyLabel('recurring', 305), 'Every 305s')
})
