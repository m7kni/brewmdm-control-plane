import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
const {
  agentRolloutDeliveryStatus,
  agentRolloutRetryFailureMessage,
  agentRolloutSaveFailureMessage,
  agentRolloutUnusedTokenReason,
  createAgentRolloutApi,
} = await server.ssrLoadModule(
  '/src/features/fleet-groups/agent-rollout-api.ts',
)
const { correlationAuthorLabel, isCorrelationAuthor } =
  await server.ssrLoadModule(
    '/src/features/mdm-package-catalogue/correlation-author.ts',
  )
const { stepUpRecoveryMessage } = await server.ssrLoadModule(
  '/src/lib/step-up.ts',
)

test.after(async () => {
  await server.close()
})

const group = '11111111-1111-4111-8111-111111111111'
const target = '22222222-2222-4222-8222-222222222222'
const path = `/api/v1/device-groups/${group}/agent-rollout`
const off = {
  groupId: group,
  enabled: false,
  targetGroupId: null,
  targetGroupName: null,
  revision: 0,
  updatedAt: null,
  install: { homebrewInstallerApproved: false },
}
const on = {
  groupId: group,
  enabled: true,
  targetGroupId: target,
  targetGroupName: 'Managed Macs',
  revision: 1,
  updatedAt: '2026-12-21T10:00:00Z',
  install: { homebrewInstallerApproved: true },
}

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

function api(respond) {
  const calls = []
  return {
    calls,
    client: createAgentRolloutApi({
      cookies: () => '__Host-brewmdm-csrf=test-token',
      fetch: async (requested, init) => {
        calls.push({ requested, init })
        return respond(requested, init)
      },
    }),
  }
}

test('a group that never saved a rollout reads as off at revision 0', async () => {
  const { client, calls } = api(() => json(off))
  assert.deepEqual(await client.read(group), off)
  assert.equal(calls.length, 1)
  assert.equal(calls[0].requested, path)
  assert.equal(calls[0].init.method, 'GET')
  assert.equal(calls[0].init.body, undefined)
  assert.equal(
    new Headers(calls[0].init.headers).get('X-CSRF-Token'),
    'test-token',
  )
})

test('saving sends the switch, the target and the revision last read', async () => {
  const { client, calls } = api(() => json({ ...on, changed: true }))
  assert.deepEqual(await client.save(group, target, 0), {
    ...on,
    changed: true,
  })
  assert.equal(calls[0].requested, path)
  assert.equal(calls[0].init.method, 'PUT')
  assert.equal(
    new Headers(calls[0].init.headers).get('Content-Type'),
    'application/json',
  )
  assert.deepEqual(JSON.parse(calls[0].init.body), {
    enabled: true,
    targetGroupId: target,
    expectedRevision: 0,
  })

  const turnedOff = api(() =>
    json({ ...off, revision: 2, updatedAt: on.updatedAt, changed: true }),
  )
  await turnedOff.client.save(group, null, 1)
  assert.deepEqual(JSON.parse(turnedOff.calls[0].init.body), {
    enabled: false,
    targetGroupId: null,
    expectedRevision: 1,
  })
})

test('a rollout answer that contradicts itself is refused, not shown', async () => {
  for (const body of [
    { ...on, targetGroupId: null, targetGroupName: null },
    { ...off, targetGroupId: target, targetGroupName: 'Managed Macs' },
    { ...on, groupId: target },
    { ...on, revision: 0 },
    { ...off, updatedAt: on.updatedAt },
    { ...on, install: {} },
    { ...on, revision: -1 },
  ]) {
    const { client } = api(() => json(body))
    await assert.rejects(client.read(group), /invalid response/i)
  }
  const unsaid = api(() => json(on))
  await assert.rejects(
    unsaid.client.save(group, target, 0),
    /invalid response/i,
  )
})

test('a refused save tells the Owner what to do next', async () => {
  const failure = async (status, body) => {
    const { client } = api(() => json(body, status))
    try {
      await client.save(group, target, 0)
    } catch (error) {
      return agentRolloutSaveFailureMessage(error)
    }
    assert.fail('the save was not refused')
  }
  assert.match(
    await failure(409, { error: 'agent-rollout-changed' }),
    /changed after this page loaded/,
  )
  assert.match(
    await failure(422, { error: 'agent-rollout-target-unavailable' }),
    /static group that no secret is delivered to/,
  )
  assert.match(await failure(403, { error: 'forbidden' }), /Only an Owner/)
  assert.equal(
    await failure(403, { error: 'step-up-required' }),
    stepUpRecoveryMessage,
  )
  assert.match(await failure(503, { error: 'unavailable' }), /Try again/)
  assert.match(
    agentRolloutSaveFailureMessage(new TypeError('fetch failed')),
    /Try again/,
  )
})

test('the rollout panel is on the group page and links to the installer setting', async () => {
  const page = await readFile(
    new URL('./GroupDetailPage.tsx', import.meta.url),
    'utf8',
  )
  assert.match(
    page,
    /tab === 'members' && \(\s*<GroupManagement\s+[^>]+>\s*<AgentRolloutPanel groupId=\{groupId\} linuxOnly=\{linuxOnly\} \/>\s*<\/GroupManagement>\s*\)/u,
  )
  const panel = await readFile(
    new URL('./AgentRolloutPanel.tsx', import.meta.url),
    'utf8',
  )
  assert.match(
    panel,
    /homebrewInstallerSetting = 'mdm\.homebrewInstaller\.pin'/,
  )
  assert.match(panel, /<Link to=\{settingHref\(homebrewInstallerSetting\)\}>/)
  assert.match(panel, /administrativeAuthority \?/)
})

const enrolment = '33333333-3333-4333-8333-333333333333'
const delivery = {
  id: '44444444-4444-4444-8444-444444444444',
  enrolmentId: enrolment,
  deviceName: 'Fixture Mac',
  attempt: 1,
  ownerRequested: false,
  state: 'closed',
  closeReason: 'expired',
  contested: false,
  waitingRequest: null,
  retryAvailable: true,
  endpointId: null,
  createdAt: '2026-12-22T10:00:00Z',
  deliveredAt: '2026-12-22T10:01:00Z',
  settledAt: '2026-12-22T11:01:00Z',
}

test('deliveries are listed for the group and a retry names the Mac', async () => {
  const { client, calls } = api((_, init) =>
    init.method === 'GET'
      ? json({ items: [delivery], nextCursor: null })
      : json(
          { ...delivery, state: 'queued', closeReason: null, attempt: 2 },
          202,
        ),
  )
  const page = await client.deliveries(group)
  assert.equal(calls[0].requested, `${path}/deliveries`)
  assert.equal(page.items[0].closeReason, 'expired')
  assert.equal((await client.retry(enrolment)).attempt, 2)
  assert.equal(
    calls[1].requested,
    `/api/v1/mdm/enrolments/${enrolment}/agent-rollout/retry`,
  )
  assert.equal(calls[1].init.method, 'POST')
  assert.equal(calls[1].init.body, undefined)
  assert.equal(new Headers(calls[1].init.headers).get('Content-Type'), null)
})

test('a delivery with an unknown state or an unmatched reason is refused', async () => {
  for (const change of [
    { state: 'lost' },
    { closeReason: 'other' },
    { closeReason: null },
    { state: 'enrolled' },
    { waitingRequest: 'guess' },
    { waitingRequest: undefined },
  ]) {
    const { client } = api(() =>
      json({ items: [{ ...delivery, ...change }], nextCursor: null }),
    )
    await assert.rejects(client.deliveries(group))
  }
})

test('each outcome and each refused retry says what happened', async () => {
  assert.equal(
    agentRolloutDeliveryStatus(delivery),
    'Not enrolled. The agent did not use its token in time.',
  )
  assert.equal(
    agentRolloutDeliveryStatus({
      state: 'enrolled',
      closeReason: null,
      contested: true,
    }),
    'Enrolled. A second device also tried to use this token.',
  )
  for (const [status, error, expected] of [
    [409, 'agent-rollout-in-progress', /already in progress/],
    [409, 'agent-rollout-not-eligible', /cannot be enrolled automatically/],
    [403, 'forbidden', /Only an Owner/],
  ]) {
    const { client } = api(() => json({ error }, status))
    await client.retry(enrolment).then(
      () => assert.fail('the refusal was accepted'),
      (failure) =>
        assert.match(agentRolloutRetryFailureMessage(failure), expected),
    )
  }
})

test('an unused token is explained only beside a waiting request', () => {
  assert.equal(agentRolloutUnusedTokenReason(delivery), null)
  for (const [waitingRequest, named] of [
    ['serial-number', /gives this Mac’s serial number/],
    ['device-name', /gives this Mac’s device name/],
  ]) {
    const reason = agentRolloutUnusedTokenReason({ waitingRequest })
    assert.match(reason.cause, named)
    assert.match(reason.cause, /likely cause/)
    assert.match(reason.remedy, /remove that file/)
  }
})

test('a link automatic rollout made names no person', () => {
  const author = { kind: 'automatic-enrolment', name: null }
  assert.equal(isCorrelationAuthor(author), true)
  assert.equal(correlationAuthorLabel(author), 'Automatic agent rollout')
  assert.equal(isCorrelationAuthor({ ...author, name: 'Someone' }), false)
})
