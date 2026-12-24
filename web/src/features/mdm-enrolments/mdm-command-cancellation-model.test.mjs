import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'
import { mdmCommandCancellationAction } from './mdm-command-cancellation-model.ts'

test('only a fresh pending command has a cancellation action', () => {
  assert.equal(mdmCommandCancellationAction('queued', true, true), 'cancel')
  assert.equal(mdmCommandCancellationAction('deferred', true, true), 'cancel')
  assert.equal(mdmCommandCancellationAction('sent', true, true), 'sent')
  assert.equal(mdmCommandCancellationAction('sent', false, true), 'sent')
  assert.equal(mdmCommandCancellationAction('queued', false, true), 'none')
  assert.equal(mdmCommandCancellationAction('deferred', true, false), 'none')
  for (const state of [
    'expired',
    'parked',
    'acknowledged',
    'failed',
    'cancelled',
  ]) {
    assert.equal(mdmCommandCancellationAction(state, true, true), 'none')
  }
})

test('the owner client posts cancellation to the exact enrolment and reads back the count', async (t) => {
  const server = await createServer({
    appType: 'custom',
    server: { hmr: false, middlewareMode: true },
  })
  t.after(() => server.close())
  const { createOwnerApiClient } =
    await server.ssrLoadModule('/src/admin-api.ts')
  const enrolment = '00000000-0000-4000-8000-000000000001'
  const command = '00000000-0000-4000-8000-000000000002'
  const calls = []
  const responses = [
    { cancelledCount: 1 },
    { cancelledCount: 0 },
    { cancelledCount: 0 },
    { cancelledCount: 0, unexpected: true },
  ]
  const api = createOwnerApiClient({
    cookies: () => '__Host-brewmdm-csrf=synthetic',
    idempotencyKey: () => 'not-for-cancellation',
    fetch: async (path, init) => {
      calls.push({
        path,
        method: init.method,
        body: init.body,
        csrf: init.headers.get('X-CSRF-Token'),
        idempotency: init.headers.get('Idempotency-Key'),
      })
      return Response.json(responses.shift())
    },
  })
  assert.equal(await api.cancelMDMCommands(enrolment, command), 1)
  assert.equal(await api.cancelMDMCommands(enrolment), 0)
  await assert.rejects(api.cancelMDMCommands(enrolment, command))
  await assert.rejects(api.cancelMDMCommands(enrolment))
  const envelope = {
    method: 'POST',
    body: '{}',
    csrf: 'synthetic',
    idempotency: null,
  }
  const base = `/api/v1/mdm/enrolments/${enrolment}/commands`
  assert.deepEqual(calls, [
    { ...envelope, path: `${base}/${command}/cancel` },
    { ...envelope, path: `${base}/cancel-pending` },
    { ...envelope, path: `${base}/${command}/cancel` },
    { ...envelope, path: `${base}/cancel-pending` },
  ])
})

test('the history client reads a cancelled receipt without loosening the row contract', async (t) => {
  const server = await createServer({
    appType: 'custom',
    server: { hmr: false, middlewareMode: true },
  })
  t.after(() => server.close())
  const { createOwnerApiClient } =
    await server.ssrLoadModule('/src/admin-api.ts')
  const enrolment = '00000000-0000-4000-8000-000000000001'
  const commandUuid = '00000000-0000-4000-8000-000000000002'
  const row = {
    commandUuid,
    requestType: 'RestartDevice',
    queuedAt: '2026-08-08T10:20:00.000Z',
    state: 'cancelled',
    failure: null,
  }
  const responses = [row, { ...row, rawPayload: 'synthetic' }]
  const api = createOwnerApiClient({
    cookies: () => '__Host-brewmdm-csrf=synthetic',
    fetch: async () =>
      Response.json({ commands: [responses.shift()], nextCursor: null }),
  })
  assert.deepEqual(await api.getMDMCommandHistory(enrolment, { commandUuid }), {
    commands: [row],
    nextCursor: null,
  })
  await assert.rejects(api.getMDMCommandHistory(enrolment, { commandUuid }))

  const refused = {
    ...row,
    requestType: 'Settings',
    state: 'failed',
    failure: {
      domain: 'DMCSettingsErrorDomain',
      code: '28003',
      reason: 'The device rejected the change to the time zone.',
    },
  }
  responses.push(refused, {
    ...refused,
    failure: { ...refused.failure, domain: 'free device text' },
  })
  assert.deepEqual(await api.getMDMCommandHistory(enrolment, { commandUuid }), {
    commands: [refused],
    nextCursor: null,
  })
  await assert.rejects(api.getMDMCommandHistory(enrolment, { commandUuid }))

  // The server's word for a domain that is not one of Apple's known ones.
  const unlisted = {
    ...refused,
    failure: { ...refused.failure, domain: 'other' },
  }
  responses.push(unlisted)
  assert.deepEqual(await api.getMDMCommandHistory(enrolment, { commandUuid }), {
    commands: [unlisted],
    nextCursor: null,
  })
})
