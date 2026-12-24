import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
const { createCompanionNoticesAPI } = await server.ssrLoadModule(
  '/src/features/fleet/companion-notices-api.ts',
)
const { createIntentKeyHolder, submitWithIntentKey } =
  await server.ssrLoadModule('/src/lib/intent-idempotency-key.ts')
test.after(() => server.close())

const deviceId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
const groupId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
const id = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc'
const sentAt = '2026-06-01T12:00:00Z'
const deliveredAt = '2026-06-01T12:01:00Z'
const acknowledgedAt = '2026-06-01T12:02:00Z'
const cookies = () => '__Host-brewmdm-csrf=fixture-csrf'
const content = { title: 'Maintenance', body: 'Save your work before leaving.' }

function browserRequest(init) {
  const headers = new Headers(init.headers)
  assert.equal(headers.get('X-CSRF-Token'), 'fixture-csrf')
  assert.equal(init.credentials, 'same-origin')
  assert.equal(init.mode, 'cors')
  return headers
}

test('group sends with a deadline retry the same queued intent after a lost response', async () => {
  const input = { ...content, deadlineText: 'Tonight after 18:00' }
  const queued = { id, sentAt, recipients: 2, excludedMembers: 1 }
  const keys = []
  const api = createCompanionNoticesAPI({
    cookies,
    fetch: async (path, init) => {
      const headers = browserRequest(init)
      assert.equal(path, `/api/v1/device-messages/group/${groupId}`)
      assert.equal(init.method, 'POST')
      assert.equal(headers.get('Content-Type'), 'application/json')
      assert.deepEqual(JSON.parse(init.body), input)
      keys.push(headers.get('Idempotency-Key'))
      if (keys.length === 1) throw new TypeError('Fixture response lost')
      return Response.json(queued, { status: 201 })
    },
  })
  let next = 0
  const intent = createIntentKeyHolder(() => `fixture-notice-key-${++next}`)
  const send = () =>
    submitWithIntentKey(intent, JSON.stringify(input), (key) =>
      api.send({ kind: 'group', id: groupId }, input, key),
    )
  await assert.rejects(
    send,
    (error) => error.cause.kind === 'transport-failure',
  )
  assert.deepEqual(await send(), queued)
  assert.deepEqual(keys, ['fixture-notice-key-1', 'fixture-notice-key-1'])
})

test('a device message without a deadline preserves separate delivery and user receipts', async () => {
  const sent = { id, sentAt, recipients: 1, excludedMembers: 0 }
  const message = {
    ...sent,
    ...content,
    deadlineText: null,
    expiresAt: '2026-06-05T12:00:00Z',
    withdrawnAt: null,
    deliveredAt,
    receipts: [
      { localUid: 501, displayedAt: deliveredAt, acknowledgedAt },
      { localUid: 502, displayedAt: deliveredAt, acknowledgedAt: null },
    ],
  }
  const signal = new AbortController().signal
  let listResult = { items: [] }
  const api = createCompanionNoticesAPI({
    cookies,
    fetch: async (path, init) => {
      const headers = browserRequest(init)
      if (path === `/api/v1/device-messages/device/${deviceId}`) {
        assert.equal(init.method, 'POST')
        assert.equal(headers.get('Idempotency-Key'), 'fixture-device-message')
        assert.deepEqual(JSON.parse(init.body), content)
        return Response.json(sent, { status: 201 })
      }
      assert.equal(path, `/api/v1/devices/${deviceId}/messages`)
      assert.equal(init.body, undefined)
      assert.equal(init.signal, signal)
      assert.equal(headers.has('Content-Type'), false)
      assert.equal(headers.has('Idempotency-Key'), false)
      return Response.json(listResult)
    },
  })
  assert.deepEqual(await api.listDevice(deviceId, signal), [])
  assert.deepEqual(
    await api.send(
      { kind: 'device', id: deviceId },
      content,
      'fixture-device-message',
    ),
    sent,
  )
  listResult = { items: [message] }
  assert.deepEqual(await api.listDevice(deviceId, signal), [message])
  listResult = { items: [{ ...message, receipts: null }] }
  await assert.rejects(
    api.listDevice(deviceId, signal),
    (error) => error.cause.kind === 'invalid-response',
  )
})
