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
test.after(() => server.close())

const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)

const {
  createDeviceLogStreamClient,
  parseDeviceLogStreamConfigurationResponse,
  parseDeviceLogStreamQueryResponse,
} = await server.ssrLoadModule('/src/features/fleet/device-log-stream-api.ts')
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)
const { DeviceDetailTabContents } = await server.ssrLoadModule(
  '/src/features/fleet/DeviceDetailPage.tsx',
)

const deviceId = '11111111-1111-4111-8111-111111111111'
const csrfCookie = '__Host-brewmdm-csrf=test-csrf'

test('device log stream client sends CSRF, omits forbidden headers, and parses configuration revisions', async () => {
  const requests = []
  let mode = 'virtual'
  const client = createDeviceLogStreamClient({
    cookies: () => csrfCookie,
    fetch: async (input, init) => {
      const headers = new Headers(init?.headers)
      requests.push({
        url: String(input),
        method: init?.method,
        csrf: headers.get('x-csrf-token'),
        contentType: headers.get('content-type'),
        idempotencyKey: headers.get('idempotency-key'),
        body: init?.body ? JSON.parse(String(init.body)) : null,
      })
      if (mode === 'virtual') {
        return Response.json({
          configuration: { state: 'disabled', revision: 0 },
        })
      }
      if (mode === 'conflict') {
        return Response.json({ error: 'conflict' }, { status: 409 })
      }
      return Response.json({
        configuration: {
          state: 'enabled',
          revision: 1,
          issuedAt: '2026-08-01T00:00:00Z',
          expiresAt: '2026-08-01T01:00:00Z',
        },
      })
    },
  })

  const initial = await client.getConfiguration(deviceId)
  assert.deepEqual(initial, { state: 'disabled', revision: 0 })
  assert.deepEqual(requests[0], {
    url: `/api/v1/devices/${deviceId}/endpoint-log-stream`,
    method: 'GET',
    csrf: 'test-csrf',
    contentType: null,
    idempotencyKey: null,
    body: null,
  })

  mode = 'enabled'
  const enabled = await client.setConfiguration(deviceId, {
    state: 'enabled',
    expiresInSeconds: 3600,
    expectedRevision: 0,
  })
  assert.deepEqual(enabled, {
    state: 'enabled',
    revision: 1,
    issuedAt: '2026-08-01T00:00:00Z',
    expiresAt: '2026-08-01T01:00:00Z',
  })
  assert.deepEqual(requests[1], {
    url: `/api/v1/devices/${deviceId}/endpoint-log-stream`,
    method: 'PUT',
    csrf: 'test-csrf',
    contentType: 'application/json',
    idempotencyKey: null,
    body: { state: 'enabled', expiresInSeconds: 3600, expectedRevision: 0 },
  })

  mode = 'conflict'
  await assert.rejects(
    client.setConfiguration(deviceId, {
      state: 'disabled',
      expiresInSeconds: 86400,
      expectedRevision: 0,
    }),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'http-status' &&
      error.cause.status === 409,
  )
  assert.equal(requests[2].idempotencyKey, null)
  assert.deepEqual(requests[2].body, {
    state: 'disabled',
    expiresInSeconds: 86400,
    expectedRevision: 0,
  })
})

test('device log stream client rejects out-of-range PUT inputs and malformed payloads', async () => {
  const client = createDeviceLogStreamClient({
    cookies: () => csrfCookie,
    fetch: async () => Response.json({}),
  })
  for (const invalid of [
    { state: 'enabled', expiresInSeconds: 0, expectedRevision: 0 },
    { state: 'enabled', expiresInSeconds: 86401, expectedRevision: 0 },
    { state: 'enabled', expiresInSeconds: 60, expectedRevision: -1 },
  ]) {
    assert.throws(
      () => client.setConfiguration(deviceId, invalid),
      (error) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }

  for (const bad of [
    {},
    { configuration: { state: 'enabled', revision: 0 } },
    { configuration: { state: 'disabled', revision: 1 } },
    {
      configuration: {
        state: 'enabled',
        revision: 1,
        issuedAt: '2026-08-01T01:00:00Z',
        expiresAt: '2026-08-01T00:00:00Z',
      },
    },
    {
      configuration: { state: 'disabled', revision: 0, extra: true },
    },
  ]) {
    assert.throws(
      () => parseDeviceLogStreamConfigurationResponse(bad),
      (error) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

test('device log stream record query encodes optional filters and validates response shape', async () => {
  const seen = []
  const client = createDeviceLogStreamClient({
    cookies: () => csrfCookie,
    fetch: async (input, init) => {
      const headers = new Headers(init?.headers)
      seen.push({
        url: String(input),
        contentType: headers.get('content-type'),
        idempotencyKey: headers.get('idempotency-key'),
      })
      return Response.json({
        records: [
          {
            deviceId,
            occurredAt: '2026-08-01T00:30:00Z',
            component: 'daemon',
            event: 'endpoint-update-poll-failed',
            stage: 'resolve',
            cause: 'invalid-response',
            disposition: 'future-outcome',
          },
        ],
        truncated: true,
      })
    },
  })

  const result = await client.queryRecords(deviceId, {
    from: '2026-08-01T00:00:00Z',
    to: '2026-08-02T00:00:00Z',
    component: 'daemon',
    cause: 'resolve-content-type',
  })
  assert.equal(result.truncated, true)
  assert.equal(result.records.length, 1)
  assert.equal(result.records[0].disposition, 'future-outcome')
  assert.equal(seen[0].contentType, null)
  assert.equal(seen[0].idempotencyKey, null)
  const parsedUrl = new URL(`https://example.test${seen[0].url}`)
  assert.equal(
    parsedUrl.pathname,
    `/api/v1/devices/${deviceId}/endpoint-log-stream/records`,
  )
  assert.equal(parsedUrl.searchParams.get('component'), 'daemon')
  assert.equal(parsedUrl.searchParams.get('cause'), 'resolve-content-type')
  assert.equal(parsedUrl.searchParams.has('event'), false)

  assert.throws(
    () =>
      parseDeviceLogStreamQueryResponse(
        {
          records: [
            {
              deviceId: '22222222-2222-4222-8222-222222222222',
              occurredAt: '2026-08-01T00:30:00Z',
              component: 'daemon',
              event: 'daemon-started',
            },
          ],
          truncated: false,
        },
        deviceId,
      ),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
})

test('DeviceDetailTabContents hides the stream panel without diagnostics.manage and shows it when granted', () => {
  const workspace = {
    device: {
      id: deviceId,
      name: 'Studio Mac',
      placement: 'Studio',
      platform: 'macos',
      liveness: 'current',
      lastSeenAt: '2026-11-22T10:00:00Z',
      authorityStatus: 'active',
      enrollmentApprovalSource: 'preauthorized',
      endpointUpdateVariant: 'standard',
      createdAt: '2026-11-01T10:00:00Z',
      revokedAt: null,
      retiredAt: null,
      retiredByOwnerUserId: null,
      sourceVersions: null,
      facts: null,
      mdmEnrolment: null,
    },
    compliance: { status: 'not-evaluated' },
  }

  const renderWithCapabilities = (capabilities) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(
          CapabilityProvider,
          {
            role: 'custom',
            ownerAuthority: false,
            deviceDataErasureAuthority: false,
            sessionIdentity: {},
            capabilities,
          },
          createElement(DeviceDetailTabContents, {
            workspace,
            selectedTab: 'attributes',
            hasCapability: (capability) => capabilities.includes(capability),
            onRefresh: async () => {},
          }),
        ),
      ),
    )

  const withoutManage = renderWithCapabilities(['endpoint.update.read'])
  assert.doesNotMatch(withoutManage, /Device log stream/)
  assert.match(withoutManage, /Effective log levels/)

  const withManageOnly = renderWithCapabilities(['diagnostics.manage'])
  assert.match(withManageOnly, /Device log stream/)
  assert.doesNotMatch(withManageOnly, /Effective log levels/)
})
