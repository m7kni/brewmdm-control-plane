import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { test } from 'node:test'
import { createOwnerApiClient, OwnerApiError } from '../src/admin-api.ts'
import { loadDeviceMDMIdentity } from '../src/features/mdm-configuration/load-device-mdm-identity.ts'

const fixture = JSON.parse(
  readFileSync(
    new URL(
      '../src/features/mdm-configuration/configuration.fixture.json',
      import.meta.url,
    ),
    'utf8',
  ),
)

const identity = JSON.parse(
  readFileSync(
    new URL(
      '../src/features/mdm-declarations/device-evidence.fixture.json',
      import.meta.url,
    ),
    'utf8',
  ),
)

test(
  'configuration client uses ordinary GET transport and refuses malformed or mismatched enrolment responses',
  { timeout: 10_000 },
  async () => {
    const requests: string[] = []
    let body: unknown = fixture
    let status = 200
    const server = createServer((req, res) => {
      requests.push(req.url!)
      assert.equal(req.method, 'GET')
      assert.equal(req.headers['x-csrf-token'], 'configuration-test-csrf')
      assert.equal(req.headers['content-type'], undefined)
      assert.equal(req.headers['idempotency-key'], undefined)
      res.writeHead(status, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify(body))
    })
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
    const address = server.address()
    assert.ok(address && typeof address !== 'string')
    const client = createOwnerApiClient({
      cookies: () => '__Host-brewmdm-csrf=configuration-test-csrf',
      fetch: (path, options) => {
        assert.equal(options?.credentials, 'same-origin')
        assert.equal(options?.redirect, 'error')
        assert.equal(options?.body, undefined)
        return fetch(`http://127.0.0.1:${address.port}${path}`, options)
      },
    })
    try {
      assert.equal(
        (await client.getMDMConfiguration(fixture.enrolmentId)).enrolmentId,
        fixture.enrolmentId,
      )
      assert.deepEqual(requests, [
        `/api/v1/mdm/enrolments/${fixture.enrolmentId}/configuration`,
      ])
      body = { ...fixture, enrolmentId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb' }
      await assert.rejects(client.getMDMConfiguration(fixture.enrolmentId))
      body = { ...fixture, entries: undefined }
      await assert.rejects(client.getMDMConfiguration(fixture.enrolmentId))
      body = { ...fixture, privatePayload: 'not permitted' }
      await assert.rejects(client.getMDMConfiguration(fixture.enrolmentId))
      body = fixture
      for (const failureStatus of [404, 500, 503]) {
        status = failureStatus
        await assert.rejects(client.getMDMConfiguration(fixture.enrolmentId))
      }

      // Exercise the exact identity helper consumed by DeviceDetailPage, with
      // actual HTTP failures rather than a replacement client or renderer.
      requests.length = 0
      status = 404
      body = { error: 'not_found' }
      assert.equal(await loadDeviceMDMIdentity(client, identity.deviceId), null)
      assert.deepEqual(requests, [`/api/v1/devices/${identity.deviceId}/mdm`])
      for (const failureStatus of [401, 403, 500, 503]) {
        status = failureStatus
        await assert.rejects(
          loadDeviceMDMIdentity(client, identity.deviceId),
          (error: unknown) =>
            error instanceof OwnerApiError && error.status === failureStatus,
        )
      }
      status = 200
      body = { ...identity, mdm: null }
      await assert.rejects(loadDeviceMDMIdentity(client, identity.deviceId))
      // Only a confirmed link names the enrolment. A suggested one does not.
      const linked = (linkStatus: string) => ({
        ...identity,
        mdm: {
          ...identity.mdm,
          correlation: {
            ...identity.mdm.correlation,
            status: linkStatus,
            confidence: linkStatus,
          },
        },
      })
      body = linked('high')
      assert.equal(await loadDeviceMDMIdentity(client, identity.deviceId), null)
      body = linked('verified')
      assert.equal(
        await loadDeviceMDMIdentity(client, identity.deviceId),
        identity.mdm.declarative.channels[0].enrolmentId,
      )
      body = {
        ...JSON.parse(
          readFileSync(
            new URL(
              '../e2e/fixtures/owner-device-fixture.json',
              import.meta.url,
            ),
            'utf8',
          ),
        ).ownerResponses.getDeviceMDM,
        deviceId: identity.deviceId,
      }
      assert.equal(await loadDeviceMDMIdentity(client, identity.deviceId), null)
      body = {
        ...identity,
        mdm: {
          ...linked('verified').mdm,
          declarative: { ...identity.mdm.declarative, channels: [] },
        },
      }
      assert.equal(await loadDeviceMDMIdentity(client, identity.deviceId), null)
    } finally {
      server.closeAllConnections()
      await new Promise<void>((resolve, reject) =>
        server.close((error) => (error ? reject(error) : resolve())),
      )
    }
  },
)

test('group setting overlap client sends a strict query and refuses a malformed response', async () => {
  const group = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
  const other = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
  const response = {
    payload: {
      kind: 'profile',
      id: other,
      identifier: 'com.example.p',
      name: null,
    },
    comparison: 'full',
    members: 0,
    checked: 0,
    unmatched: 0,
    agentless: 0,
    held: 0,
    uncomparable: 0,
    truncated: false,
    pending: false,
    affected: [],
  }
  const requests: string[] = []
  let body: unknown = response
  const client = createOwnerApiClient({
    cookies: () => '__Host-brewmdm-csrf=configuration-test-csrf',
    fetch: async (path) => {
      requests.push(String(path))
      return Response.json(body)
    },
  })
  await client.getMDMGroupSettingOverlaps({ layerAssignmentId: group })
  await client.getMDMGroupSettingOverlaps({
    kind: 'declaration',
    sourceId: other,
    include: [group, other],
    exclude: [other],
  })
  assert.deepEqual(requests, [
    `/api/v1/mdm/group-setting-overlaps?layerAssignmentId=${group}`,
    `/api/v1/mdm/group-setting-overlaps?kind=declaration&sourceId=${other}&groupId=${group}&groupId=${other}&excludeGroupId=${other}`,
  ])
  // Nothing is sent for a query the server would refuse.
  requests.length = 0
  await assert.rejects(
    client.getMDMGroupSettingOverlaps({ layerAssignmentId: 'x' }),
  )
  await assert.rejects(
    client.getMDMGroupSettingOverlaps({
      kind: 'profile',
      sourceId: group,
      include: [],
      exclude: [],
    }),
  )
  await assert.rejects(
    client.getMDMGroupSettingOverlaps({
      kind: 'profile',
      sourceId: 'com.example.p',
      include: [group],
      exclude: [],
    }),
  )
  assert.deepEqual(requests, [])
  body = { ...response, privatePayload: 'not permitted' }
  await assert.rejects(
    client.getMDMGroupSettingOverlaps({ layerAssignmentId: group }),
  )
})
