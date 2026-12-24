import assert from 'node:assert/strict'
import test from 'node:test'
import { setImmediate } from 'node:timers/promises'
import React, { createElement } from 'react'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const { createDeviceMetadataClient } = await server.ssrLoadModule(
  '/src/features/fleet/device-metadata-api.ts',
)
const { DeviceExternalMetadataSources, ImportedDeviceMetadata } =
  await server.ssrLoadModule('/src/features/fleet/device-metadata-panel.tsx')
const { renderToStaticMarkup } = await import('react-dom/server')
test.after(async () => server.close())

const deviceId = '11111111-1111-4111-8111-111111111111'
const providerConfigurationId = '22222222-2222-4222-8222-222222222222'
const checkIn = '2026-08-08T10:45:00.000Z'
const retrieved = '2026-08-08T11:00:00.000Z'
const imported = '2026-08-08T11:15:00.000Z'
const snapshot = {
  source: 'microsoft_intune_graph',
  observedAt: retrieved,
  publishedAt: imported,
  record: { complianceState: 'noncompliant', lastCheckInAt: checkIn },
}

function reply(sourceId, external, failed = false) {
  return new Response(
    JSON.stringify({
      endpointId: deviceId,
      agentObserved: null,
      correlation: null,
      external,
      provider: {
        providerConfigurationId: sourceId,
        providerKind: 'microsoft_intune_graph',
        state: failed ? 'failed' : 'current',
        lastSuccessfulAt: retrieved,
        lastAttemptAt: failed ? '2026-08-08T12:00:00.000Z' : retrieved,
        failureClass: failed ? 'external-device-metadata-sync-failed' : null,
      },
    }),
  )
}

async function read(external, failed = false) {
  const client = createDeviceMetadataClient({
    cookies: () => '__Host-brewmdm-csrf=token',
    fetch: async () => reply(providerConfigurationId, external, failed),
  })
  return client.getExternalDeviceMetadata(deviceId, providerConfigurationId)
}

const render = (metadata) =>
  renderToStaticMarkup(createElement(ImportedDeviceMetadata, { metadata }))

test('device metadata read separates check-in and snapshot import and leaves omissions unknown', async () => {
  assert.deepEqual((await read(snapshot)).imported, {
    complianceState: 'noncompliant',
    lastCheckInAt: checkIn,
    observedAt: retrieved,
    publishedAt: imported,
  })
  assert.deepEqual(
    (
      await read({
        ...snapshot,
        observedAt: undefined,
        publishedAt: undefined,
        record: {},
      })
    ).imported,
    {
      complianceState: null,
      lastCheckInAt: null,
      observedAt: null,
      publishedAt: null,
    },
  )
  assert.equal((await read(null)).imported, null)
})

test('imported device metadata renders retained values and failure without claiming enforcement', async () => {
  const html = render(await read(snapshot, true))
  assert.match(html, /Intune reported compliance<\/dt><dd>noncompliant<\/dd>/u)
  const fields = html.split('</dd>')
  const checkInField = fields.find((field) =>
    field.includes('<dt>Last device check-in</dt>'),
  )
  const importField = fields.find((field) =>
    field.includes('<dt>Snapshot imported</dt>'),
  )
  assert.match(checkInField, /dateTime="2026-08-08T10:45:00\.000Z"/u)
  assert.match(importField, /dateTime="2026-08-08T11:15:00\.000Z"/u)
  const providerField = fields.find((field) =>
    field.includes('<dt>Fetched from Intune</dt>'),
  )
  assert.match(providerField, /dateTime="2026-08-08T11:00:00\.000Z"/u)
  assert.match(html, /The last provider sync failed/u)
  assert.match(html, /do not decide sign-in or change access policy/u)

  const absent = render(await read(null, true))
  assert.equal(absent.match(/<dd>Unknown<\/dd>/gu)?.length, 4)
  assert.match(absent, /The last provider sync failed/u)
  assert.doesNotMatch(absent, /earlier import/u)
  assert.match(absent, /No imported snapshot is matched to this device/u)

  const current = await read(snapshot)
  const stale = render({
    ...current,
    provider: { ...current.provider, state: 'stale' },
  })
  assert.match(stale, /stale.*earlier import/u)
})

const secondSourceId = '33333333-3333-4333-8333-333333333333'
const sources = [providerConfigurationId, secondSourceId].map((id) => ({
  id,
  providerKind: 'microsoft_intune_graph',
  enabled: true,
  secretReferenceConfigured: true,
}))

function sourceFixture(t) {
  const requests = []
  const client = createDeviceMetadataClient({
    cookies: () => '__Host-brewmdm-csrf=token',
    fetch: (path) =>
      new Promise((respond) => {
        requests.push({ path, respond })
      }),
  })
  const view = sourceHarness({ client, deviceId, sources })
  t.after(view.dispose)
  return { requests, view }
}

const deviceRead = (sourceId) =>
  `/api/v1/devices/${deviceId}/external-device-metadata?providerConfigurationId=${sourceId}`

function sourceSelect(node) {
  if (Array.isArray(node)) {
    for (const child of node) {
      const select = sourceSelect(child)
      if (select !== undefined) return select
    }
  } else if (node !== null && typeof node === 'object') {
    if (node.props?.id === 'device-metadata-source') return node.props.children
    return sourceSelect(node.props?.children)
  }
}

// Run this small component's state and effect hooks without a DOM or browser.
// The form output and wire parsing are still rendered and run by React and the client.
function sourceHarness(props) {
  const internals =
    React.__CLIENT_INTERNALS_DO_NOT_USE_OR_WARN_USERS_THEY_CANNOT_UPGRADE
  const state = []
  let previousDeps
  let cleanup
  return {
    render() {
      let index = 0
      let pending
      const original = internals.H
      internals.H = {
        useState(initial) {
          const slot = index++
          if (!(slot in state)) state[slot] = initial
          return [
            state[slot],
            (next) => {
              state[slot] =
                typeof next === 'function' ? next(state[slot]) : next
            },
          ]
        },
        useEffect(effect, deps) {
          if (previousDeps?.every((value, i) => Object.is(value, deps[i])))
            return
          previousDeps = deps
          pending = effect
        },
      }
      let tree
      try {
        tree = DeviceExternalMetadataSources(props)
      } finally {
        internals.H = original
      }
      if (pending !== undefined) {
        cleanup?.()
        cleanup = pending()
      }
      return tree
    },
    dispose() {
      cleanup?.()
    },
  }
}

test('each configured Intune source is selectable and shows its own import and sync state', async (t) => {
  const { requests, view } = sourceFixture(t)
  const first = view.render()
  const chooser = renderToStaticMarkup(first)
  assert.match(chooser, /Intune source/u)
  for (const { id } of sources) assert.ok(chooser.includes(`value="${id}"`))

  sourceSelect(first).props.onChange({
    target: { value: providerConfigurationId },
  })
  view.render()
  assert.equal(requests[0].path, deviceRead(providerConfigurationId))
  requests[0].respond(reply(providerConfigurationId, null))
  await setImmediate()
  const firstResult = view.render()
  assert.equal(
    renderToStaticMarkup(firstResult).match(/<dd>Unknown<\/dd>/gu)?.length,
    4,
  )

  sourceSelect(firstResult).props.onChange({
    target: { value: secondSourceId },
  })
  view.render()
  assert.equal(requests[1].path, deviceRead(secondSourceId))
  requests[1].respond(reply(secondSourceId, snapshot, true))
  await setImmediate()
  const second = renderToStaticMarkup(view.render())
  assert.match(second, /<dd>noncompliant<\/dd>/u)
  assert.match(second, /The last provider sync failed/u)
})

test('multiple Intune sources do not guess or show a late result from an earlier choice', async (t) => {
  const { requests, view } = sourceFixture(t)
  const select = (value) =>
    sourceSelect(view.render()).props.onChange({ target: { value } })
  assert.equal(sourceSelect(view.render()).props.value, '')
  assert.equal(requests.length, 0)
  select('not-an-advertised-source')
  view.render()
  assert.equal(requests.length, 0)

  select(providerConfigurationId)
  view.render()
  select(secondSourceId)
  view.render()
  assert.deepEqual(
    requests.map(({ path }) => path),
    [deviceRead(providerConfigurationId), deviceRead(secondSourceId)],
  )
  requests[1].respond(reply(secondSourceId, null, true))
  await setImmediate()
  requests[0].respond(reply(providerConfigurationId, snapshot))
  await setImmediate()
  const selected = renderToStaticMarkup(view.render())
  assert.match(selected, /The last provider sync failed/u)
  assert.doesNotMatch(selected, /<dd>noncompliant<\/dd>/u)
  assert.equal(selected.match(/<dd>Unknown<\/dd>/gu)?.length, 4)
})
