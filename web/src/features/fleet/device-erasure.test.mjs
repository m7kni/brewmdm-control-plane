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
const { DeviceRecordActions } = await server.ssrLoadModule(
  '/src/features/fleet/DeviceDetailPage.tsx',
)
const {
  canEraseDeviceData,
  DeviceErasedConfirmation,
  DeviceErasureConfirmationDialog,
  DeviceErasureControl,
  deviceErasureUnavailableReason,
} = await server.ssrLoadModule('/src/features/fleet/device-erasure-control.tsx')
const { deviceErasureFailureMessage, eraseDeviceData } =
  await server.ssrLoadModule('/src/features/fleet/device-erasure-api.ts')
const { createStepUpFetch } = await server.ssrLoadModule('/src/lib/step-up.ts')
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)
test.after(() => server.close())

const deviceId = '33333333-3333-4333-8333-333333333333'
const ownerUserId = '22222222-2222-4222-8222-222222222222'
const deviceName = 'Synthetic Retired Mac'
const retiredAt = '2026-12-10T10:00:00Z'
const erasedAt = '2026-12-13T11:30:00Z'
const csrfCookie = () => '__Host-brewmdm-csrf=synthetic-csrf-token'

const unexpected = () => {
  throw new Error('Rendering must not invoke mutations or reads')
}

const inactiveButtonAttribute =
  /\s(?:disabled=""|aria-disabled="true"|data-disabled="")/u

function buttonTag(markup, label) {
  const escaped = label.replaceAll(/[.*+?^${}()|[\]\\]/gu, '\\$&')
  const match = markup.match(
    new RegExp(`<button[^>]*>${escaped}</button>`, 'u'),
  )
  assert.ok(match, `expected button "${label}" in markup`)
  return match[0]
}

test('retired device detail header enables Erase retired device data for Owners and built-in Admins and excludes custom roles', () => {
  const retiredDevice = {
    id: deviceId,
    name: deviceName,
    platform: 'macos',
    authorityStatus: 'revoked',
    retiredAt,
  }
  const ownerMarkup = renderToStaticMarkup(
    createElement(DeviceRecordActions, {
      device: retiredDevice,
      role: 'owner',
      ownerAuthority: true,
      deviceDataErasureAuthority: true,
      hasCapability: () => true,
      refreshing: false,
      onRefresh: unexpected,
      onRevoked: unexpected,
      onErased: unexpected,
      client: { revokeDevice: unexpected },
      api: { getDeviceMDM: unexpected },
    }),
  )
  assert.doesNotMatch(
    buttonTag(ownerMarkup, 'Erase retired device data'),
    inactiveButtonAttribute,
  )
  assert.doesNotMatch(ownerMarkup, /Only a built-in Owner or Admin can erase/u)

  const adminMarkup = renderToStaticMarkup(
    createElement(DeviceRecordActions, {
      device: retiredDevice,
      role: 'admin',
      ownerAuthority: false,
      deviceDataErasureAuthority: true,
      hasCapability: () => true,
      refreshing: false,
      onRefresh: unexpected,
      onRevoked: unexpected,
      onErased: unexpected,
      client: { revokeDevice: unexpected },
      api: { getDeviceMDM: unexpected },
    }),
  )
  assert.doesNotMatch(
    buttonTag(adminMarkup, 'Erase retired device data'),
    inactiveButtonAttribute,
  )
  assert.doesNotMatch(adminMarkup, /Only a built-in Owner or Admin can erase/u)

  for (const role of ['custom', 'operator']) {
    const disallowedMarkup = renderToStaticMarkup(
      createElement(DeviceRecordActions, {
        device: retiredDevice,
        role,
        ownerAuthority: false,
        deviceDataErasureAuthority: false,
        hasCapability: () => true,
        refreshing: false,
        onRefresh: unexpected,
        onRevoked: unexpected,
        onErased: unexpected,
        client: { revokeDevice: unexpected },
        api: { getDeviceMDM: unexpected },
      }),
    )
    assert.match(
      buttonTag(disallowedMarkup, 'Erase retired device data'),
      /\sdisabled=""/u,
    )
    assert.match(
      disallowedMarkup,
      /Only a built-in Owner or Admin can erase retired device data\./u,
    )
  }
})

test('revoked unretired device exposes Erase device data to authorised sessions and active device refuses erasure', () => {
  const revokedOnlyMarkup = renderToStaticMarkup(
    createElement(DeviceRecordActions, {
      device: {
        id: deviceId,
        name: deviceName,
        platform: 'macos',
        authorityStatus: 'revoked',
        retiredAt: null,
      },
      role: 'admin',
      ownerAuthority: false,
      deviceDataErasureAuthority: true,
      hasCapability: () => true,
      refreshing: false,
      onRefresh: unexpected,
      onRevoked: unexpected,
      onErased: unexpected,
      client: { revokeDevice: unexpected },
      api: { getDeviceMDM: unexpected },
    }),
  )
  assert.doesNotMatch(
    buttonTag(revokedOnlyMarkup, 'Erase device data'),
    inactiveButtonAttribute,
  )

  const activeHeaderMarkup = renderToStaticMarkup(
    createElement(DeviceRecordActions, {
      device: {
        id: deviceId,
        name: deviceName,
        platform: 'macos',
        authorityStatus: 'active',
        retiredAt: null,
      },
      role: 'owner',
      ownerAuthority: true,
      deviceDataErasureAuthority: true,
      hasCapability: () => true,
      refreshing: false,
      onRefresh: unexpected,
      onRevoked: unexpected,
      onErased: unexpected,
      client: { revokeDevice: unexpected },
      api: { getDeviceMDM: unexpected },
    }),
  )
  assert.doesNotMatch(activeHeaderMarkup, /Erase (?:retired )?device data/u)

  assert.equal(
    canEraseDeviceData({
      authorityStatus: 'active',
      deviceDataErasureAuthority: true,
    }),
    false,
  )
  assert.equal(
    canEraseDeviceData({
      authorityStatus: 'revoked',
      deviceDataErasureAuthority: false,
    }),
    false,
  )
  assert.equal(
    canEraseDeviceData({
      authorityStatus: 'revoked',
      deviceDataErasureAuthority: true,
    }),
    true,
  )
  assert.equal(
    deviceErasureUnavailableReason({
      authorityStatus: 'active',
      deviceDataErasureAuthority: true,
    }),
    'Revoke or retire this device before erasing its collected data.',
  )
  const activeControlMarkup = renderToStaticMarkup(
    createElement(DeviceErasureControl, {
      deviceId,
      deviceName,
      authorityStatus: 'active',
      retiredAt: null,
      deviceDataErasureAuthority: true,
      eraseDevice: unexpected,
    }),
  )
  assert.match(
    buttonTag(activeControlMarkup, 'Erase device data'),
    /\sdisabled=""/u,
  )
  assert.match(
    activeControlMarkup,
    /Revoke or retire this device before erasing its collected data\./u,
  )
})

test('erasure confirmation dialog requires exact typed device name and refuses when ineligible', () => {
  const closedIneligible = renderToStaticMarkup(
    createElement(DeviceErasureConfirmationDialog, {
      open: true,
      deviceId,
      deviceName,
      eligible: false,
      busy: false,
      errorMessage: '',
      onCancel: unexpected,
      onConfirm: unexpected,
    }),
  )
  assert.equal(closedIneligible, '')

  const dialogMarkup = renderToStaticMarkup(
    createElement(DeviceErasureConfirmationDialog, {
      open: true,
      deviceId,
      deviceName,
      eligible: true,
      busy: false,
      errorMessage: 'Pre-authorised enrolment recovery is still open.',
      onCancel: unexpected,
      onConfirm: unexpected,
    }),
  )
  assert.match(dialogMarkup, /role="dialog"/u)
  assert.match(dialogMarkup, new RegExp(`Type ${deviceName} to confirm`, 'u'))
  assert.match(dialogMarkup, new RegExp(deviceId, 'u'))
  assert.match(dialogMarkup, /The value must match exactly\./u)
  assert.match(buttonTag(dialogMarkup, 'Erase device data'), /\sdisabled=""/u)
  assert.match(
    dialogMarkup,
    /Existing audit events, the erasure audit event and prior audit exports remain preserved\./u,
  )
  assert.match(
    dialogMarkup,
    /role="alert">Pre-authorised enrolment recovery is still open\.<\/p>/u,
  )
})

test('eraseDeviceData refuses invalid id, empty confirmation or missing CSRF before sending a request', async () => {
  let called = 0
  const spyFetch = async () => {
    called += 1
    return Response.json({ deviceId, erasedByUserId: ownerUserId, erasedAt })
  }
  await assert.rejects(
    eraseDeviceData('not-a-uuid', deviceName, {
      fetch: spyFetch,
      cookies: csrfCookie,
    }),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'http-status' &&
      error.cause.status === 400,
  )
  await assert.rejects(
    eraseDeviceData(deviceId, '', { fetch: spyFetch, cookies: csrfCookie }),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'http-status' &&
      error.cause.status === 400,
  )
  await assert.rejects(
    eraseDeviceData(deviceId, deviceName, {
      fetch: spyFetch,
      cookies: () => '',
    }),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'http-status' &&
      error.cause.status === 401,
  )
  assert.equal(called, 0)
})

test('eraseDeviceData replays once after in-place step-up and validates the closed receipt', async () => {
  const requests = []
  let prompts = 0
  const baseFetch = async (input, init) => {
    const request = input instanceof Request ? input : new Request(input, init)
    requests.push({
      method: request.method,
      pathname: new URL(request.url, 'https://console.example.test').pathname,
      csrf: request.headers.get('X-CSRF-Token'),
      contentType: request.headers.get('Content-Type'),
      idempotency: request.headers.get('Idempotency-Key'),
      authorization: request.headers.get('Authorization'),
      body: await request.clone().text(),
    })
    if (requests.length === 1) {
      return Response.json(
        {
          error: 'step-up-required',
          cause:
            "This action needs a recent confirmation with your organisation's identity provider.",
          retryable: false,
          requestId: 'req-step-up-1',
        },
        { status: 403 },
      )
    }
    return Response.json({ deviceId, erasedByUserId: ownerUserId, erasedAt })
  }
  const stepUpFetch = createStepUpFetch(
    baseFetch,
    async () => {
      prompts += 1
      return true
    },
    'https://console.example.test',
  )
  const receipt = await eraseDeviceData(deviceId, deviceName, {
    fetch: (input, init) =>
      stepUpFetch(new URL(String(input), 'https://console.example.test'), init),
    cookies: csrfCookie,
  })
  assert.equal(prompts, 1)
  assert.equal(requests.length, 2)
  assert.deepEqual(requests[0], requests[1])
  assert.equal(requests[0].method, 'POST')
  assert.equal(requests[0].pathname, `/api/v1/devices/${deviceId}/erase`)
  assert.equal(requests[0].csrf, 'synthetic-csrf-token')
  assert.equal(requests[0].contentType, 'application/json')
  assert.equal(requests[0].idempotency, null)
  assert.equal(requests[0].authorization, null)
  assert.deepEqual(JSON.parse(requests[0].body), {
    confirmDeviceName: deviceName,
  })
  assert.deepEqual(receipt, {
    deviceId,
    erasedByUserId: ownerUserId,
    erasedAt,
  })

  await assert.rejects(
    eraseDeviceData(deviceId, deviceName, {
      fetch: async () =>
        Response.json({
          deviceId,
          erasedByUserId: ownerUserId,
          erasedAt,
          extraField: true,
        }),
      cookies: csrfCookie,
    }),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
})

test('deviceErasureFailureMessage handles declined step-up and open recovery clearly', () => {
  const stepUpError = ConsoleAPIError.fromHTTPStatus(403, {
    code: 'step-up-required',
  })
  assert.match(
    deviceErasureFailureMessage(stepUpError),
    /confirm with your identity provider/iu,
  )

  const recoveryOpenError = ConsoleAPIError.fromHTTPStatus(409, {
    code: 'invalid-state',
    detail:
      'Pre-authorised enrolment recovery is still open for this device. Wait for maintenance to close recovery before erasing its data.',
  })
  assert.match(
    deviceErasureFailureMessage(recoveryOpenError),
    /Pre-authorised enrolment recovery is still open/u,
  )
})

test('an unconfirmed erasure directs the operator to check the device and audit log before retrying', async () => {
  const failures = [
    async () => new Response(null, { status: 504 }),
    async () => {
      throw new TypeError('Synthetic lost response')
    },
    async () => Response.json({ deviceId, erasedByUserId: ownerUserId }),
  ]
  for (const fetch of failures) {
    await assert.rejects(
      eraseDeviceData(deviceId, deviceName, { fetch, cookies: csrfCookie }),
      (error) => {
        const message = deviceErasureFailureMessage(error)
        assert.match(message, /could not confirm/iu)
        assert.match(
          message,
          /check the device record and audit log before trying again/iu,
        )
        assert.doesNotMatch(message, /not erased|nothing was changed/iu)
        return true
      },
    )
  }
})

test('post-erasure confirmation preserves audit notice and links back to retired devices', () => {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(DeviceErasedConfirmation, {
        deviceName,
        receipt: { deviceId, erasedByUserId: ownerUserId, erasedAt },
      }),
    ),
  )
  assert.match(markup, /Device data erased/u)
  assert.match(markup, new RegExp(deviceName, 'u'))
  assert.match(markup, new RegExp(deviceId, 'u'))
  assert.match(markup, /Audit history for this device and its erasure/u)
  assert.match(markup, /href="\/devices\?retired=true"/u)
})
