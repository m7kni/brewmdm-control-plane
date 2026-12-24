import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const api = await server.ssrLoadModule(
  '/src/features/fleet/device-attachments-api.ts',
)
const panel = await server.ssrLoadModule(
  '/src/features/fleet/device-attachments-panel.tsx',
)
const { renderToStaticMarkup } = await import('react-dom/server')
const { createElement } = await import('react')
test.after(async () => server.close())

const deviceId = '11111111-1111-4111-8111-111111111111'
const attachmentId = '22222222-2222-4222-8222-222222222222'
const attachment = {
  id: attachmentId,
  deviceId,
  fileName: 'invoice.pdf',
  mediaType: 'application/pdf',
  byteSize: 2048,
  sha256: 'a'.repeat(64),
  uploadedByUserId: deviceId,
  uploadedAt: '2026-12-01T00:00:00Z',
}

test('attachment client enforces CSRF headers, FormData upload and download/delete', async () => {
  const requests = []
  const client = api.createDeviceAttachmentsClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-attach',
    fetch: async (url, init) => {
      requests.push({ url, init })
      if (url.endsWith('/attachments') && init.method === 'GET') {
        return new Response(
          JSON.stringify({
            deviceId,
            items: [attachment],
            maximumAttachmentBytes: 10 * 1024 * 1024,
            maximumAttachmentsPerDevice: 50,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }
      if (url.endsWith('/attachments') && init.method === 'POST') {
        return new Response(JSON.stringify(attachment), {
          status: 201,
          headers: { 'Content-Type': 'application/json' },
        })
      }
      if (url.endsWith('/content') && init.method === 'GET') {
        return new Response(new Uint8Array([1, 2, 3]), { status: 200 })
      }
      if (
        url.endsWith(`/attachments/${attachmentId}`) &&
        init.method === 'DELETE'
      ) {
        return new Response(null, { status: 204 })
      }
      return new Response(null, { status: 404 })
    },
  })

  const listed = await client.list(deviceId)
  assert.equal(listed.items.length, 1)
  assert.equal(listed.maximumAttachmentBytes, 10 * 1024 * 1024)
  assert.equal(listed.maximumAttachmentsPerDevice, 50)

  const file = new File(['%PDF'], 'invoice.pdf', { type: 'application/pdf' })
  const uploaded = await client.upload(deviceId, file)
  assert.equal(uploaded.id, attachmentId)

  const uploadReq = requests[1]
  assert.equal(uploadReq.init.method, 'POST')
  assert.equal(uploadReq.init.headers.get('X-CSRF-Token'), 'csrf-attach')
  assert.equal(uploadReq.init.headers.get('Content-Type'), null)
  assert.ok(uploadReq.init.body instanceof FormData)
  assert.equal(uploadReq.init.body.get('file')?.name, 'invoice.pdf')

  const blob = await client.download(deviceId, attachmentId)
  assert.equal(blob.size, 3)
  assert.equal(requests[2].init.headers.get('X-CSRF-Token'), 'csrf-attach')

  await client.remove(deviceId, attachmentId)
  assert.equal(requests[3].init.method, 'DELETE')
  assert.equal(requests[3].init.headers.get('X-CSRF-Token'), 'csrf-attach')
})

test('attachment client refuses missing CSRF cookie', async () => {
  const client = api.createDeviceAttachmentsClient({
    cookies: () => '',
    fetch: async () => {
      throw new Error('fetch should not be called without CSRF cookie')
    },
  })
  await assert.rejects(
    () => client.list(deviceId),
    (error) => {
      assert.equal(error.cause.kind, 'http-status')
      assert.equal(error.cause.status, 401)
      return true
    },
  )
})

test('attachment panel formats byte sizes and renders heading', () => {
  assert.equal(panel.formatAttachmentBytes(512), '512 B')
  assert.equal(panel.formatAttachmentBytes(2048), '2.0 KiB')
  assert.equal(panel.formatAttachmentBytes(10 * 1024 * 1024), '10 MiB')
  const html = renderToStaticMarkup(
    createElement(panel.DeviceAttachmentsPanel, {
      deviceId,
      canManage: true,
      client: api.createDeviceAttachmentsClient({ cookies: () => '' }),
    }),
  )
  assert.match(html, /Attachments/)
})
