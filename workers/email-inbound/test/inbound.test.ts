import { env, runDurableObjectAlarm, runInDurableObject } from 'cloudflare:test'
import { describe, expect, it, vi } from 'vitest'

import worker, { type Env } from '../src/index'

const recipient = 'inbox@example.invalid'
const readToken = 'synthetic-test-read-token-32-characters'
const testEnv: Env = { ...(env as Env), INBOUND_READ_TOKEN: readToken }

describe('inbound email worker', () => {
  it('buffers raw once, parses it, and returns the authenticated correlation match', async () => {
    const correlation = crypto.randomUUID()
    let rejected = false
    const raw = new TextEncoder().encode(
      [
        'From: Header Sender <spoofed@example.invalid>',
        `To: ${recipient}`,
        'Message-ID: <message@example.invalid>',
        'In-Reply-To: <prior@example.invalid>',
        'References: <earlier@example.invalid> <prior@example.invalid>',
        `X-BrewMDM-Correlation: ${correlation}`,
        'Subject: transport proof',
        'Content-Type: multipart/alternative; boundary=boundary',
        '',
        '--boundary',
        'Content-Type: text/plain; charset=utf-8',
        '',
        'plain proof body',
        '--boundary',
        'Content-Type: text/html; charset=utf-8',
        '',
        '<p>html proof body</p>',
        '--boundary--',
      ].join('\r\n'),
    )
    await worker.email(
      {
        raw: streamFor(raw),
        from: 'envelope@example.net',
        to: recipient,
        setReject: () => {
          rejected = true
        },
      },
      testEnv,
    )

    expect(rejected).toBe(false)
    const response = await worker.fetch(
      new Request(
        `https://worker.example/messages?recipient=${encodeURIComponent(recipient)}&correlation=${encodeURIComponent(correlation)}`,
        { headers: { authorization: `Bearer ${readToken}` } },
      ),
      testEnv,
    )
    expect(response.status).toBe(200)
    const matched = await response.json<Record<string, unknown>>()
    expect(matched).toMatchObject({
      messageId: '<message@example.invalid>',
      inReplyTo: '<prior@example.invalid>',
      references: '<earlier@example.invalid> <prior@example.invalid>',
      subject: 'transport proof',
      envelopeFrom: 'envelope@example.net',
      envelopeTo: recipient,
      correlation,
      text: expect.stringContaining('plain proof body'),
      html: expect.stringContaining('<p>html proof body</p>'),
    })
  })

  it('does not expose inbox messages without the bearer token', async () => {
    const response = await worker.fetch(
      new Request(
        `https://worker.example/messages?recipient=${encodeURIComponent(recipient)}&correlation=unknown`,
      ),
      testEnv,
    )
    expect(response.status).toBe(401)
  })

  it('refuses the read endpoint when the read token is unset', async () => {
    const request = new Request('https://worker.example/messages', {
      headers: { authorization: `Bearer ${readToken}` },
    })
    const readHeader = vi.spyOn(request.headers, 'get')
    const response = await worker.fetch(request, {
      ...testEnv,
      INBOUND_READ_TOKEN: undefined,
    })
    expect(response.status).toBe(401)
    expect(readHeader).not.toHaveBeenCalled()
  })

  it('a subject without the header gives no correlation', async () => {
    const subject = crypto.randomUUID()
    expect(await deliver({ subject })).toEqual([])
    expect((await readMatch(subject)).status).toBe(404)
    const correlations = await runInDurableObject(
      inbox(),
      (_instance, { storage }) =>
        storage.sql
          .exec<{ correlation: string | null }>(
            'SELECT correlation FROM received_messages WHERE subject = ?',
            subject,
          )
          .toArray(),
    )
    expect(correlations).toEqual([{ correlation: null }])
  })

  it('a second message with the same correlation replaces the first', async () => {
    const correlation = crypto.randomUUID()
    expect(await deliver({ correlation, subject: 'first delivery' })).toEqual(
      [],
    )
    expect(await deliver({ correlation, subject: 'second delivery' })).toEqual(
      [],
    )

    const response = await readMatch(correlation)
    expect(response.status).toBe(200)
    expect(await response.json()).toMatchObject({
      correlation,
      subject: 'second delivery',
    })
  })

  it('retains the newest received timestamp when deliveries reach storage out of order', async () => {
    const to = 'out-of-order@example.invalid'
    const correlation = crypto.randomUUID()
    const now = Date.now()
    const newer = new Date(now - 60_000).toISOString()
    const older = new Date(now - 120_000).toISOString()

    expect(
      (await storeDelivery(to, correlation, newer, 'newer delivery')).status,
    ).toBe(204)
    expect(
      (await storeDelivery(to, correlation, older, 'older delivery')).status,
    ).toBe(204)
    const response = await readMatch(correlation, to)
    expect(response.status).toBe(200)
    expect(await response.json()).toMatchObject({
      correlation,
      receivedAt: newer,
      subject: 'newer delivery',
    })
  })

  it('keeps the last delivery to reach storage when received timestamps tie', async () => {
    const to = 'timestamp-tie@example.invalid'
    const correlation = crypto.randomUUID()
    const receivedAt = new Date().toISOString()

    expect(
      (await storeDelivery(to, correlation, receivedAt, 'first at storage'))
        .status,
    ).toBe(204)
    expect(
      (await storeDelivery(to, correlation, receivedAt, 'last at storage'))
        .status,
    ).toBe(204)
    const response = await readMatch(correlation, to)
    expect(response.status).toBe(200)
    expect(await response.json()).toMatchObject({
      correlation,
      receivedAt,
      subject: 'last at storage',
    })
  })

  it('does not return expired legacy mail from an inbox with no alarm', async () => {
    const to = 'legacy-retention@example.invalid'
    const stub = inbox(to)
    const correlation = crypto.randomUUID()
    // Initialise the inbox, then seed a row as it would exist before alarms were added.
    expect((await readMatch(correlation, to)).status).toBe(404)
    await runInDurableObject(stub, async (_instance, { storage }) => {
      expect(await storage.getAlarm()).toBeNull()
      storage.sql.exec(
        `INSERT INTO received_messages (id, received_at, subject, envelope_from, envelope_to, correlation)
         VALUES (?, ?, ?, ?, ?, ?)`,
        crypto.randomUUID(),
        new Date(Date.now() - 2 * 60 * 60 * 1000).toISOString(),
        'legacy synthetic mail',
        'envelope@example.invalid',
        to,
        correlation,
      )
    })

    expect((await readMatch(correlation, to)).status).toBe(404)
    await runInDurableObject(stub, async (_instance, { storage }) => {
      expect(await storage.getAlarm()).toBeNull()
      expect(
        storage.sql.exec('SELECT correlation FROM received_messages').toArray(),
      ).toEqual([{ correlation }])
    })
  })

  it('hides expired mail before the alarm and removes it when the alarm runs', async () => {
    const expired = crypto.randomUUID()
    const fresh = crypto.randomUUID()
    const to = 'retention@example.invalid'
    const stub = inbox(to)
    const age = (correlation: string) =>
      runInDurableObject(stub, (_instance, { storage }) => {
        storage.sql.exec(
          'UPDATE received_messages SET received_at = ? WHERE correlation = ?',
          new Date(Date.now() - 2 * 60 * 60 * 1000).toISOString(),
          correlation,
        )
      })
    expect(await deliver({ correlation: expired, to })).toEqual([])
    expect(await deliver({ correlation: fresh, to })).toEqual([])
    await age(expired)

    const storedCorrelations = () =>
      runInDurableObject(stub, (_instance, { storage }) =>
        storage.sql.exec('SELECT correlation FROM received_messages').toArray(),
      )
    expect((await readMatch(expired, to)).status).toBe(404)
    expect(await storedCorrelations()).toContainEqual({ correlation: expired })
    expect((await readMatch(fresh, to)).status).toBe(200)

    expect(await runDurableObjectAlarm(stub)).toBe(true)
    expect((await readMatch(expired, to)).status).toBe(404)
    expect(await storedCorrelations()).toEqual([{ correlation: fresh }])
    expect((await readMatch(fresh, to)).status).toBe(200)

    await age(fresh)
    expect(await runDurableObjectAlarm(stub)).toBe(true)
    expect((await readMatch(fresh, to)).status).toBe(404)
    expect(await storedCorrelations()).toEqual([])
    expect(await runDurableObjectAlarm(stub)).toBe(false)
  })

  it.each(['text/plain', 'text/html'])(
    'an oversized %s body is rejected without logging message content',
    async (contentType) => {
      const log = vi.spyOn(console, 'error').mockImplementation(() => undefined)
      try {
        const correlation = crypto.randomUUID()
        expect(
          await deliver({
            correlation,
            subject: 'synthetic oversize subject',
            body: 'synthetic oversize body '.repeat(12_000),
            contentType,
          }),
        ).toHaveLength(1)
        expect(log.mock.calls).toEqual([
          [JSON.stringify({ event: 'inbound_reject', cause: 'oversize' })],
        ])
        expect((await readMatch(correlation)).status).toBe(404)
      } finally {
        log.mockRestore()
      }
    },
  )
})

function inbox(to = recipient) {
  return testEnv.INBOUND_RECIPIENTS.get(
    testEnv.INBOUND_RECIPIENTS.idFromName(to),
  )
}

function readMatch(correlation: string, to = recipient) {
  const query = new URLSearchParams({ recipient: to, correlation })
  return worker.fetch(
    new Request(`https://worker.example/messages?${query}`, {
      headers: { authorization: `Bearer ${readToken}` },
    }),
    testEnv,
  )
}

function storeDelivery(
  to: string,
  correlation: string,
  receivedAt: string,
  subject: string,
) {
  return inbox(to).fetch('https://inbox/store', {
    method: 'POST',
    body: JSON.stringify({
      id: crypto.randomUUID(),
      receivedAt,
      subject,
      correlation,
      envelopeFrom: 'envelope@example.invalid',
      envelopeTo: to,
      messageId: null,
      inReplyTo: null,
      references: null,
      text: null,
      html: null,
    }),
  })
}

async function deliver({
  correlation,
  subject = 'synthetic subject',
  body = 'synthetic body',
  contentType = 'text/plain',
  to = recipient,
}: {
  correlation?: string
  subject?: string
  body?: string
  contentType?: string
  to?: string
}) {
  const headers = [
    `To: ${to}`,
    `Subject: ${subject}`,
    `Content-Type: ${contentType}; charset=utf-8`,
  ]
  if (correlation !== undefined) {
    headers.push(`X-BrewMDM-Correlation: ${correlation}`)
  }
  const rejected: string[] = []
  await worker.email(
    {
      raw: streamFor(
        new TextEncoder().encode([...headers, '', body].join('\r\n')),
      ),
      from: 'envelope@example.invalid',
      to,
      setReject: (reason) => rejected.push(reason),
    },
    testEnv,
  )
  return rejected
}

function streamFor(bytes: Uint8Array): ReadableStream<Uint8Array> {
  return new ReadableStream({
    start(controller) {
      controller.enqueue(bytes)
      controller.close()
    },
  })
}
