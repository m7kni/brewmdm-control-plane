import PostalMime from 'postal-mime'
import { DurableObject } from 'cloudflare:workers'
import {
  InboxSweep,
  registerInbox,
  scheduledSweep,
  type InboxPage,
  type SweepWindow,
} from './sweep'
import {
  durableObjectPeer,
  Tracer,
  type ActiveSpan,
  type TelemetryEnv,
} from './telemetry'

export { InboxSweep }

export interface Env extends TelemetryEnv {
  INBOUND_RECIPIENTS: DurableObjectNamespace<RecipientInbox>
  INBOUND_READ_TOKEN: string | undefined
  INBOUND_SWEEP: DurableObjectNamespace<InboxSweep>
  INBOUND_SWEEP_ENABLED?: string
  INBOUND_SWEEP_LEGACY_RECIPIENTS?: string
}

type StoredMessage = {
  id: string
  receivedAt: string
  messageId: string | null
  inReplyTo: string | null
  references: string | null
  subject: string
  envelopeFrom: string
  envelopeTo: string
  correlation: string | null
  text: string | null
  html: string | null
}

type StoredMessageRow = Omit<StoredMessage, 'references'> & {
  referencesValue: string | null
}

type InboundMessage = {
  raw: ReadableStream<Uint8Array>
  from: string
  to: string
  setReject(reason: string): void
}

const inboxPath = '/messages'
const retentionMilliseconds = 60 * 60 * 1000
const maximumBodyCharacters = 262_144
const sweepRowsPerPage = 128

export default {
  async email(
    message: InboundMessage,
    env: Env,
    ctx?: ExecutionContext,
  ): Promise<void> {
    const tracer = new Tracer(env)
    try {
      await tracer.span(
        'email receive',
        {
          kind: 'server',
          attributes: {
            'messaging.system': 'cloudflare-email-routing',
            'messaging.operation.type': 'receive',
          },
        },
        (span) => receiveEmail(message, env, tracer, span),
      )
    } finally {
      tracer.flush(ctx)
    }
  },

  async scheduled(
    controller: ScheduledController,
    env: Env,
    ctx?: ExecutionContext,
  ): Promise<void> {
    const tracer = new Tracer(env)
    try {
      await tracer.span(
        'scheduled sweep',
        {
          kind: 'server',
          attributes: { 'faas.trigger': 'timer', 'faas.cron': controller.cron },
        },
        async (span) => {
          // The alarm's own cutoff, from the earlier of the scheduled and current times.
          await scheduledSweep(
            env,
            retentionCutoff(Math.min(controller.scheduledTime, Date.now())),
            { tracer, parent: span.context },
          )
        },
      )
    } finally {
      tracer.flush(ctx)
    }
  },

  async fetch(
    request: Request,
    env: Env,
    ctx?: ExecutionContext,
  ): Promise<Response> {
    const tracer = new Tracer(env)
    const url = new URL(request.url)
    // Only the one known route is exported. Any other pathname is caller-controlled text that this
    // Worker rejects with a 404, so it must not reach the trace backend (privacy and cardinality).
    const route = url.pathname === inboxPath ? inboxPath : undefined
    const method = traceHTTPMethod(request.method)
    try {
      return await tracer.span(
        `${method === '_OTHER' ? 'HTTP' : method} ${route ?? 'unmatched'}`,
        {
          kind: 'server',
          // Public callers are not trace participants and the bearer check must run before any header read.
          attributes: {
            'http.request.method': method,
            ...(route ? { 'url.path': route, 'http.route': route } : {}),
          },
        },
        async (span) => {
          const result = await handleFetch(request, url, env, tracer, span)
          span.setAttribute('http.response.status_code', result.status)
          if (result.status >= 500) {
            span.setError()
          }
          return result
        },
      )
    } finally {
      tracer.flush(ctx)
    }
  },
}

function traceHTTPMethod(method: string): string {
  switch (method) {
    case 'GET':
    case 'HEAD':
    case 'POST':
    case 'PUT':
    case 'DELETE':
    case 'OPTIONS':
    case 'PATCH':
    case 'CONNECT':
    case 'TRACE':
      return method
    default:
      return '_OTHER'
  }
}

async function receiveEmail(
  message: InboundMessage,
  env: Env,
  tracer: Tracer,
  span: ActiveSpan,
): Promise<void> {
  let cause: 'parse' | 'oversize' | 'storage' = 'parse'
  try {
    // The inbound stream is single-use. Keep this as the only read of message.raw.
    const raw = await new Response(message.raw).arrayBuffer()
    const parsed = await PostalMime.parse(raw)
    if (
      (parsed.text?.length ?? 0) > maximumBodyCharacters ||
      (parsed.html?.length ?? 0) > maximumBodyCharacters
    ) {
      cause = 'oversize'
      throw new Error('Inbound email body exceeds the size limit')
    }
    const recipient = canonicalRecipient(message.to)
    const stored: StoredMessage = {
      id: crypto.randomUUID(),
      receivedAt: new Date().toISOString(),
      messageId: nullable(parsed.messageId),
      inReplyTo: nullable(parsed.inReplyTo),
      references: nullable(parsed.references),
      subject: parsed.subject ?? '',
      envelopeFrom: message.from,
      envelopeTo: message.to,
      correlation: correlationFrom(parsed.headers),
      text: nullable(parsed.text),
      html: nullable(parsed.html),
    }
    cause = 'storage'
    const inboxId = env.INBOUND_RECIPIENTS.idFromName(recipient)
    // Register before storing, so the scheduled sweep can reach every inbox that holds a row.
    await tracer.span(
      'InboxSweep.register',
      {
        kind: 'client',
        parent: span.context,
        attributes: durableObjectPeer('InboxSweep', 'register'),
      },
      () => registerInbox(env, inboxId),
    )
    const stub = env.INBOUND_RECIPIENTS.get(inboxId)
    const response = await tracer.span(
      'RecipientInbox store',
      {
        kind: 'client',
        parent: span.context,
        attributes: {
          ...durableObjectPeer('RecipientInbox', 'fetch'),
          'http.request.method': 'POST',
        },
      },
      async (client) => {
        const reply = await stub.fetch('https://inbox/store', {
          method: 'POST',
          headers: { traceparent: client.traceparent },
          body: JSON.stringify(stored),
        })
        client.setAttribute('http.response.status_code', reply.status)
        return reply
      },
    )
    if (!response.ok) {
      throw new Error('inbound inbox storage failed')
    }
  } catch {
    console.error(JSON.stringify({ event: 'inbound_reject', cause }))
    span.setError(`inbound_reject:${cause}`)
    span.setAttribute('brewmdm.reject.cause', cause)
    message.setReject('Unable to process inbound email')
  }
}

async function handleFetch(
  request: Request,
  url: URL,
  env: Env,
  tracer: Tracer,
  span: ActiveSpan,
): Promise<Response> {
  if (url.pathname !== inboxPath) {
    return new Response('Not found', { status: 404 })
  }
  if (!authenticated(request, env.INBOUND_READ_TOKEN)) {
    return new Response('Unauthorized', { status: 401 })
  }
  const recipient = url.searchParams.get('recipient')
  const correlation = url.searchParams.get('correlation')
  if (
    recipient === null ||
    correlation === null ||
    recipient === '' ||
    correlation === ''
  ) {
    return new Response('recipient and correlation are required', {
      status: 400,
    })
  }
  const stub = env.INBOUND_RECIPIENTS.get(
    env.INBOUND_RECIPIENTS.idFromName(canonicalRecipient(recipient)),
  )
  return tracer.span(
    'RecipientInbox read',
    {
      kind: 'client',
      parent: span.context,
      attributes: {
        ...durableObjectPeer('RecipientInbox', 'fetch'),
        'http.request.method': 'GET',
      },
    },
    async (client) => {
      const reply = await stub.fetch(
        `https://inbox/messages?correlation=${encodeURIComponent(correlation)}`,
        {
          headers: { traceparent: client.traceparent },
        },
      )
      client.setAttribute('http.response.status_code', reply.status)
      return reply
    },
  )
}

export class RecipientInbox extends DurableObject<Env> {
  private readonly ready: Promise<void>

  constructor(state: DurableObjectState, env: Env) {
    super(state, env)
    this.ready = this.ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS received_messages (
          id TEXT PRIMARY KEY,
          received_at TEXT NOT NULL,
          message_id TEXT,
          in_reply_to TEXT,
          references_header TEXT,
          subject TEXT NOT NULL,
          envelope_from TEXT NOT NULL,
          envelope_to TEXT NOT NULL,
          correlation TEXT UNIQUE,
          text_body TEXT,
          html_body TEXT
        )
      `)
    })
  }

  async fetch(request: Request): Promise<Response> {
    await this.ready
    const tracer = new Tracer(this.env)
    const url = new URL(request.url)
    try {
      return await tracer.span(
        `RecipientInbox ${request.method} ${url.pathname === '/store' ? 'store' : 'read'}`,
        {
          kind: 'server',
          parent: request.headers.get('traceparent'),
          attributes: {
            'http.request.method': request.method,
            'url.path': url.pathname,
            'db.system': 'cloudflare-durable-object-sqlite',
          },
        },
        async (span) => {
          const result = await this.route(request, url)
          span.setAttribute('http.response.status_code', result.status)
          if (result.status >= 500) {
            span.setError()
          }
          return result
        },
      )
    } finally {
      tracer.flush(this.ctx)
    }
  }

  private async route(request: Request, url: URL): Promise<Response> {
    if (url.pathname === '/store' && request.method === 'POST') {
      return this.store(request)
    }
    if (url.pathname === inboxPath && request.method === 'GET') {
      return this.read(url.searchParams.get('correlation'))
    }
    return new Response('Not found', { status: 404 })
  }

  async alarm(): Promise<void> {
    await this.ready
    const tracer = new Tracer(this.env)
    try {
      await tracer.span(
        'RecipientInbox alarm',
        {
          kind: 'server',
          attributes: {
            'faas.trigger': 'timer',
            'db.system': 'cloudflare-durable-object-sqlite',
          },
        },
        () => this.expire(),
      )
    } finally {
      tracer.flush(this.ctx)
    }
  }

  private async expire(): Promise<void> {
    this.ctx.storage.sql.exec(
      'DELETE FROM received_messages WHERE received_at <= ?',
      retentionCutoff(),
    )
    const oldest = this.oldestReceivedAt()
    if (oldest !== undefined) {
      await this.ctx.storage.setAlarm(
        Date.parse(oldest) + retentionMilliseconds,
      )
    }
  }

  // Binding-only RPC from the sweep coordinator. False means retry with the same window.
  async sweepExpired(
    cutoff: string,
    window: SweepWindow | null,
    traceparent?: string,
  ): Promise<InboxPage | false> {
    const tracer = new Tracer(this.env)
    try {
      return await tracer.span(
        'RecipientInbox sweepExpired',
        {
          kind: 'server',
          parent: traceparent,
          attributes: {
            'rpc.system': 'cloudflare-durable-object',
            'rpc.method': 'sweepExpired',
            'db.system': 'cloudflare-durable-object-sqlite',
          },
        },
        async (span) => {
          const page = await this.sweepPage(cutoff, window)
          span.setAttribute(
            'brewmdm.sweep.state',
            page === false ? 'retry' : page.state,
          )
          if (page === false) {
            span.setError('retry')
          }
          return page
        },
      )
    } finally {
      tracer.flush(this.ctx)
    }
  }

  private async sweepPage(
    cutoff: string,
    window: SweepWindow | null,
  ): Promise<InboxPage | false> {
    try {
      await this.ready
      if (
        !validCutoff(cutoff) ||
        cutoff > retentionCutoff() ||
        !validWindow(window)
      ) {
        return false
      }
      // A pending alarm owns this inbox's expiry. Leave its rows and its alarm alone.
      if ((await this.ctx.storage.getAlarm()) !== null) {
        return { state: 'active' }
      }
      return this.deleteExpiredPage(cutoff, window)
    } catch {
      // Do not let the runtime log exceptions from this RPC boundary.
      return false
    }
  }

  // One transaction: the page's deletion commits whole or not at all.
  private deleteExpiredPage(
    cutoff: string,
    window: SweepWindow | null,
  ): InboxPage {
    const storage = this.ctx.storage
    return storage.transactionSync((): InboxPage => {
      const sql = storage.sql
      const after = window?.after ?? 0
      const through =
        window?.through ??
        sql
          .exec<{ high: number }>(
            'SELECT COALESCE(MAX(rowid), 0) AS high FROM received_messages',
          )
          .one().high
      const page = sql
        .exec<{ rowid: number }>(
          'SELECT rowid FROM received_messages WHERE rowid > ? AND rowid <= ? ORDER BY rowid LIMIT ?',
          after,
          through,
          sweepRowsPerPage,
        )
        .toArray()
      const last = page.at(-1)?.rowid
      let deleted = 0
      if (last !== undefined) {
        deleted = sql.exec(
          'DELETE FROM received_messages WHERE rowid > ? AND rowid <= ? AND received_at <= ?',
          after,
          last,
          cutoff,
        ).rowsWritten
        if (page.length === sweepRowsPerPage && last !== through) {
          return { state: 'more', window: { after: last, through }, deleted }
        }
      }
      const empty =
        sql.exec('SELECT 1 FROM received_messages LIMIT 1').toArray().length ===
        0
      return { state: 'done', empty, deleted }
    })
  }

  private oldestReceivedAt(): string | undefined {
    return this.ctx.storage.sql
      .exec<{ received_at: string }>(
        'SELECT received_at FROM received_messages ORDER BY received_at LIMIT 1',
      )
      .toArray()[0]?.received_at
  }

  private async store(request: Request): Promise<Response> {
    const message = await request.json<StoredMessage>()
    if (!validStoredMessage(message)) {
      return new Response('Invalid message', { status: 400 })
    }
    const storage = this.ctx.storage
    try {
      if ((await storage.getAlarm()) === null) {
        const oldest = this.oldestReceivedAt()
        const receivedAt = Date.parse(message.receivedAt)
        const firstExpiry =
          Math.min(receivedAt, Date.parse(oldest ?? message.receivedAt)) +
          retentionMilliseconds
        await storage.setAlarm(firstExpiry)
      }
      storage.transactionSync(() => {
        if (message.correlation !== null) {
          // The Worker writes ISO UTC timestamps. On a tie the last arrival at storage wins.
          const newer = storage.sql
            .exec(
              'SELECT 1 FROM received_messages WHERE correlation = ? AND received_at > ?',
              message.correlation,
              message.receivedAt,
            )
            .toArray()
          if (newer.length !== 0) {
            return
          }
          storage.sql.exec(
            'DELETE FROM received_messages WHERE correlation = ?',
            message.correlation,
          )
        }
        storage.sql.exec(
          `INSERT INTO received_messages (
            id, received_at, message_id, in_reply_to, references_header, subject,
            envelope_from, envelope_to, correlation, text_body, html_body
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          message.id,
          message.receivedAt,
          message.messageId,
          message.inReplyTo,
          message.references,
          message.subject,
          message.envelopeFrom,
          message.envelopeTo,
          message.correlation,
          message.text,
          message.html,
        )
      })
    } catch {
      return new Response('Message storage conflict', { status: 409 })
    }
    return new Response(null, { status: 204 })
  }

  private read(correlation: string | null): Response {
    if (correlation === null || correlation === '') {
      return new Response('correlation is required', { status: 400 })
    }
    const row = this.ctx.storage.sql
      .exec<StoredMessageRow>(
        `SELECT
          id, received_at AS receivedAt, message_id AS messageId, in_reply_to AS inReplyTo,
          references_header AS referencesValue, subject, envelope_from AS envelopeFrom,
          envelope_to AS envelopeTo, correlation, text_body AS text, html_body AS html
        FROM received_messages WHERE correlation = ? AND received_at > ? ORDER BY received_at DESC LIMIT 1`,
        correlation,
        retentionCutoff(),
      )
      .toArray()[0]
    if (row === undefined) {
      return new Response('Not found', { status: 404 })
    }
    const { referencesValue, ...message } = row
    return Response.json({ ...message, references: referencesValue })
  }
}

function retentionCutoff(now = Date.now()): string {
  return new Date(now - retentionMilliseconds).toISOString()
}

function validCutoff(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    !Number.isNaN(Date.parse(value)) &&
    new Date(value).toISOString() === value
  )
}

function validWindow(value: SweepWindow | null): boolean {
  return (
    value === null ||
    (Number.isSafeInteger(value.after) &&
      Number.isSafeInteger(value.through) &&
      value.after >= 0 &&
      value.after < value.through)
  )
}

export function canonicalRecipient(value: string): string {
  return value.trim().toLowerCase()
}

function correlationFrom(
  headers: { key: string; value: string }[],
): string | null {
  const header = headers.find(
    (candidate) => candidate.key.toLowerCase() === 'x-brewmdm-correlation',
  )
  return nullable(header?.value)
}

function nullable(value: string | undefined): string | null {
  return value === undefined || value === '' ? null : value
}

function authenticated(
  request: Request,
  expected: string | undefined,
): boolean {
  if (typeof expected !== 'string' || expected.length < 32) {
    return false
  }
  const supplied = request.headers.get('authorization')
  return supplied !== null && constantTimeEqual(supplied, `Bearer ${expected}`)
}

function constantTimeEqual(left: string, right: string): boolean {
  const leftBytes = new TextEncoder().encode(left)
  const rightBytes = new TextEncoder().encode(right)
  let difference = leftBytes.length ^ rightBytes.length
  const longest = Math.max(leftBytes.length, rightBytes.length)
  for (let index = 0; index < longest; index += 1) {
    difference |= (leftBytes[index] ?? 0) ^ (rightBytes[index] ?? 0)
  }
  return difference === 0
}

function validStoredMessage(value: StoredMessage): boolean {
  return (
    typeof value.id === 'string' &&
    typeof value.receivedAt === 'string' &&
    typeof value.subject === 'string' &&
    typeof value.envelopeFrom === 'string' &&
    typeof value.envelopeTo === 'string' &&
    (value.correlation === null || typeof value.correlation === 'string') &&
    (value.messageId === null || typeof value.messageId === 'string') &&
    (value.inReplyTo === null || typeof value.inReplyTo === 'string') &&
    (value.references === null || typeof value.references === 'string') &&
    (value.text === null || typeof value.text === 'string') &&
    (value.html === null || typeof value.html === 'string')
  )
}
