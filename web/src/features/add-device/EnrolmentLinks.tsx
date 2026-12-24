import { NativeSelect } from '@m7kni/ui'
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'

import { Button, PageHeader, Panel } from '../../components'
import { consoleHref } from '../../lib/console-links'
import {
  createEnrolmentLink,
  enrolmentInvitation,
  enrolmentLinkFailure,
  enrolmentLinkState,
  listEnrolmentLinks,
  revokeEnrolmentLink,
  type EnrolmentLink,
  type EnrolmentLinkPage,
} from './enrolment-links'

type List =
  | { readonly status: 'loading' }
  | { readonly status: 'failed'; readonly message: string }
  | { readonly status: 'ready'; readonly page: EnrolmentLinkPage }
  | {
      readonly status: 'stale'
      readonly page: EnrolmentLinkPage
      readonly message: string
    }

/** Issue, copy and withdraw links without exposing historic bearer values. */
export function EnrolmentLinks() {
  const [list, setList] = useState<List>({ status: 'loading' })
  const [cursor, setCursor] = useState<string | null>(null)
  const [created, setCreated] = useState<Awaited<
    ReturnType<typeof createEnrolmentLink>
  > | null>(null)
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')
  const [failed, setFailed] = useState(false)
  const serial = useRef(0)
  const mutation = useRef<{ body: string; key: string } | null>(null)
  const inFlight = useRef(false)

  const load = useCallback(async (after: string | null) => {
    const current = ++serial.current
    try {
      const page = await listEnrolmentLinks(after)
      if (serial.current !== current) return
      setList({ status: 'ready', page })
      setCursor(after)
    } catch (error) {
      if (serial.current !== current) return
      const message = enrolmentLinkFailure(error, 'load')
      setList((prior) =>
        'page' in prior
          ? { status: 'stale', page: prior.page, message }
          : { status: 'failed', message },
      )
    }
  }, [])

  const invalidateRequests = useCallback(() => {
    serial.current++
  }, [])
  useEffect(() => {
    let cancelled = false
    void Promise.resolve().then(() => {
      if (!cancelled) void load(null)
    })
    return () => {
      cancelled = true
      invalidateRequests()
    }
  }, [load, invalidateRequests])

  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (inFlight.current) return
    const form = new FormData(event.currentTarget)
    const expiry = new Date(String(form.get('expiresAt') ?? ''))
    if (!Number.isFinite(expiry.getTime()) || expiry.getTime() <= Date.now()) {
      setFailed(true)
      setNotice('Choose an expiry in the future.')
      return
    }
    const maxUses = String(form.get('maxUses') ?? '')
    const body = JSON.stringify({
      platform: form.get('platform'),
      expiresAt: expiry.toISOString(),
      ...(maxUses === '' ? {} : { maxUses: Number(maxUses) }),
      requireSignIn: form.has('requireSignIn'),
    })
    if (mutation.current?.body !== body)
      mutation.current = { body, key: crypto.randomUUID() }
    const { key } = mutation.current
    inFlight.current = true
    setBusy(true)
    setNotice('')
    try {
      const result = await createEnrolmentLink(body, key)
      mutation.current = null
      setCreated(result)
      setFailed(false)
      setNotice(
        result.url === null
          ? 'The earlier request created a link, but its address cannot be shown again. Revoke it before creating another.'
          : 'Enrolment link created.',
      )
      await load(null)
    } catch (error) {
      setFailed(true)
      setNotice(enrolmentLinkFailure(error, 'create'))
    } finally {
      setBusy(false)
      inFlight.current = false
    }
  }

  async function revoke(link: EnrolmentLink) {
    if (inFlight.current) return
    inFlight.current = true
    setBusy(true)
    setNotice('')
    try {
      await revokeEnrolmentLink(link)
      if (created?.link.id === link.id) setCreated(null)
      setFailed(false)
      setNotice('Link revoked. It cannot download more profiles.')
      await load(cursor)
    } catch (error) {
      setFailed(true)
      setNotice(enrolmentLinkFailure(error, 'revoke'))
    } finally {
      setBusy(false)
      inFlight.current = false
    }
  }

  async function copy(text: string, done = 'Link copied.') {
    try {
      await navigator.clipboard.writeText(text)
      setFailed(false)
      setNotice(done)
    } catch {
      setFailed(true)
      setNotice(
        'Could not copy the link. Select and copy the address from the field.',
      )
    }
  }

  const page = 'page' in list ? list.page : null
  return (
    <div className="console-page">
      <PageHeader
        title="Enrolment links"
        eyebrow={
          <Button variant="ghost" href={consoleHref('fleet')}>
            All devices
          </Button>
        }
        description="Create a link for someone to open in Safari on a Mac, iPhone or iPad. A link's limit counts profile downloads, not completed enrolments."
      />
      <Panel>
        <form
          className="flex flex-wrap items-end gap-4"
          onSubmit={(event) => void create(event)}
        >
          <label>
            Platform{' '}
            <NativeSelect name="platform" defaultValue="iOS">
              <option value="iOS">iPhone or iPad</option>
              <option value="macOS">Mac</option>
            </NativeSelect>
          </label>
          <label>
            Expiry <input required type="datetime-local" name="expiresAt" />
          </label>
          <label>
            Download limit (optional){' '}
            <input type="number" min="1" step="1" name="maxUses" />
          </label>
          <label>
            <input name="requireSignIn" type="checkbox" /> Require work account
            sign-in
          </label>
          <Button type="submit" disabled={busy}>
            Create enrolment link
          </Button>
        </form>
        <p>
          Links that require sign-in use the organisation's enrolment page and
          its directory rules.
        </p>
        {created?.url != null ? (
          <div className="flex flex-wrap items-end gap-3">
            <label>
              Shareable link (shown once){' '}
              <input
                readOnly
                value={created.url}
                onFocus={(event) => event.currentTarget.select()}
              />
            </label>
            <Button
              variant="secondary"
              onClick={() => {
                if (created.url !== null) void copy(created.url)
              }}
            >
              Copy link
            </Button>
            <Button
              variant="secondary"
              onClick={() => {
                if (created.url !== null)
                  void copy(
                    enrolmentInvitation(created.link, created.url).body,
                    'Message copied.',
                  )
              }}
            >
              Copy message
            </Button>
            <Button
              variant="secondary"
              href={enrolmentInvitation(created.link, created.url).mailto}
            >
              Email link
            </Button>
            <Button variant="ghost" onClick={() => setCreated(null)}>
              Hide link
            </Button>
          </div>
        ) : null}
        {created !== null ? (
          <Button
            variant="secondary"
            disabled={busy}
            onClick={() => void revoke(created.link)}
          >
            Revoke this link
          </Button>
        ) : null}
        <p role={failed ? 'alert' : 'status'}>{notice}</p>
      </Panel>
      <Panel>
        <div className="flex flex-wrap items-center gap-4">
          <Button
            variant="secondary"
            disabled={busy}
            onClick={() => void load(cursor)}
          >
            Refresh links
          </Button>
          {page === null ? null : (
            <p>
              Link service, read at{' '}
              <time dateTime={page.observedAt}>
                {new Date(page.observedAt).toLocaleString()}
              </time>
            </p>
          )}
        </div>
        {list.status === 'loading' ? (
          <p role="status">Loading enrolment links…</p>
        ) : null}
        {list.status === 'failed' || list.status === 'stale' ? (
          <p role="alert">
            {list.message}
            {page !== null ? ' Showing the last result.' : ''}
          </p>
        ) : null}
        {page?.items.length === 0 ? (
          <p>No enrolment links on this page.</p>
        ) : null}
        {page === null || page.items.length === 0 ? null : (
          <table className="w-full text-left">
            <thead>
              <tr>
                <th>Link ID</th>
                <th>Platform</th>
                <th>Expiry</th>
                <th>Downloads</th>
                <th>Sign-in</th>
                <th>Status</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {page.items.map((link) => {
                const state = enrolmentLinkState(link, page.observedAt)
                return (
                  <tr key={link.id}>
                    <td>{link.id}</td>
                    <td>
                      {link.platform === 'iOS' ? 'iPhone or iPad' : 'Mac'}
                    </td>
                    <td>
                      <time dateTime={link.expiresAt}>
                        {new Date(link.expiresAt).toLocaleString()}
                      </time>
                    </td>
                    <td>
                      {link.uses}
                      {link.maxUses === null
                        ? ' (no limit)'
                        : ` of ${link.maxUses}`}
                    </td>
                    <td>{link.requireSignIn ? 'Required' : 'Not required'}</td>
                    <td>{state}</td>
                    <td>
                      {state === 'Active' ? (
                        <Button
                          variant="secondary"
                          disabled={busy || list.status === 'stale'}
                          onClick={() => void revoke(link)}
                        >
                          Revoke
                        </Button>
                      ) : null}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        )}
        <div className="flex gap-3">
          {cursor !== null ? (
            <Button
              variant="secondary"
              disabled={busy}
              onClick={() => void load(null)}
            >
              First page
            </Button>
          ) : null}
          {page?.next != null ? (
            <Button
              variant="secondary"
              disabled={busy || list.status === 'stale'}
              onClick={() => void load(page.next)}
            >
              Next page
            </Button>
          ) : null}
        </div>
      </Panel>
    </div>
  )
}
