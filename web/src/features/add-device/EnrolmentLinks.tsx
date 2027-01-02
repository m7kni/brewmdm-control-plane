import { Timestamp } from '../../components/timestamp'
import { NativeSelect } from '@m7kni/ui'
import {
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type FormEvent,
} from 'react'
import { encode } from 'uqr'
import { Link, useLocation } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import { addDeviceHref, addDeviceSelectionFromSetup } from './add-device'

import { Button, PageHeader, Panel } from '../../components'
import { consoleHref } from '../../lib/console-links'
import {
  createEnrolmentLink,
  defaultEnrolmentExpiryChoice,
  enrolmentExpiryPresets,
  enrolmentInvitation,
  enrolmentLinkFailure,
  enrolmentLinkState,
  listEnrolmentLinks,
  prepareEnrolmentLinkMutation,
  revokeEnrolmentLink,
  type EnrolmentExpiryChoice,
  type EnrolmentLink,
  type EnrolmentLinkPage,
  type PendingEnrolmentLinkMutation,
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

/** Render the invitation URL locally as an SVG QR code without any network request. */
function EnrolmentLinkQRCode({ url }: { readonly url: string }) {
  const { size, path } = useMemo(() => {
    const encoded = encode(url, { ecc: 'M', border: 4 })
    const commands: string[] = []
    for (let row = 0; row < encoded.size; row++) {
      for (let col = 0; col < encoded.size; col++) {
        if (encoded.data[row]?.[col]) commands.push(`M${col},${row}h1v1h-1z`)
      }
    }
    return { size: encoded.size, path: commands.join('') }
  }, [url])

  return (
    <svg
      role="img"
      aria-label="QR code for enrolment link"
      viewBox={`0 0 ${size} ${size}`}
      width={176}
      height={176}
      className="h-44 w-44 shrink-0 rounded border border-[var(--color-border)] bg-white"
      shapeRendering="crispEdges"
    >
      <rect width={size} height={size} fill="white" />
      <path d={path} fill="black" />
    </svg>
  )
}

/** Issue, copy and withdraw links without exposing historic bearer values. */
export function EnrolmentLinks() {
  const { pathname, search } = useLocation()
  const source = addDeviceSelectionFromSetup(pathname, search)
  const { hasFleetCapability } = useCapabilities()
  const platform = source?.platform === 'mac' ? 'macOS' : 'iOS'
  const [list, setList] = useState<List>({ status: 'loading' })
  const [cursor, setCursor] = useState<string | null>(null)
  const [expiryChoice, setExpiryChoice] = useState<EnrolmentExpiryChoice>(
    defaultEnrolmentExpiryChoice,
  )
  const [created, setCreated] = useState<Awaited<
    ReturnType<typeof createEnrolmentLink>
  > | null>(null)
  const expiryPresetId = useId()
  const customExpiryId = useId()
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')
  const [failed, setFailed] = useState(false)
  const serial = useRef(0)
  const mutation = useRef<PendingEnrolmentLinkMutation | null>(null)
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
    const prepared = prepareEnrolmentLinkMutation(mutation.current, {
      platform: String(form.get('platform') ?? ''),
      expiryChoice: String(form.get('expiryPreset') ?? expiryChoice),
      customExpiry: String(form.get('expiresAt') ?? ''),
      maxUses: String(form.get('maxUses') ?? ''),
      requireSignIn: form.has('requireSignIn'),
    })
    if (prepared === null) {
      mutation.current = null
      setFailed(true)
      setNotice('Choose an expiry in the future.')
      return
    }
    mutation.current = prepared
    const { body, key } = prepared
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
          source && hasFleetCapability('device.approve') ? (
            <Link to={addDeviceHref(source)}>Back to Add a device</Link>
          ) : (
            <Button variant="ghost" href={consoleHref('fleet')}>
              All devices
            </Button>
          )
        }
        description="Create a link for someone to open in Safari on a Mac, iPhone or iPad. A link's limit counts profile downloads, not completed enrolments."
      />
      <Panel>
        <form
          className="flex flex-wrap items-end gap-4"
          onChange={() => {
            mutation.current = null
          }}
          onSubmit={(event) => void create(event)}
        >
          <label>
            Platform{' '}
            <NativeSelect
              key={platform}
              name="platform"
              defaultValue={platform}
            >
              <option value="iOS">iPhone or iPad</option>
              <option value="macOS">Mac</option>
            </NativeSelect>
          </label>
          <div>
            <label htmlFor={expiryPresetId}>Expiry</label>{' '}
            <NativeSelect
              id={expiryPresetId}
              name="expiryPreset"
              value={expiryChoice}
              onChange={(event) => {
                mutation.current = null
                setExpiryChoice(
                  event.currentTarget.value as EnrolmentExpiryChoice,
                )
              }}
            >
              {enrolmentExpiryPresets.map((preset) => (
                <option key={preset.id} value={preset.id}>
                  {preset.label}
                </option>
              ))}
              <option value="custom">Custom date and time</option>
            </NativeSelect>
          </div>
          {expiryChoice === 'custom' ? (
            <div>
              <label htmlFor={customExpiryId}>Custom expiry</label>{' '}
              <input
                id={customExpiryId}
                required
                type="datetime-local"
                name="expiresAt"
              />
            </div>
          ) : null}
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
          <div className="flex flex-wrap items-start gap-4">
            <div className="flex flex-col items-center gap-1">
              <EnrolmentLinkQRCode url={created.url} />
              <span className="text-xs text-ink-muted">
                Scan on iPhone or iPad
              </span>
            </div>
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
              <Timestamp
                preserveWireTime
                value={{ kind: 'rfc3339', value: page.observedAt }}
              />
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
                      <Timestamp
                        preserveWireTime
                        value={{ kind: 'rfc3339', value: link.expiresAt }}
                      />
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
