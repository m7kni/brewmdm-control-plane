import { useEffect, useRef, useState } from 'react'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Button, Table } from '../../components'
import {
  readEffectiveSettings,
  type EffectiveSettings,
  type SettingSource,
} from './builder-client'

function shown(source: SettingSource) {
  return source.masked ? 'Hidden' : JSON.stringify(source.value)
}
function origin(source: SettingSource) {
  return (
    <span className="break-words">
      {source.name} · {source.group}
    </span>
  )
}

export function EffectiveSettingsTable({
  enrolmentId,
}: {
  readonly enrolmentId: string
}) {
  const { administrativeAuthority, sessionIdentity } = useCapabilities()
  const [state, setState] = useState<{
    session: object
    data: EffectiveSettings | 'failed'
    values: boolean
  } | null>(null)
  const metadata = useRef<EffectiveSettings | null>(null)
  const [pending, setPending] = useState(false)
  const active = useRef<AbortController | null>(null)
  useEffect(() => {
    const controller = new AbortController()
    active.current = controller
    void readEffectiveSettings(enrolmentId, false, controller.signal)
      .then((data) => {
        if (!controller.signal.aborted) {
          metadata.current = data
          setPending(false)
          setState({ session: sessionIdentity, data, values: false })
        }
      })
      .catch(() => {
        if (!controller.signal.aborted)
          setState({ session: sessionIdentity, data: 'failed', values: false })
      })
    return () => active.current?.abort()
  }, [enrolmentId, sessionIdentity])
  const [failed, setFailed] = useState(false)
  const load = async (values: boolean) => {
    active.current?.abort()
    if (
      !values &&
      metadata.current !== null &&
      state?.session === sessionIdentity &&
      state.values
    ) {
      setState({
        session: sessionIdentity,
        data: metadata.current,
        values: false,
      })
      return
    }
    const controller = new AbortController()
    active.current = controller
    setPending(true)
    setFailed(false)
    try {
      const data = await readEffectiveSettings(
        enrolmentId,
        values,
        controller.signal,
      )
      if (!controller.signal.aborted) {
        if (!values) metadata.current = data
        setState({ session: sessionIdentity, data, values })
      }
    } catch {
      if (!controller.signal.aborted) setFailed(true)
    } finally {
      if (!controller.signal.aborted) setPending(false)
    }
  }
  if (!state || state.session !== sessionIdentity)
    return <p role="status">Loading required settings…</p>
  if (state.data === 'failed')
    return (
      <p role="status">
        Required settings are unavailable.{' '}
        <Button variant="secondary" onClick={() => load(false)}>
          Retry settings
        </Button>
      </p>
    )
  const show = administrativeAuthority && state.values
  return (
    <section
      aria-label="Required settings"
      className="flex min-w-0 flex-col gap-3 px-6 py-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="m-0 text-base font-semibold">Required settings</h3>
        {administrativeAuthority && state.data.rows.length > 0 ? (
          <Button
            variant="secondary"
            disabled={pending}
            onClick={() => load(!show)}
          >
            {show ? 'Hide setting values' : 'View setting values'}
          </Button>
        ) : null}
      </div>
      <p className="m-0 text-sm text-ink-muted">
        {administrativeAuthority
          ? 'Each view of setting values is recorded. Secrets stay hidden.'
          : 'Only Owners and Admins can see setting values.'}{' '}
        A configuration report does not confirm individual settings.
      </p>
      {failed ? (
        <p role="alert">
          Setting values could not be refreshed. Check your access and sign in
          again.
        </p>
      ) : null}
      {state.data.partial ? (
        <p role="status">
          Some settings could not be compared. Check the source records below.
        </p>
      ) : null}
      <Table
        caption="Required settings and sources"
        rows={state.data.rows.map((row) => ({
          ...row,
          report: 'Not confirmed',
        }))}
        rowKey={(row) => row.key}
        empty="No readable setting keys were reported."
        columns={[
          {
            key: 'key',
            header: 'Setting',
            render: (row) => (
              <span className="break-all">{row.key.split('/').at(-1)}</span>
            ),
          },
          {
            key: 'required',
            header: 'Required value',
            render: (row) =>
              !row.required ? (
                'Unresolved'
              ) : show ? (
                <span className="break-all">{shown(row.required)}</span>
              ) : (
                'Hidden'
              ),
          },
          {
            key: 'others',
            header: 'Configuration and group',
            render: (row) => (
              <>
                {row.required ? origin(row.required) : null}
                {row.others.map((other, index) => (
                  <p key={index} className="m-0 break-words">
                    {row.required ? 'Overridden' : 'Also assigned'} ·{' '}
                    {origin(other)}
                    {show ? ' · ' + shown(other) : null}
                  </p>
                ))}
                {row.rule ? (
                  <p className="m-0 text-sm text-ink-muted">{row.rule}</p>
                ) : null}
              </>
            ),
          },
          {
            key: 'report',
            header: 'Device report',
            render: (row) => row.report,
          },
        ]}
      />
    </section>
  )
}
