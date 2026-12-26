import { DropdownMenuItem, NativeSelect } from '@m7kni/ui'
import {
  useContext,
  useLayoutEffect,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import { useNavigate } from 'react-router'
import {
  CapabilityContext,
  useCapabilities,
} from '../../auth/CapabilityContext'
import { Button, Dialog, Field } from '../../components'
import { consoleHref } from '../../lib/console-links'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { downloadBlob } from '../../lib/download'
import {
  matchingExportModels,
  type ExportApiClient,
  type MatchingExport,
  type MatchingExportInput,
  type MatchingExportModel,
} from './export-api'
import { setMatchingExportHandoff } from './matching-export-handoff'

export function MatchingExportButton({
  input,
}: {
  readonly input: MatchingExportInput
}) {
  const grants = useContext(CapabilityContext)
  if (
    grants?.hasCapability('fleet.read') !== true ||
    !grants.hasCapability(matchingExportModels[input.model].capability)
  )
    return null
  return (
    <MatchingExportNavigation input={input} session={grants.sessionIdentity} />
  )
}

function MatchingExportNavigation({
  input,
  session,
}: {
  readonly input: MatchingExportInput
  readonly session: object
}) {
  const navigate = useNavigate()
  return (
    <Button
      variant="secondary"
      onClick={() => {
        const id = setMatchingExportHandoff(session, input)
        void navigate(consoleHref('exports'), { state: { matchingExport: id } })
      }}
    >
      Export all matching rows
    </Button>
  )
}

/** The same action as MatchingExportButton, as one choice in an export menu. */
export function MatchingExportMenuItem(props: {
  readonly input: MatchingExportInput
  readonly className?: string
  readonly children: ReactNode
}) {
  const grants = useContext(CapabilityContext)
  if (
    grants?.hasCapability('fleet.read') !== true ||
    !grants.hasCapability(matchingExportModels[props.input.model].capability)
  )
    return null
  return <MatchingExportChoice {...props} session={grants.sessionIdentity} />
}

function MatchingExportChoice({
  input,
  session,
  className,
  children,
}: {
  readonly input: MatchingExportInput
  readonly session: object
  readonly className?: string
  readonly children: ReactNode
}) {
  const navigate = useNavigate()
  return (
    <DropdownMenuItem
      className={className}
      onClick={() => {
        const id = setMatchingExportHandoff(session, input)
        void navigate(consoleHref('exports'), { state: { matchingExport: id } })
      }}
    >
      {children}
    </DropdownMenuItem>
  )
}

const modelKeys = Object.keys(matchingExportModels) as MatchingExportModel[]

type MatchingExportProps = {
  readonly api: ExportApiClient
  readonly initial?: MatchingExportInput
  readonly expired: boolean
}

export function MatchingExportAction(props: MatchingExportProps) {
  // An explicit request from a list opens directly, including a stale handoff
  // that needs new filters. Ordinary navigation starts with history instead.
  const [open, setOpen] = useState(props.initial !== undefined || props.expired)
  return (
    <>
      <Button variant="secondary" onClick={() => setOpen(true)}>
        Matching rows CSV
      </Button>
      <Dialog
        title="Matching rows CSV"
        open={open}
        onClose={() => setOpen(false)}
        portal
      >
        <div className="console-create-dialog__form">
          <MatchingExportPanel {...props} />
        </div>
      </Dialog>
    </>
  )
}

const scopedMatchingExportModels: ReadonlySet<MatchingExportModel> = new Set([
  'devices',
  'groups',
])

function MatchingExportPanel({ api, initial, expired }: MatchingExportProps) {
  const { hasCapability, deviceGroupScoped } = useCapabilities()
  const [needsFilters, setNeedsFilters] = useState(expired)
  const [model, setModel] = useState<MatchingExportModel>(
    initial?.model ?? 'devices',
  )
  const [search, setSearch] = useState('')
  const [kind, setKind] = useState('formula')
  const [liveness, setLiveness] = useState('')
  const [useListView, setUseListView] = useState(initial !== undefined)
  const [status, setStatus] = useState<'idle' | 'loading' | 'ready' | 'failed'>(
    'idle',
  )
  const [prepared, setPrepared] = useState<MatchingExport | null>(null)
  const [message, setMessage] = useState('')
  const controller = useRef<AbortController | null>(null)
  useLayoutEffect(() => () => controller.current?.abort(), [])
  const allowed =
    hasCapability(matchingExportModels[model].capability) &&
    (!deviceGroupScoped || scopedMatchingExportModels.has(model))
  const includeHiddenDevices =
    useListView && new URLSearchParams(initial?.query).get('showHidden') === '1'

  function reset() {
    controller.current?.abort()
    setPrepared(null)
    setStatus('idle')
    setMessage('')
  }

  async function prepare() {
    if (!allowed || needsFilters) return
    reset()
    const request = new AbortController()
    controller.current = request
    setStatus('loading')
    const parameters = new URLSearchParams()
    if (model === 'packages') parameters.set('kind', kind)
    if (model === 'devices' && liveness !== '')
      parameters.set('liveness', liveness)
    if (model !== 'people' && search.trim() !== '')
      parameters.set('search', search.trim())
    try {
      const result = await api.matching(
        useListView && initial !== undefined
          ? initial
          : {
              model,
              query: parameters.toString(),
              peopleSearch: search.trim(),
            },
        request.signal,
      )
      if (request.signal.aborted) return
      setPrepared(result)
      setStatus('ready')
    } catch (error) {
      if (request.signal.aborted) return
      setStatus('failed')
      setMessage(
        error instanceof ConsoleAPIError
          ? consoleAPIErrorMessage(error)
          : 'The matching rows could not be prepared.',
      )
    }
  }

  if (needsFilters)
    return (
      <>
        <p>The original list filters are no longer available.</p>
        <Button variant="secondary" onClick={() => setNeedsFilters(false)}>
          Choose new filters
        </Button>
      </>
    )

  return (
    <>
      <p>
        Export matching rows across all pages, up to the server limit. This CSV
        is not saved in export history.
      </p>
      {model === 'devices' ? (
        <p>
          Agent inventory only.{' '}
          {includeHiddenDevices
            ? 'Includes devices normally hidden by the inactivity preference.'
            : 'Devices hidden by the inactivity preference are excluded.'}{' '}
          The server checks successive pages until it reaches the end or hits
          its file-size or page limit.
        </p>
      ) : null}
      {useListView ? (
        <p>
          {matchingExportModels[model].label}: using the source list’s filters
          and {model === 'devices' ? 'selected columns' : 'exportable columns'}.{' '}
          <Button
            variant="secondary"
            onClick={() => {
              setUseListView(false)
              reset()
            }}
          >
            Choose filters here
          </Button>
        </p>
      ) : (
        <>
          <Field id="matching-export-model" label="List">
            <NativeSelect
              value={model}
              onChange={(event) => {
                setModel(event.currentTarget.value as MatchingExportModel)
                setSearch('')
                reset()
              }}
            >
              {modelKeys
                .filter(
                  (value) =>
                    hasCapability(matchingExportModels[value].capability) &&
                    (!deviceGroupScoped ||
                      scopedMatchingExportModels.has(value)),
                )
                .map((value) => (
                  <option key={value} value={value}>
                    {matchingExportModels[value].label}
                  </option>
                ))}
            </NativeSelect>
          </Field>
          <Field id="matching-export-search" label="Search">
            <input
              type="search"
              value={search}
              autoComplete="off"
              onChange={(event) => {
                setSearch(event.currentTarget.value)
                reset()
              }}
            />
          </Field>
          {model === 'packages' ? (
            <Field id="matching-export-kind" label="Package kind">
              <NativeSelect
                value={kind}
                onChange={(event) => {
                  setKind(event.currentTarget.value)
                  reset()
                }}
              >
                <option value="formula">Formulae</option>
                <option value="cask">Casks</option>
              </NativeSelect>
            </Field>
          ) : null}
          {model === 'devices' ? (
            <Field id="matching-export-liveness" label="Check-in state">
              <NativeSelect
                value={liveness}
                onChange={(event) => {
                  setLiveness(event.currentTarget.value)
                  reset()
                }}
              >
                <option value="">Any</option>
                <option value="current">Current</option>
                <option value="stale">Stale</option>
                <option value="never-seen">Never seen</option>
              </NativeSelect>
            </Field>
          ) : null}
        </>
      )}
      <Button
        variant="secondary"
        disabled={!allowed || status === 'loading'}
        onClick={() => void prepare()}
      >
        {status === 'loading' ? 'Preparing CSV…' : 'Prepare matching CSV'}
      </Button>
      {status === 'failed' ? <p role="alert">{message} Try again.</p> : null}
      {prepared !== null && allowed ? (
        <>
          <p role="status">
            {prepared.rows} {prepared.rows === 1 ? 'row' : 'rows'} ready to
            download.{' '}
            {model === 'devices' && prepared.capped
              ? 'Capped: the server stopped at an export limit. The total number of matches is unknown.'
              : prepared.capped
                ? 'Capped: more rows matched than fit in this export.'
                : 'Not capped.'}
            {model === 'devices' && prepared.rows === 0 && !prepared.capped
              ? ' No devices matched. The CSV contains only column headers.'
              : ''}
          </p>
          <Button
            variant="secondary"
            onClick={() => downloadBlob(prepared.blob, `${model}-matching.csv`)}
          >
            Download matching CSV
          </Button>
        </>
      ) : null}
    </>
  )
}
