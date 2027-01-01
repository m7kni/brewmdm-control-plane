import { useEffect, useState } from 'react'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Button } from '../../components'
import { toConsoleAPIError } from '../../lib/console-api-error'

interface RevisionPage {
  readonly status: 'complete' | 'partial'
  readonly revisions: readonly { readonly id: string }[]
}

type ReadState<Page> =
  | { readonly kind: 'loading' | 'failed' | 'missing' }
  | { readonly kind: 'loaded'; readonly value: Page }

export function useRevisionPages<Page extends RevisionPage>(
  configurationId: string,
  read: (id: string, signal: AbortSignal, before?: string) => Promise<Page>,
) {
  const { sessionIdentity } = useCapabilities()
  const [navigation, setNavigation] = useState<{
    id: string
    session: object
    cursors: readonly string[]
  }>({ id: configurationId, session: sessionIdentity, cursors: [] })
  const cursors =
    navigation.id === configurationId && navigation.session === sessionIdentity
      ? navigation.cursors
      : []
  const before = cursors.at(-1)
  const [last, setLast] = useState<{
    id: string
    session: object
    before: string | undefined
    attempt: number
    state: ReadState<Page>
  } | null>(null)
  const [attempt, setAttempt] = useState(0)

  useEffect(() => {
    const controller = new AbortController()
    const set = (state: ReadState<Page>) => {
      if (!controller.signal.aborted)
        setLast({
          id: configurationId,
          session: sessionIdentity,
          before,
          attempt,
          state,
        })
    }
    void read(configurationId, controller.signal, before)
      .then((value) => set({ kind: 'loaded', value }))
      .catch((error: unknown) => {
        const cause = toConsoleAPIError(error)?.cause
        const missing =
          before === undefined &&
          cause?.kind === 'http-status' &&
          (cause.status === 404 || cause.status === 400)
        set({ kind: missing ? 'missing' : 'failed' })
      })
    return () => controller.abort()
  }, [configurationId, sessionIdentity, before, attempt, read])

  const state: ReadState<Page> =
    last?.id === configurationId &&
    last.session === sessionIdentity &&
    last.before === before &&
    last.attempt === attempt
      ? last.state
      : { kind: 'loading' }
  const older =
    state.kind === 'loaded' && state.value.status === 'partial'
      ? state.value.revisions.at(-1)?.id
      : undefined
  const open = (next: readonly string[]) =>
    setNavigation({
      id: configurationId,
      session: sessionIdentity,
      cursors: next,
    })
  return {
    state,
    page: cursors.length + 1,
    newer: before === undefined ? undefined : () => open(cursors.slice(0, -1)),
    older: older === undefined ? undefined : () => open([...cursors, older]),
    retry: () => setAttempt((n) => n + 1),
  }
}

export function useSelectedRevisions<Row extends { readonly id: string }>(
  configurationId: string,
) {
  const { sessionIdentity } = useCapabilities()
  const [selection, setSelection] = useState<{
    id: string
    session: object
    rows: readonly Row[]
  }>({ id: configurationId, session: sessionIdentity, rows: [] })
  const selected =
    selection.id === configurationId && selection.session === sessionIdentity
      ? selection.rows
      : []
  return {
    selected,
    select: (row: Row) =>
      setSelection((old) => {
        const rows =
          old.id === configurationId && old.session === sessionIdentity
            ? old.rows
            : []
        return {
          id: configurationId,
          session: sessionIdentity,
          rows: rows.some((item) => item.id === row.id)
            ? rows.filter((item) => item.id !== row.id)
            : [...rows, row].slice(-2),
        }
      }),
  }
}

export function RevisionPageButtons({
  page,
  newer,
  older,
  selected = 0,
}: {
  readonly page: number
  readonly newer: (() => void) | undefined
  readonly older: (() => void) | undefined
  readonly selected?: number
}) {
  if (!newer && !older) return null
  return (
    <div
      className="flex flex-wrap items-center gap-2"
      aria-label="History pages"
    >
      {newer ? (
        <Button variant="secondary" onClick={newer}>
          Newer revisions
        </Button>
      ) : null}
      <p className="m-0 text-sm">
        Page {page}
        {selected > 0 ? ` · ${selected} selected` : ''}
      </p>
      {older ? (
        <Button variant="secondary" onClick={older}>
          Older revisions
        </Button>
      ) : null}
    </div>
  )
}
