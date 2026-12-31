import { useLivePage } from '../../lib/use-live-page'
import { useCallback, useEffect, useRef, useState } from 'react'
import { Link, useParams, useSearchParams } from 'react-router'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@m7kni/ui'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  ConfirmWithBlastRadius,
  DataErrorState,
  DataLoadingState,
  DetailPage,
  FactList,
  PageHeader,
  IdentifierCopy,
  PermissionState,
  Timestamp,
} from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { performReleaseTransition } from './release-page-state'
import { releaseRollup } from './release-presentation'
import { listFailure } from '../operations/list-query-state'
import {
  ReleaseActions,
  ReleaseOutcomes,
  ReleaseRingBreakdown,
  ReleaseTransitionHistory,
} from './release-view'
import {
  createReleasesApiClient,
  type ReleaseDetailV1,
  type ReleasesApiClient,
} from './releases-api'
import { downloadVisibleCSV } from '../operations/operations-surface-utils'
import { EndpointUpdateVariantBadge } from '../endpoint-update-variant'
import './releases.css'

const defaultReleasesApi = createReleasesApiClient()

export function createReleaseDetailRequestCoordinator() {
  let release = 0
  let load = 0
  let transition = 0
  return {
    beginLoad: () => ({ release: ++release, control: ++load }),
    beginTransition: () => ({ release: ++release, control: ++transition }),
    isCurrentRelease: (request: number) => request === release,
    isCurrentLoad: (request: number) => request === load,
    isCurrentTransition: (request: number) => request === transition,
    invalidate: () => {
      release++
      load++
      transition++
    },
  }
}

export function releaseRefreshFailureMessage(
  hasDisplayedRelease: boolean,
  cause: string,
): string {
  if (hasDisplayedRelease)
    return `Release refresh could not be completed. ${cause} The release already shown remains available; retry when ready.`
  return `Release could not be loaded. ${cause} Check the shared URL or try again.`
}

export function ReleaseDetailPage({
  api = defaultReleasesApi,
}: {
  readonly api?: ReleasesApiClient
}) {
  const { releaseId } = useParams()
  const [params, setParams] = useSearchParams()
  const currentTab = params.get('detailTab') === 'history' ? 'history' : 'rings'
  const listParams = new URLSearchParams(params)
  listParams.delete('detailTab')
  const listSearch = listParams.toString()
  const { hasCapability } = useCapabilities()
  const mayRead = hasCapability('endpoint.update.read')
  const mayManage = hasCapability('endpoint.update.manage')
  const [release, setRelease] = useState<ReleaseDetailV1 | null>(null)
  const [loading, setLoading] = useState(mayRead)
  const [transitioning, setTransitioning] = useState(false)
  const [message, setMessage] = useState('')
  const [confirmation, setConfirmation] = useState<'halt' | 'promote' | null>(
    null,
  )
  const [failure, setFailure] = useState<ConsoleAPIError | null>(null)
  const [pendingTransition, setPendingTransition] = useState<
    'promote' | 'halt' | null
  >(null)
  const displayedRelease = useRef<ReleaseDetailV1 | null>(null)
  const requests = useRef(createReleaseDetailRequestCoordinator())

  const publish = useCallback((value: ReleaseDetailV1) => {
    displayedRelease.current = value
    setRelease(value)
    setMessage('')
    setFailure(null)
    setConfirmation((current) => {
      if (current === 'halt') return value.state === 'halted' ? current : null
      return value.state === 'halted' ? null : current
    })
  }, [])
  const { status: liveStatus, received } = useLivePage(
    mayRead &&
      releaseId !== undefined &&
      release?.id === releaseId &&
      !loading &&
      !transitioning &&
      pendingTransition === null,
    (options) => api.getRelease(releaseId!, options),
    publish,
    (error) => {
      displayedRelease.current = null
      setRelease(null)
      setConfirmation(null)
      setFailure(listFailure(error))
    },
    releaseId,
  )
  const load = useCallback(async () => {
    if (!mayRead || releaseId === undefined) return
    const request = requests.current.beginLoad()
    if (displayedRelease.current?.id !== releaseId) setConfirmation(null)
    setRelease((current) => {
      const retained = retainReleaseForRoute(current, releaseId)
      displayedRelease.current = retained
      return retained
    })
    setLoading(true)
    setMessage('')
    try {
      const loaded = await api.getRelease(releaseId)
      if (!requests.current.isCurrentRelease(request.release)) return
      received()
      publish(loaded)
    } catch (error) {
      if (!requests.current.isCurrentRelease(request.release)) return
      const cause =
        error instanceof ConsoleAPIError
          ? consoleAPIErrorMessage(error, 'read')
          : 'Unexpected client failure.'
      setFailure(listFailure(error))
      if (displayedRelease.current === null) setRelease(null)
      setMessage(
        releaseRefreshFailureMessage(displayedRelease.current !== null, cause),
      )
    } finally {
      if (requests.current.isCurrentLoad(request.control)) setLoading(false)
    }
  }, [api, mayRead, releaseId, received, publish])

  useEffect(() => {
    void load()
    return () => {
      requests.current.invalidate()
      setLoading(false)
      setTransitioning(false)
    }
  }, [load])

  async function transition(action: 'promote' | 'halt') {
    if (release === null || !mayManage) return
    const request = requests.current.beginTransition()
    setTransitioning(true)
    setMessage('')
    try {
      const result = await performReleaseTransition(api, release, action)
      if (!requests.current.isCurrentRelease(request.release)) return
      displayedRelease.current = result.release
      setRelease(result.release)
      if (result.desiredStateConfirmed) {
        setConfirmation(action)
      } else {
        const cause =
          result.cause instanceof ConsoleAPIError
            ? ` ${consoleAPIErrorMessage(result.cause)}`
            : ''
        setMessage(
          `Release transition could not be confirmed.${cause} Compare the reloaded ring states and transition history before trying again.`,
        )
      }
    } catch (error) {
      if (!requests.current.isCurrentRelease(request.release)) return
      const cause =
        error instanceof ConsoleAPIError
          ? consoleAPIErrorMessage(error)
          : 'Unexpected client failure.'
      setMessage(
        `Release transition could not be confirmed. ${cause} Refresh the release and check transition history before trying again.`,
      )
    } finally {
      if (requests.current.isCurrentTransition(request.control))
        setTransitioning(false)
    }
  }

  if (!mayRead)
    return (
      <div className="console-page">
        <PageHeader eyebrow="Activity" title="Release detail" />
        <PermissionState capability="endpoint.update.read" />
      </div>
    )
  const backToReleases = (
    <Link
      className="releases-page__back"
      to={{
        pathname: '/activity/releases',
        search: listSearch ? `?${listSearch}` : '',
      }}
    >
      Back to Agent releases
    </Link>
  )
  if (releaseId === undefined)
    return (
      <DetailPage
        eyebrow="Activity"
        title="Release detail"
        actions={backToReleases}
      >
        <DataErrorState
          subject="release"
          unchanged="The release URL does not contain a release identifier. Return to Agent releases and choose one."
        />
      </DetailPage>
    )
  if (loading && release === null)
    return (
      <DetailPage
        eyebrow="Activity"
        title="Release detail"
        actions={backToReleases}
      >
        <DataLoadingState label="Loading release" />
      </DetailPage>
    )
  if (release === null)
    return (
      <DetailPage
        eyebrow="Activity"
        title="Release detail"
        actions={backToReleases}
      >
        <DataErrorState
          subject="release"
          failure={failure ?? undefined}
          capability="endpoint.update.read"
          unchanged="Check the shared URL or try again."
          action={
            <Button variant="outline" size="sm" onClick={() => void load()}>
              Try again
            </Button>
          }
        />
      </DetailPage>
    )

  const rollup = releaseRollup(release)
  return (
    <Tabs
      value={currentTab}
      onValueChange={(value) => {
        if (value !== 'history' && value !== 'rings') return
        const next = new URLSearchParams(params)
        if (value === 'history') next.set('detailTab', 'history')
        else next.delete('detailTab')
        setParams(next, { replace: true, preventScrollReset: true })
      }}
    >
      <DetailPage
        eyebrow="Agent release"
        title={release.version}
        actions={
          <>
            {liveStatus && <span>{liveStatus}</span>}
            {backToReleases}
            <Button
              variant="secondary"
              onClick={() => void load()}
              disabled={loading}
            >
              Refresh
            </Button>
            <ReleaseActions
              release={release}
              mayManage={mayManage}
              busy={transitioning}
              onPromote={() => {
                setConfirmation(null)
                setPendingTransition('promote')
              }}
              onHalt={() => {
                setConfirmation(null)
                setPendingTransition('halt')
              }}
            />
          </>
        }
        facts={
          <FactList
            label="Release facts"
            items={[
              {
                key: 'outcomes',
                label: 'Reported outcomes',
                value: <ReleaseOutcomes release={release} />,
              },
              {
                key: 'status',
                label: 'Status',
                value: (
                  <Badge
                    dot
                    tone={
                      rollup.state === 'complete'
                        ? 'success'
                        : rollup.state === 'halted'
                          ? 'danger'
                          : rollup.state === 'active'
                            ? 'info'
                            : 'neutral'
                    }
                  >
                    Release: {rollup.label}
                  </Badge>
                ),
              },
              {
                key: 'variant',
                label: 'Agent update variant',
                value: (
                  <EndpointUpdateVariantBadge
                    variant={release.endpointUpdateVariant}
                  />
                ),
              },
              {
                key: 'created',
                label: 'Created',
                value: (
                  <Timestamp
                    value={{ kind: 'rfc3339', value: release.createdAt }}
                  />
                ),
              },
              {
                key: 'id',
                label: 'Release ID',
                value: (
                  <IdentifierCopy
                    variant="ghost"
                    label="release ID"
                    value={release.id}
                  />
                ),
              },
            ]}
          />
        }
        tabs={
          <TabsList variant="line" aria-label="Release detail">
            <TabsTrigger value="rings">Rollout rings</TabsTrigger>
            <TabsTrigger value="history">
              Transition history {release.transitionHistory.length}
            </TabsTrigger>
          </TabsList>
        }
      >
        {confirmation && (
          <>
            <p role="status">
              {confirmation === 'promote'
                ? 'Release state now matches the requested promotion.'
                : 'Release is now halted.'}
            </p>
            <Button
              size="sm"
              variant="secondary"
              onClick={() => setConfirmation(null)}
            >
              Dismiss notice
            </Button>
          </>
        )}
        {message && (
          <p className="releases-page__partial" role="alert">
            {message}
          </p>
        )}
        <TabsContent value="rings" className="pt-3">
          <ReleaseRingBreakdown release={release} />
        </TabsContent>
        <TabsContent value="history" className="pt-3">
          <Button
            variant="secondary"
            disabled={release.transitionHistory.length === 0}
            onClick={() =>
              downloadVisibleCSV(
                `release-${release.id}-transitions.csv`,
                ['Ring', 'From state', 'To state', 'Reason', 'Occurred at'],
                release.transitionHistory.map((entry) => [
                  entry.ring,
                  entry.fromState,
                  entry.toState,
                  entry.reason,
                  entry.occurredAt,
                ]),
              )
            }
          >
            Download transition history CSV
          </Button>
          <ReleaseTransitionHistory release={release} />
        </TabsContent>
      </DetailPage>
      <ConfirmWithBlastRadius
        open={pendingTransition !== null}
        {...releaseTransitionConfirmation(
          pendingTransition ?? 'promote',
          release,
        )}
        busy={transitioning}
        onCancel={() => setPendingTransition(null)}
        onConfirm={() => {
          const action = pendingTransition
          if (action === null) return
          setPendingTransition(null)
          void transition(action)
        }}
      />
    </Tabs>
  )
}

/**
 * What the transition dialogs say. Both are reversible rollout controls: a halt
 * is lifted by promoting again, so neither asks for a typed confirmation, which
 * is kept for actions that destroy data.
 */
export function releaseTransitionConfirmation(
  action: 'promote' | 'halt',
  release: { readonly id: string; readonly version: string },
) {
  const halt = action === 'halt'
  return {
    title: halt ? 'Halt release' : 'Promote release',
    actionLabel: halt ? 'Halt release' : 'Promote release',
    object: { kind: 'Release', name: `${release.version} (${release.id})` },
    blastRadius: halt
      ? 'Every device not yet updated by this release.'
      : 'Every device assigned to the next rollout ring.',
    impact: {
      kind: 'fleet-change' as const,
      description: halt
        ? 'No new agent update assignments will be admitted until rollout state changes again.'
        : 'The next ring becomes eligible for agent update assignment.',
    },
  }
}

export function retainReleaseForRoute(
  release: ReleaseDetailV1 | null,
  releaseId: string,
): ReleaseDetailV1 | null {
  return release?.id === releaseId ? release : null
}
