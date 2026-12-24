import { NativeSelect } from '@m7kni/ui'
import { useRef, useState } from 'react'
import {
  Badge,
  Button,
  ConfirmWithBlastRadius,
  DataErrorState,
  EmptyState,
  FactList,
  Field,
  PageHeader,
  Panel,
  PartialFailureState,
  PermissionState,
  QueryBoundary,
  Table,
  Timestamp,
} from '../../components'
import { useCapabilities } from '../../auth/CapabilityContext'
import { useConsoleQuery, type QueryState } from '../../lib/use-console-query'
import { AppAutoPatchPreviewPanel } from './AppAutoPatchPreviewPanel'
import {
  createThirdPartyPatcherApi,
  PatcherRefusal,
  type PatcherControl,
  type PatcherDigests,
  type PatcherIssue,
  type PatcherPreview,
  type PatcherPublication,
  type PatcherRelease,
  type PatcherRevision,
  type PatcherSettings,
  type PatcherTitle,
  type PatcherValue,
  type PatcherView,
  type ThirdPartyPatcherApi,
} from './third-party-patcher-api'
import {
  compareRevisions,
  controlApplies,
  failureMessage,
  holdConfirmedWrite,
  holdFailedWrite,
  installLabels,
  isUnconfirmedWrite,
  lastKnownWrites,
  offersTitles,
  openWorkChoices,
  type PatcherWriteAction,
  previewDigests,
  publicationBlock,
  recoveredSaveGuidance,
  settingsErrors,
  settleValues,
  showValue,
  unsupportedKeys,
  type WritesAwaitingRead,
} from './third-party-patcher'
import { useUnsavedChanges } from '../../components/unsaved-changes'

const defaultApi = createThirdPartyPatcherApi()

/**
 * Settings > Third-Party-Patcher: the live App Auto-Patch controls, then the
 * revisions for the previous provider. Saving and publishing those record
 * profile bytes for that provider; they do not enable App Auto-Patch.
 */
export function ThirdPartyPatcherPage({
  api = defaultApi,
}: {
  readonly api?: ThirdPartyPatcherApi
}) {
  const { hasCapability } = useCapabilities()
  const readsStarted = useRef(0)
  const [writes, setWrites] = useState<WritesAwaitingRead>({})
  const query = useConsoleQuery<PatcherRead>({
    key: 'third-party-patcher',
    load: async (signal) => {
      readsStarted.current += 1
      const read = readsStarted.current
      return { read, view: await api.view(signal) }
    },
    missing: 'The Third-Party-Patcher profile',
  })
  const shownRead =
    query.state.status === 'ready' || query.state.status === 'partial'
      ? query.state.data.read
      : null
  const lastKnown: WritesAwaitingRead =
    shownRead === null ? {} : lastKnownWrites(writes, shownRead)
  const saveRecovery =
    shownRead === null ? null : recoveredSaveGuidance(writes, shownRead)
  const anyLastKnown =
    lastKnown.save !== undefined || lastKnown.publish !== undefined
  const holdUnconfirmed = (action: PatcherWriteAction, error: unknown) => {
    const started = readsStarted.current
    setWrites((held) => holdFailedWrite(held, action, error, started))
  }
  const refreshAfterWrite = (action: PatcherWriteAction) => {
    const started = readsStarted.current
    setWrites((held) => holdConfirmedWrite(held, action, started))
    query.reload()
  }
  // A failed refresh is reported above the editor, which keeps its place in the
  // tree: the boundary's own partial state would mount it again and lose edits.
  const partial = query.state.status === 'partial' ? query.state : null
  return (
    <section className="console-page" aria-label="Third-Party-Patcher">
      <PageHeader
        eyebrow="Settings"
        title="Third-Party-Patcher"
        description="Choose which Macs get App Auto-Patch. The records of the previous provider are kept separately below."
        actions={
          <Button variant="secondary" icon="refresh" onClick={query.reload}>
            Refresh
          </Button>
        }
      />
      {!hasCapability('operations.read') ? (
        <PermissionState capability="operations.read" />
      ) : (
        <>
          <AppAutoPatchPreviewPanel
            api={api}
            maximumTitles={
              query.state.status === 'ready' || query.state.status === 'partial'
                ? query.state.data.view.maximumTitles
                : undefined
            }
          />
          <section
            aria-labelledby="previous-provider-title"
            className="flex flex-col gap-4"
          >
            <h2 id="previous-provider-title" className="ui-panel__title">
              Previous provider
            </h2>
            <p>
              Saved revisions for the patcher used before App Auto-Patch.
              Nothing here is sent to a Mac or changes App Auto-Patch.
            </p>
            {partial === null ? null : anyLastKnown ? (
              <DataErrorState
                subject="Third-Party-Patcher settings"
                unchanged="The records below are the last known ones. Refresh to see the latest records."
                failure={partial.failure}
                capability="operations.read"
                action={
                  <Button variant="outline" size="sm" onClick={query.reload}>
                    Try again
                  </Button>
                }
              />
            ) : (
              <PartialFailureState
                missing={partial.missing}
                failure={partial.failure}
                capability="operations.read"
                retainedCount={partial.retainedCount}
                action={
                  <Button variant="outline" size="sm" onClick={query.reload}>
                    Try again
                  </Button>
                }
              >
                {null}
              </PartialFailureState>
            )}
            <QueryBoundary
              state={
                partial === null
                  ? query.state
                  : {
                      status: 'ready',
                      data: partial.data,
                      refreshing: partial.refreshing,
                    }
              }
              subject="Third-Party-Patcher settings"
              capability="operations.read"
              empty={{
                when: ({ view }) => view.releases.length === 0,
                view: (
                  <EmptyState
                    title="No reviewed release"
                    description="This server has no reviewed Third-Party-Patcher release."
                  />
                ),
              }}
              onRetry={query.reload}
            >
              {({ view }) => (
                <PatcherBody
                  view={view}
                  lastKnown={lastKnown}
                  saveRecovery={saveRecovery}
                  onUnconfirmed={holdUnconfirmed}
                  publicationContext={
                    query.state.status === 'ready' && !query.state.refreshing
                      ? query.state
                      : null
                  }
                  api={api}
                  onConfirmed={refreshAfterWrite}
                />
              )}
            </QueryBoundary>
          </section>
        </>
      )}
    </section>
  )
}

/** A view, and its place in the order the page started its reads. */
interface PatcherRead {
  readonly read: number
  readonly view: PatcherView
}

interface Draft {
  readonly release: string
  readonly settings: PatcherSettings
  readonly preview: PatcherPreview | null
}

function sameSettings(saved: PatcherSettings | null, draft: PatcherSettings) {
  if (
    saved === null ||
    saved.preset !== draft.preset ||
    saved.openWork !== draft.openWork ||
    saved.notifierProfile !== draft.notifierProfile ||
    saved.availableSoftwareAccess !== draft.availableSoftwareAccess ||
    saved.titles.length !== draft.titles.length
  )
    return false

  // The API encodes the map by key; the editor builds it in control order.
  const values = Object.entries(saved.values)
  return (
    values.length === Object.keys(draft.values).length &&
    values.every(
      ([key, value]) =>
        Object.hasOwn(draft.values, key) && draft.values[key] === value,
    ) &&
    saved.titles.every((title, index) => {
      const edited = draft.titles[index]
      return (
        edited !== undefined &&
        title.label === edited.label &&
        title.managedBy === edited.managedBy &&
        title.install === edited.install &&
        title.delayDays === edited.delayDays
      )
    })
  )
}

type PublicationContext = Extract<QueryState<PatcherRead>, { status: 'ready' }>

interface PublishReview {
  readonly draft: Draft
  readonly context: PublicationContext
  readonly revision: number
  readonly expectedPublication: number
  readonly digests: PatcherDigests
}

function PatcherBody({
  view,
  lastKnown,
  saveRecovery,
  onUnconfirmed,
  publicationContext,
  api,
  onConfirmed,
}: {
  readonly view: PatcherView
  readonly lastKnown: WritesAwaitingRead
  readonly saveRecovery: string | null
  readonly onUnconfirmed: (action: PatcherWriteAction, error: unknown) => void
  readonly publicationContext: PublicationContext | null
  readonly api: ThirdPartyPatcherApi
  readonly onConfirmed: (action: PatcherWriteAction) => void
}) {
  const [opened, setOpened] = useState<PatcherRevision | null>(null)
  const [draft, setDraft] = useState<Draft | null>(null)
  const [comparison, setComparison] = useState<{
    readonly from: PatcherRevision
    readonly to: PatcherRevision
  } | null>(null)
  const [refused, setRefused] = useState<readonly PatcherIssue[]>([])
  const [notice, setNotice] = useState<string | null>(null)
  const [failure, setFailure] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [publishReview, setPublishReview] = useState<PublishReview | null>(null)
  const latest = view.revisions[0]?.revision ?? 0
  const published = view.publications[0]
  const preview = draft?.preview ?? null
  const saveWarning = lastKnown.save?.warning
  const publishWarning = lastKnown.publish?.warning
  // Refresh replaces the query snapshot, even when its returned values match.
  // An open confirmation has no authority over that new snapshot or draft.
  const confirming =
    publishReview !== null &&
    publishReview.context === publicationContext &&
    publishReview.draft === draft
      ? publishReview
      : null

  const run = async (
    work: () => Promise<string | null>,
    action?: PatcherWriteAction,
  ) => {
    setBusy(true)
    setNotice(null)
    setFailure(null)
    setRefused([])
    try {
      setNotice(await work())
    } catch (error) {
      if (error instanceof PatcherRefusal) setRefused(error.issues)
      if (action !== undefined && isUnconfirmedWrite(error)) {
        setPublishReview(null)
        setDraft((held) => (held === null ? null : { ...held, preview: null }))
        onUnconfirmed(action, error)
      } else setFailure(failureMessage(error, action))
    } finally {
      setBusy(false)
    }
  }

  const holdRevision = (revision: PatcherRevision) => {
    setOpened(revision)
    const { preview } = revision
    setDraft(
      preview.settings === null
        ? null
        : { release: revision.release, settings: preview.settings, preview },
    )
  }

  const open = (revision: number) =>
    run(async () => {
      holdRevision(await api.revision(revision))
      setComparison(null)
      return `Revision ${revision} opened.`
    })

  const startFromPreset = () => {
    const release =
      view.releases.find(({ tag }) => tag === view.defaultRelease) ??
      view.releases[0]
    if (release === undefined) return
    setOpened(null)
    setComparison(null)
    setRefused([])
    setFailure(null)
    setNotice(null)
    setDraft({ release: release.tag, settings: release.preset, preview: null })
  }

  const release =
    draft === null
      ? undefined
      : view.releases.find(({ tag }) => tag === draft.release)
  const edit = (
    settings: PatcherSettings,
    options?: { readonly removeUnsupported: boolean },
  ) => {
    if (draft === null || release === undefined) return
    setNotice(null)
    setDraft({
      ...draft,
      settings: settleValues(release, settings, options),
      preview: null,
    })
  }
  const errors =
    release === undefined || draft === null
      ? {}
      : settingsErrors(release, draft.settings)
  const dropped =
    release === undefined || draft === null
      ? []
      : unsupportedKeys(release, draft.settings)
  const valid =
    release !== undefined &&
    Object.keys(errors).length === 0 &&
    dropped.length === 0
  const unsaved =
    draft !== null &&
    (opened === null ||
      opened.release !== draft.release ||
      !sameSettings(opened.preview.settings, draft.settings))
  useUnsavedChanges(unsaved)
  const block =
    preview === null
      ? 'Preview this draft again before publishing.'
      : publicationBlock(preview)
  const reviewable: PublishReview | null =
    draft !== null &&
    publicationContext !== null &&
    view.publicationAvailable &&
    opened !== null &&
    !unsaved &&
    release !== undefined &&
    published?.revision !== opened.revision &&
    preview !== null &&
    preview.rendered !== null &&
    block === null
      ? {
          draft,
          context: publicationContext,
          revision: opened.revision,
          expectedPublication: published?.publication ?? 0,
          digests: previewDigests(preview.rendered),
        }
      : null

  return (
    <div className="flex flex-col gap-4">
      <PublishedPanel
        published={published}
        latest={latest}
        lastKnown={lastKnown}
      />
      {saveWarning || publishWarning ? (
        <div role="alert" data-testid="patcher-unconfirmed">
          {saveWarning ? <p>{saveWarning}</p> : null}
          {publishWarning ? <p>{publishWarning}</p> : null}
        </div>
      ) : null}
      {failure === null ? null : (
        <p role="alert" data-testid="patcher-failure">
          {failure}
        </p>
      )}
      {notice === null ? null : (
        <p role="status" data-testid="patcher-notice">
          {notice}
        </p>
      )}
      <IssueList issues={refused} />
      <Panel>
        <div className="flex flex-wrap gap-2">
          {latest > 0 ? (
            <Button
              variant="secondary"
              disabled={busy}
              onClick={() => void open(latest)}
            >
              {lastKnown.save === undefined
                ? 'Open latest revision'
                : 'Open last known revision'}
            </Button>
          ) : null}
          <Button variant="secondary" disabled={busy} onClick={startFromPreset}>
            Use the patch selected titles preset
          </Button>
        </div>
        <p>
          The preset updates only titles you select, from labels you have
          reviewed, and never closes an app that is open.
        </p>
        <p>
          Saving a draft creates a revision without changing the published
          profile. Publishing makes a saved revision the current record. It does
          not send anything to a Mac.
        </p>
      </Panel>
      {draft === null ? null : (
        <>
          <h3 className="font-semibold" data-testid="patcher-editing">
            {opened === null
              ? 'New profile from the preset'
              : unsaved
                ? `Revision ${opened.revision}, with ${
                    saveWarning || saveRecovery !== null
                      ? 'edits to check against saved revisions'
                      : 'unsaved edits'
                  }`
                : `Editing saved revision ${opened.revision}`}
          </h3>
          <ReleasePanel
            releases={view.releases}
            draft={draft}
            disabled={busy}
            dropped={dropped}
            onRelease={(tag) => {
              const selected = view.releases.find(
                (candidate) => candidate.tag === tag,
              )
              if (selected === undefined) return
              setNotice(null)
              setDraft({
                release: selected.tag,
                settings: settleValues(selected, draft.settings),
                preview: null,
              })
            }}
            onDrop={() => edit(draft.settings, { removeUnsupported: true })}
          />
          <TitlesPanel
            settings={draft.settings}
            errors={errors}
            maximum={view.maximumTitles}
            disabled={busy}
            onChange={edit}
          />
          <OpenWorkPanel
            settings={draft.settings}
            disabled={busy}
            onChange={edit}
          />
          {release === undefined
            ? null
            : view.groups.map((group) => (
                <ControlGroup
                  key={group.id}
                  label={group.label}
                  controls={release.controls.filter(
                    (control) => control.group === group.id,
                  )}
                  settings={draft.settings}
                  errors={errors}
                  disabled={busy}
                  onChange={edit}
                />
              ))}
          <PayloadPanel
            settings={draft.settings}
            disabled={busy}
            onChange={edit}
          />
          <Panel>
            <div className="flex flex-wrap gap-2">
              <Button
                variant="secondary"
                disabled={busy || !valid}
                onClick={() =>
                  void run(async () => {
                    const reviewed = await api.preview(
                      draft.release,
                      draft.settings,
                    )
                    setDraft((held) =>
                      held === draft ? { ...draft, preview: reviewed } : held,
                    )
                    return null
                  })
                }
              >
                Preview
              </Button>
              {view.saveAvailable ? (
                <Button
                  disabled={busy || !valid || !unsaved}
                  onClick={() =>
                    void run(async () => {
                      const saved = await api.save(
                        draft.release,
                        draft.settings,
                        latest,
                      )
                      holdRevision(saved)
                      onConfirmed('save')
                      return `Revision ${saved.revision} saved. It is not published.`
                    }, 'save')
                  }
                >
                  Save revision
                </Button>
              ) : null}
              {view.publicationAvailable && opened !== null && !unsaved ? (
                <Button
                  disabled={busy || reviewable === null}
                  onClick={() => setPublishReview(reviewable)}
                >
                  Publish revision {opened.revision}
                </Button>
              ) : null}
            </div>
            {view.saveAvailable ? null : (
              <p data-testid="patcher-readonly">
                This account can read this profile but not save it.
              </p>
            )}
            {view.publicationAvailable ? (
              opened === null || unsaved ? (
                <p>
                  {saveWarning
                    ? 'Refresh before saving or publishing.'
                    : 'Save before publishing.'}
                </p>
              ) : block === null ? null : (
                <p data-testid="patcher-block">{block}</p>
              )
            ) : (
              <p data-testid="patcher-no-publish">
                This account cannot publish. Publishing needs governance.mutate,
                from a sign-in this server accepts for changes.
              </p>
            )}
            {valid ? null : (
              <p role="alert">
                Fix the marked values before previewing or saving.
              </p>
            )}
          </Panel>
          {preview === null ? null : <PreviewPanel preview={preview} />}
        </>
      )}
      <HistoryPanel
        view={view}
        lastKnown={lastKnown}
        saveRecovery={unsaved ? saveRecovery : null}
        busy={busy}
        onOpen={(revision) => void open(revision)}
        onCompare={(from, to) =>
          void run(async () => {
            const [left, right] = await Promise.all([
              api.revision(from),
              api.revision(to),
            ])
            setComparison({ from: left, to: right })
            return null
          })
        }
      />
      {comparison === null ? null : (
        <ComparisonPanel
          from={comparison.from}
          to={comparison.to}
          controls={view.releases.flatMap(({ controls }) => controls)}
        />
      )}
      <MappingPanel releases={view.releases} />
      <ConfirmWithBlastRadius
        open={confirming !== null}
        title="Publish this profile"
        actionLabel="Publish"
        object={{
          kind: 'Profile revision',
          name: `Revision ${confirming?.revision ?? ''}`,
        }}
        blastRadius="No Macs. Publishing for the previous provider sends nothing."
        impact={{
          kind: 'fleet-change',
          description:
            'This becomes the current profile of the previous provider. An earlier revision can be published again: this server renders its settings anew, so check its preview.',
        }}
        busy={busy}
        onCancel={() => setPublishReview(null)}
        onConfirm={() => {
          if (confirming === null || busy) return
          setPublishReview(null)
          void run(async () => {
            const publication = await api.publish(
              confirming.revision,
              confirming.expectedPublication,
              confirming.digests,
            )
            onConfirmed('publish')
            return `Revision ${publication.revision} published.`
          }, 'publish')
        }}
      />
    </div>
  )
}

function PublishedPanel({
  published,
  latest,
  lastKnown,
}: {
  readonly published: PatcherPublication | undefined
  readonly latest: number
  readonly lastKnown: WritesAwaitingRead
}) {
  const latestStatus =
    latest === published?.revision ? 'published' : 'not published'
  const statusQualifier =
    lastKnown.save === undefined && lastKnown.publish === undefined
      ? ''
      : 'last known: '
  return (
    <Panel>
      <div data-testid="patcher-published">
        {lastKnown.publish === undefined ? null : (
          <p>
            <Badge tone="warn">Last known</Badge>{' '}
            {lastKnown.publish.warning === null
              ? 'Refresh to see the confirmed publication.'
              : 'A publication may have been recorded since this was read.'}
          </p>
        )}
        {published === undefined ? (
          <p>
            {lastKnown.publish === undefined
              ? 'Nothing is published for the previous provider.'
              : 'No publication was listed at the last read.'}
          </p>
        ) : (
          <FactList
            label="Published profile"
            items={[
              { label: 'Published revision', value: published.revision },
              { label: 'Patcher release', value: published.release },
              {
                label: 'Published',
                value: (
                  <Timestamp
                    value={{ kind: 'rfc3339', value: published.publishedAt }}
                  />
                ),
              },
              {
                label:
                  lastKnown.save === undefined
                    ? 'Latest saved revision'
                    : 'Latest saved revision (last known)',
                value: `${latest} (${statusQualifier}${latestStatus})`,
              },
            ]}
          />
        )}
      </div>
    </Panel>
  )
}

function ReleasePanel({
  releases,
  draft,
  disabled,
  dropped,
  onRelease,
  onDrop,
}: {
  readonly releases: readonly PatcherRelease[]
  readonly draft: Draft
  readonly disabled: boolean
  readonly dropped: readonly string[]
  readonly onRelease: (tag: string) => void
  readonly onDrop: () => void
}) {
  const known = releases.some(({ tag }) => tag === draft.release)
  return (
    <Panel>
      <Field
        id="patcher-release"
        label="Patcher release"
        hint="Only releases reviewed for this server. A newer upstream version changes nothing here."
        error={
          known
            ? undefined
            : 'This server no longer has this release. Choose another; what is published stays as it is.'
        }
      >
        <NativeSelect
          value={draft.release}
          disabled={disabled}
          onChange={(event) => onRelease(event.currentTarget.value)}
        >
          {known ? null : (
            <option value={draft.release}>{draft.release}</option>
          )}
          {releases.map(({ tag }) => (
            <option key={tag} value={tag}>
              {tag}
            </option>
          ))}
        </NativeSelect>
      </Field>
      {dropped.length === 0 ? null : (
        <div role="alert" data-testid="patcher-unsupported">
          <p>
            Release {draft.release} does not support {dropped.join(', ')}. The
            published profile stays as it is.
          </p>
          <Button variant="secondary" disabled={disabled} onClick={onDrop}>
            Remove unsupported settings
          </Button>
        </div>
      )}
    </Panel>
  )
}

function TitlesPanel({
  settings,
  errors,
  maximum,
  disabled,
  onChange,
}: {
  readonly settings: PatcherSettings
  readonly errors: Readonly<Record<string, string>>
  readonly maximum: number
  readonly disabled: boolean
  readonly onChange: (settings: PatcherSettings) => void
}) {
  const replace = (index: number, title: PatcherTitle) =>
    onChange({
      ...settings,
      titles: settings.titles.map((current, position) =>
        position === index ? title : current,
      ),
    })
  return (
    <Panel>
      <div className="flex flex-col gap-3">
        <h3 className="font-semibold">Titles and who updates them</h3>
        <p>
          Name each title by its label. Only a reviewed label you deliver runs;
          the upstream label catalogue is never downloaded.
        </p>
        {settings.titles.length === 0 ? <p>No title is selected.</p> : null}
        {settings.titles.map((title, index) => (
          <fieldset
            key={index}
            className="flex flex-wrap gap-3"
            disabled={disabled}
          >
            <legend className="sr-only">Title {index + 1}</legend>
            <Field
              id={`patcher-title-${index}`}
              label="Label"
              error={errors[`title:${index}`]}
            >
              <input
                type="text"
                autoComplete="off"
                value={title.label}
                onChange={(event) =>
                  replace(index, { ...title, label: event.currentTarget.value })
                }
              />
            </Field>
            <Field id={`patcher-owner-${index}`} label="Updated by">
              <NativeSelect
                value={title.managedBy}
                onChange={(event) =>
                  replace(
                    index,
                    event.currentTarget.value === 'other'
                      ? {
                          label: title.label,
                          managedBy: 'other',
                          install: '',
                          delayDays: null,
                        }
                      : {
                          label: title.label,
                          managedBy: 'patcher',
                          install: 'update',
                          delayDays: null,
                        },
                  )
                }
              >
                <option value="patcher">Third-Party-Patcher</option>
                <option value="other">Something else: leave it alone</option>
              </NativeSelect>
            </Field>
            {title.managedBy === 'other' ? null : (
              <>
                <Field id={`patcher-install-${index}`} label="What it does">
                  <NativeSelect
                    value={title.install}
                    onChange={(event) => {
                      const install = installLabels.find(
                        ([value]) => value === event.currentTarget.value,
                      )?.[0]
                      if (install !== undefined)
                        replace(index, { ...title, install })
                    }}
                  >
                    {installLabels.map(([value, label]) => (
                      <option key={value} value={value}>
                        {label}
                      </option>
                    ))}
                  </NativeSelect>
                </Field>
                <Field
                  id={`patcher-delay-${index}`}
                  label="Own delay (days)"
                  hint="Empty uses the profile's delay."
                >
                  <input
                    type="number"
                    min={0}
                    max={90}
                    value={title.delayDays ?? ''}
                    onChange={(event) =>
                      replace(index, {
                        ...title,
                        delayDays:
                          event.currentTarget.value === ''
                            ? null
                            : Number(event.currentTarget.value),
                      })
                    }
                  />
                </Field>
              </>
            )}
            <Button
              variant="ghost"
              disabled={disabled}
              onClick={() =>
                onChange({
                  ...settings,
                  titles: settings.titles.filter(
                    (_, position) => position !== index,
                  ),
                })
              }
            >
              Remove {title.label === '' ? 'title' : title.label}
            </Button>
          </fieldset>
        ))}
        <div>
          <Button
            variant="secondary"
            icon="plus"
            disabled={disabled || settings.titles.length >= maximum}
            onClick={() =>
              onChange({
                ...settings,
                titles: [
                  ...settings.titles,
                  {
                    label: '',
                    managedBy: 'patcher',
                    install: 'update',
                    delayDays: null,
                  },
                ],
              })
            }
          >
            Add title
          </Button>
        </div>
      </div>
    </Panel>
  )
}

function OpenWorkPanel({
  settings,
  disabled,
  onChange,
}: {
  readonly settings: PatcherSettings
  readonly disabled: boolean
  readonly onChange: (settings: PatcherSettings) => void
}) {
  const current = openWorkChoices.find(([id]) => id === settings.openWork)
  return (
    <Panel>
      <Field
        id="patcher-open-work"
        label="What you promise employees about open apps"
        hint={`${current?.[2] ?? ''} The settings below are checked against this before anything is published.`}
      >
        <NativeSelect
          value={settings.openWork}
          disabled={disabled}
          onChange={(event) => {
            const openWork = openWorkChoices.find(
              ([id]) => id === event.currentTarget.value,
            )?.[0]
            if (openWork !== undefined) onChange({ ...settings, openWork })
          }}
        >
          {openWorkChoices.map(([id, label]) => (
            <option key={id} value={id}>
              {label}
            </option>
          ))}
        </NativeSelect>
      </Field>
    </Panel>
  )
}

function ControlGroup({
  label,
  controls,
  settings,
  errors,
  disabled,
  onChange,
}: {
  readonly label: string
  readonly controls: readonly PatcherControl[]
  readonly settings: PatcherSettings
  readonly errors: Readonly<Record<string, string>>
  readonly disabled: boolean
  readonly onChange: (settings: PatcherSettings) => void
}) {
  const shown = controls.filter((control) => controlApplies(control, settings))
  const hidden = controls.filter(
    (control) => !controlApplies(control, settings),
  )
  if (controls.length === 0) return null
  return (
    <Panel>
      <div className="flex flex-col gap-3" role="group" aria-label={label}>
        <h3 className="font-semibold">{label}</h3>
        {shown.some(({ key }) => key === 'DeadlineDaysHard') ? (
          <p>
            {settings.values.MonthlyPatchingCadenceEnabled === true
              ? 'When updates are waiting to install, deadlines count from this month’s patch day. Before that day, neither deadline is active.'
              : 'Deadlines count from when the patcher first finds updates waiting to install on each Mac, not from when an update was released.'}
          </p>
        ) : null}
        {shown.map((control) => (
          <ControlField
            key={control.key}
            control={control}
            value={settings.values[control.key]}
            error={errors[control.key]}
            disabled={disabled}
            onChange={(value) =>
              onChange({
                ...settings,
                values: { ...settings.values, [control.key]: value },
              })
            }
          />
        ))}
        {hidden.length === 0 ? null : (
          <details>
            <summary>
              {hidden.length} {hidden.length === 1 ? 'setting' : 'settings'}{' '}
              with no effect now
            </summary>
            <FactList
              label={`${label}: settings with no effect`}
              items={hidden.map((control) => ({
                key: control.key,
                label: control.label,
                value: control.whenUnmet,
              }))}
            />
          </details>
        )}
      </div>
    </Panel>
  )
}

function ControlField({
  control,
  value,
  error,
  disabled,
  onChange,
}: {
  readonly control: PatcherControl
  readonly value: PatcherValue | undefined
  readonly error: string | undefined
  readonly disabled: boolean
  readonly onChange: (value: PatcherValue) => void
}) {
  const id = `patcher-${control.key}`
  const label =
    control.unit === '' ? control.label : `${control.label} (${control.unit})`
  const hint = control.help === '' ? undefined : control.help
  if (control.kind === 'boolean' || control.kind === 'choice') {
    const choices =
      control.kind === 'boolean'
        ? [
            { value: true, label: 'On' },
            { value: false, label: 'Off' },
          ]
        : control.choices
    return (
      <Field id={id} label={label} hint={hint} error={error}>
        <NativeSelect
          value={choices.findIndex((choice) => choice.value === value)}
          disabled={disabled}
          onChange={(event) => {
            const choice = choices[Number(event.currentTarget.value)]
            if (choice !== undefined) onChange(choice.value)
          }}
        >
          {choices.map((choice, index) => (
            <option key={String(choice.value)} value={index}>
              {choice.label}
            </option>
          ))}
        </NativeSelect>
      </Field>
    )
  }
  if (control.kind === 'integer')
    return (
      <Field
        id={id}
        label={label}
        hint={`${hint === undefined ? '' : `${hint} `}From ${control.minimum} to ${control.maximum}.`}
        error={error}
      >
        <input
          type="number"
          min={control.minimum ?? undefined}
          max={control.maximum ?? undefined}
          value={Number.isFinite(value) ? Number(value) : ''}
          disabled={disabled}
          onChange={(event) =>
            onChange(
              event.currentTarget.value === ''
                ? Number.NaN
                : Number(event.currentTarget.value),
            )
          }
        />
      </Field>
    )
  return (
    <Field id={id} label={label} hint={hint} error={error}>
      <input
        type="text"
        autoComplete="off"
        value={typeof value === 'string' ? value : ''}
        disabled={disabled}
        onChange={(event) => onChange(event.currentTarget.value)}
      />
    </Field>
  )
}

function PayloadPanel({
  settings,
  disabled,
  onChange,
}: {
  readonly settings: PatcherSettings
  readonly disabled: boolean
  readonly onChange: (settings: PatcherSettings) => void
}) {
  return (
    <Panel>
      <div className="flex flex-col gap-3">
        <h3 className="font-semibold">Optional profiles</h3>
        <Field
          id="patcher-notifier"
          label="Manage the patcher's notifications"
          hint="Allows them and stops employees turning them off. Included only while a setting uses notifications."
        >
          <NativeSelect
            value={settings.notifierProfile ? 'on' : 'off'}
            disabled={disabled}
            onChange={(event) =>
              onChange({
                ...settings,
                notifierProfile: event.currentTarget.value === 'on',
              })
            }
          >
            <option value="on">On</option>
            <option value="off">Off</option>
          </NativeSelect>
        </Field>
        <Field
          id="patcher-access"
          label="Let Available Software manage other apps"
          hint={
            offersTitles(settings)
              ? 'Grants the App Management privacy permission, so it may update and delete other apps.'
              : 'Only used when a title is offered in Available Software.'
          }
        >
          <NativeSelect
            value={settings.availableSoftwareAccess ? 'on' : 'off'}
            disabled={disabled}
            onChange={(event) =>
              onChange({
                ...settings,
                availableSoftwareAccess: event.currentTarget.value === 'on',
              })
            }
          >
            <option value="off">Off</option>
            <option value="on">On</option>
          </NativeSelect>
        </Field>
      </div>
    </Panel>
  )
}

const severityWords = {
  invalid: 'Cannot be saved',
  blocking: 'Cannot be published',
  note: 'Good to know',
} as const

function IssueList({ issues }: { readonly issues: readonly PatcherIssue[] }) {
  if (issues.length === 0) return null
  return (
    <ul data-testid="patcher-issues" className="flex flex-col gap-2">
      {issues.map((issue) => (
        <li key={`${issue.code}:${issue.field}`}>
          <strong>{severityWords[issue.severity]}:</strong> {issue.message}
        </li>
      ))}
    </ul>
  )
}

const payloadNames: Readonly<Record<string, string>> = {
  preferences: 'Patcher settings',
  notifications: 'Notifications',
  'available-software-access': 'Available Software access',
}

function PreviewPanel({ preview }: { readonly preview: PatcherPreview }) {
  return (
    <Panel>
      <div className="flex flex-col gap-4" data-testid="patcher-preview">
        <h3 className="font-semibold">Preview</h3>
        <p>This shows proposed settings, not permissions on a device.</p>
        <IssueList issues={preview.issues} />
        {preview.rendered === null
          ? null
          : preview.rendered.profiles.map((profile) => (
              <section
                key={profile.payload}
                aria-label={payloadNames[profile.payload] ?? profile.payload}
                className="flex flex-col gap-2"
              >
                <h4 className="font-semibold">
                  {payloadNames[profile.payload] ?? profile.payload}{' '}
                  <Badge>
                    {profile.included ? 'Included' : 'Not included'}
                  </Badge>
                </h4>
                <FactList
                  label={`${profile.payload} profile`}
                  items={[
                    { label: 'Applies', value: profile.applies },
                    { label: 'Identifier', value: profile.identifier },
                    { label: 'Payload type', value: profile.payloadType },
                    ...profile.access.map((access) => ({
                      key: access,
                      label: profile.included
                        ? 'Proposed permission'
                        : 'Potential permission if enabled',
                      value: access,
                    })),
                  ]}
                />
                <details>
                  <summary>
                    {profile.properties.length}{' '}
                    {profile.properties.length === 1 ? 'key' : 'keys'}
                  </summary>
                  <FactList
                    label={`${profile.payload} keys`}
                    items={profile.properties.map((property) => ({
                      key: property.key,
                      label: `${property.key} (${property.type})`,
                      value: showValue(property.value),
                    }))}
                  />
                </details>
              </section>
            ))}
        {preview.rendered === null ? null : (
          <>
            <p>
              Reviewed labels needed:{' '}
              {preview.rendered.managedLabels.length === 0
                ? 'none'
                : preview.rendered.managedLabels.join(', ')}
              .
            </p>
            <details>
              <summary>
                {preview.rendered.omissions.length} upstream keys left out
              </summary>
              <FactList
                label="Keys left out"
                items={preview.rendered.omissions.map(({ key, reason }) => ({
                  key,
                  label: key,
                  value: reason,
                }))}
              />
            </details>
          </>
        )}
      </div>
    </Panel>
  )
}

function HistoryPanel({
  view,
  lastKnown,
  saveRecovery,
  busy,
  onOpen,
  onCompare,
}: {
  readonly view: PatcherView
  readonly lastKnown: WritesAwaitingRead
  readonly saveRecovery: string | null
  readonly busy: boolean
  readonly onOpen: (revision: number) => void
  readonly onCompare: (from: number, to: number) => void
}) {
  const published = view.publications[0]?.revision
  return (
    <Panel>
      <div className="flex flex-col gap-3" data-testid="patcher-revisions">
        <h3 className="font-semibold">Revisions</h3>
        {lastKnown.save === undefined ? null : (
          <p>
            <Badge tone="warn">Last known</Badge>{' '}
            {lastKnown.save.warning === null
              ? 'Refresh to see the saved revision.'
              : 'A revision may have been saved since this was read.'}
          </p>
        )}
        {lastKnown.publish === undefined ? null : (
          <p>
            <Badge tone="warn">Last known</Badge>{' '}
            {lastKnown.publish.warning === null
              ? 'Refresh to see the confirmed publication.'
              : 'The published revision may have changed since this was read.'}
          </p>
        )}
        {saveRecovery === null ? null : <p>{saveRecovery}</p>}
        {view.revisions.length === 0 ? (
          <p>
            {lastKnown.save === undefined
              ? 'No revision has been saved.'
              : 'No revision was listed at the last read.'}
          </p>
        ) : (
          <Table
            caption="Saved revisions, newest first"
            rowKey={(row) => row.id}
            rows={view.revisions.map((revision) => ({
              ...revision,
              id: String(revision.revision),
            }))}
            columns={[
              {
                key: 'revision',
                header: 'Revision',
                render: (row) => (
                  <>
                    {row.revision}{' '}
                    {row.revision === published ? (
                      <Badge>
                        {lastKnown.publish === undefined
                          ? 'Published'
                          : 'Last known published'}
                      </Badge>
                    ) : null}
                  </>
                ),
              },
              {
                key: 'release',
                header: 'Release',
                render: (row) => row.release,
              },
              {
                key: 'savedAt',
                header: 'Saved',
                render: (row) => (
                  <Timestamp value={{ kind: 'rfc3339', value: row.savedAt }} />
                ),
              },
              {
                key: 'id',
                header: 'Actions',
                render: (row) => (
                  <div className="flex flex-wrap gap-2">
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={busy}
                      onClick={() => onOpen(row.revision)}
                    >
                      Open revision {row.revision}
                    </Button>
                    {row.revision > 1 ? (
                      <Button
                        variant="ghost"
                        size="sm"
                        disabled={busy}
                        onClick={() =>
                          onCompare(row.revision - 1, row.revision)
                        }
                      >
                        Compare {row.revision} with {row.revision - 1}
                      </Button>
                    ) : null}
                    {published !== undefined && published !== row.revision ? (
                      <Button
                        variant="ghost"
                        size="sm"
                        disabled={busy}
                        onClick={() => onCompare(published, row.revision)}
                      >
                        Compare {row.revision} with{' '}
                        {lastKnown.publish === undefined
                          ? 'published'
                          : 'last known published'}
                      </Button>
                    ) : null}
                  </div>
                ),
              },
            ]}
          />
        )}
        {view.revisionsTruncated ? (
          <p>Older revisions are not listed.</p>
        ) : null}
      </div>
    </Panel>
  )
}

function ComparisonPanel({
  from,
  to,
  controls,
}: {
  readonly from: PatcherRevision
  readonly to: PatcherRevision
  readonly controls: readonly PatcherControl[]
}) {
  const changes = compareRevisions(from.preview, to.preview, controls)
  return (
    <Panel>
      <div className="flex flex-col gap-3" data-testid="patcher-comparison">
        <h3 className="font-semibold">
          Revision {from.revision} to {to.revision}
        </h3>
        {changes.length === 0 ? (
          <p>The two revisions are the same.</p>
        ) : (
          <FactList
            label="Changes"
            items={changes.map((change) => ({
              key: change.what,
              label: change.what,
              value: `${change.from} to ${change.to}`,
            }))}
          />
        )}
      </div>
    </Panel>
  )
}

const dispositionWords = {
  control: 'Set on this page',
  titles: 'Set by the selected titles',
  fixed: 'Fixed',
  excluded: 'Left out',
} as const

function MappingPanel({
  releases,
}: {
  readonly releases: readonly PatcherRelease[]
}) {
  return (
    <Panel>
      {releases.map((release) => (
        <details key={release.tag}>
          <summary>
            How every upstream key in {release.tag} is treated (
            {release.keys.length})
          </summary>
          <FactList
            label={`Keys in ${release.tag}`}
            items={[
              { label: 'Upstream revision', value: release.revision },
              { label: 'Package SHA-256', value: release.packageSha256 },
              ...release.keys.map((key) => ({
                key: key.key,
                label: key.key,
                value:
                  key.reason === ''
                    ? dispositionWords[key.disposition]
                    : `${dispositionWords[key.disposition]}. ${key.reason}`,
              })),
            ]}
          />
        </details>
      ))}
    </Panel>
  )
}
