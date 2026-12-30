import { NativeSelect } from '@m7kni/ui'
import { Fragment, useId, useState } from 'react'
import { Link } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Badge, Button, CreateDialog, Field } from '../../components'
import { useConsoleQuery } from '../../lib/use-console-query'
import { HomebrewPathWarning } from '../managed-scripts/RootScriptWarnings'
import { ScriptRevisionContent } from '../managed-scripts/ScriptRevisionContent'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import {
  createManagedScriptsApiClient,
  formatDurationMilliseconds,
  type ManagedScriptRevision,
  type ManagedScriptsApiClient,
  type ManagedScriptSummary,
} from '../managed-scripts/managed-scripts-api'
import type {
  DeliveryRoute,
  ItemScript,
  ItemScriptChoice,
  ItemScriptChoices,
  ItemScripts,
} from './package-catalogue-api'

// The library scripts that run around a package on each Mac (issue 2944). Choosing a script approves the exact version shown.

export type ScriptLibrary = Pick<ManagedScriptsApiClient, 'list' | 'get'>

const defaultLibrary = createManagedScriptsApiClient()

const stages = [
  {
    key: 'preInstall',
    label: 'Before install',
    hint: 'The package is sent only after this script ends with exit code 0.',
  },
  {
    key: 'postInstall',
    label: 'After install',
    hint: 'Runs after inventory shows the new version.',
  },
  {
    key: 'uninstall',
    label: 'Uninstall',
    hint: "Removes the app. Runs only when someone chooses Uninstall on a Mac's page.",
  },
] as const
type Stage = (typeof stages)[number]['key']

interface Draft {
  /** Each value names a script and its version, or is empty for no script. */
  readonly chosen: Readonly<Record<Stage, string>>
  readonly library: readonly ManagedScriptSummary[]
}

const choiceValue = (script: ItemScript | null | undefined) =>
  script ? `${script.scriptId}:${script.approvedRevision}` : ''

function parseChoice(value: string): ItemScriptChoice | null {
  const [scriptId, revision] = value.split(':')
  return scriptId === undefined || scriptId === ''
    ? null
    : { scriptId, revision: Number(revision) }
}

function eligible(script: ManagedScriptSummary) {
  return script.archivedAt === null && script.executionContext === 'root'
}

function usePreview(draft: Draft | null, stage: Stage, library: ScriptLibrary) {
  const value = draft?.chosen[stage] ?? ''
  return useConsoleQuery<ManagedScriptRevision | null>({
    key: value,
    load: async (signal) => {
      const choice = parseChoice(value)
      if (!draft || !choice) return null
      const { scriptId, revision } = choice
      const script = await library.get(scriptId, signal)
      const selected = script.revisions.find(
        (item) => item.revision === revision,
      )
      if (
        script.id !== scriptId ||
        selected?.executionContext !== 'root' ||
        typeof selected.body !== 'string' ||
        !Array.isArray(selected.parameters)
      ) {
        throw new Error('Selected script version unavailable')
      }
      return selected
    },
  })
}

function ScriptPreview({
  preview,
  choice,
}: {
  readonly preview: ReturnType<typeof usePreview>
  readonly choice: ItemScriptChoice
}) {
  const { state, reload } = preview
  if (state.status === 'loading')
    return <p role="status">Loading version {choice.revision}…</p>
  if (state.status !== 'ready' || !state.data)
    return (
      <div role="alert">
        <p>
          Could not read version {choice.revision}. Check your access or choose
          another script.
        </p>
        <Button type="button" variant="secondary" onClick={reload}>
          Try again
        </Button>
      </div>
    )
  const revision = state.data
  return (
    <div>
      <p>
        <Link
          to={consoleHref('managed-script-detail', {
            scriptId: choice.scriptId,
          })}
          target="_blank"
          rel="noopener noreferrer"
        >
          Open script in library
        </Link>{' '}
        · version {revision.revision} · <code>{revision.interpreter}</code> ·
        time-out {formatDurationMilliseconds(revision.timeoutMilliseconds)}
      </p>
      <HomebrewPathWarning
        runAs={revision.executionContext}
        texts={[
          ...(revision.body === undefined ? [] : [revision.body]),
          ...revision.parameters.map((parameter) => parameter.value),
        ]}
      />
      <ScriptRevisionContent revision={revision} />
    </div>
  )
}

function scriptOptions(
  library: readonly ManagedScriptSummary[],
  current: ItemScript | null | undefined,
) {
  const options = library.filter(eligible).map((script) => ({
    value: `${script.id}:${script.latestRevision}`,
    label: `${script.name}, version ${script.latestRevision}`,
  }))
  // An approval that is out of date stays selected until someone changes it.
  const approved = choiceValue(current)
  if (current && !options.some(({ value }) => value === approved))
    options.unshift({
      value: approved,
      label: `${current.name}, version ${current.approvedRevision} (attached now)`,
    })
  return options
}

export function CatalogueScriptsSection({
  scripts,
  route,
  canChange,
  failure,
  save,
  library = defaultLibrary,
}: {
  readonly scripts: ItemScripts | undefined
  readonly route: DeliveryRoute
  readonly canChange: boolean
  readonly failure: (cause: unknown) => string
  readonly save: (choices: ItemScriptChoices) => Promise<void>
  readonly library?: ScriptLibrary
}) {
  const id = useId()
  return (
    <section aria-labelledby={`${id}-heading`}>
      <h3 id={`${id}-heading`}>Scripts</h3>
      {stages.map(({ key, label }) => (
        <p key={key}>
          {label}: <AttachedScript script={scripts?.[key] ?? null} />
        </p>
      ))}
      {scripts === undefined ? null : (
        <p>
          Every install of this item runs the first two scripts as root:
          assigned, one-off or from self-service. Nothing uninstalls on its own.
        </p>
      )}
      {route !== 'command' ? (
        <p>
          Only the install command route can run scripts. On the other routes
          the Mac installs without asking BrewMDM first.
        </p>
      ) : canChange ? (
        <ScriptEditor
          scripts={scripts}
          failure={failure}
          library={library}
          save={save}
        />
      ) : null}
    </section>
  )
}

function ScriptEditor({
  scripts,
  failure,
  library,
  save,
}: {
  readonly scripts: ItemScripts | undefined
  readonly failure: (cause: unknown) => string
  readonly library: ScriptLibrary
  readonly save: (choices: ItemScriptChoices) => Promise<void>
}) {
  const id = useId()
  const [draft, setDraft] = useState<Draft | null>(null)
  const previews = {
    preInstall: usePreview(draft, 'preInstall', library),
    postInstall: usePreview(draft, 'postInstall', library),
    uninstall: usePreview(draft, 'uninstall', library),
  }
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const attached = {
    preInstall: choiceValue(scripts?.preInstall),
    postInstall: choiceValue(scripts?.postInstall),
    uninstall: choiceValue(scripts?.uninstall),
  }
  const open = async () => {
    if (busy) return
    setBusy(true)
    setError(null)
    try {
      const { items } = await library.list()
      setDraft({ chosen: attached, library: items })
    } catch {
      setError('The script library could not be read. Nothing changed.')
    } finally {
      setBusy(false)
    }
  }
  const canSave =
    draft !== null &&
    stages.some(({ key }) => draft.chosen[key] !== attached[key]) &&
    stages.every(
      ({ key }) =>
        draft.chosen[key] === attached[key] ||
        draft.chosen[key] === '' ||
        (previews[key].state.status === 'ready' &&
          previews[key].state.data !== null),
    )
  const submit = async () => {
    if (busy || !canSave || draft === null) return
    setBusy(true)
    setError(null)
    try {
      await save({
        preInstall: parseChoice(draft.chosen.preInstall),
        postInstall: parseChoice(draft.chosen.postInstall),
        uninstall: parseChoice(draft.chosen.uninstall),
      })
      setDraft(null)
    } catch (cause) {
      setError(failure(cause))
    } finally {
      setBusy(false)
    }
  }
  return (
    <>
      <Button
        variant="secondary"
        disabled={busy && draft === null}
        onClick={() => void open()}
      >
        Change scripts
      </Button>
      {draft === null && error !== null ? <p role="alert">{error}</p> : null}
      <CreateDialog
        open={draft !== null}
        title="Change scripts"
        submitLabel="Approve and save"
        submitDisabled={!canSave}
        busy={busy}
        error={error}
        onClose={() => {
          setDraft(null)
          setError(null)
        }}
        onSubmit={() => void submit()}
      >
        <p>Only active scripts that run as root are available for packages.</p>
        {draft && !draft.library.some(eligible) ? (
          <p>
            No eligible scripts.{' '}
            <Link to={consoleHref('managed-scripts')}>
              Open the script library
            </Link>
          </p>
        ) : null}
        {draft === null
          ? null
          : stages.map(({ key, label, hint }) => {
              const choice = parseChoice(draft.chosen[key])
              return (
                <Fragment key={key}>
                  <Field id={`${id}-${key}`} label={label} hint={hint}>
                    <NativeSelect
                      value={draft.chosen[key]}
                      disabled={busy}
                      onChange={(event) =>
                        setDraft({
                          ...draft,
                          chosen: {
                            ...draft.chosen,
                            [key]: event.target.value,
                          },
                        })
                      }
                    >
                      <option value="">No script</option>
                      {scriptOptions(draft.library, scripts?.[key]).map(
                        (option) => (
                          <option key={option.value} value={option.value}>
                            {option.label}
                          </option>
                        ),
                      )}
                    </NativeSelect>
                  </Field>
                  {choice && (
                    <ScriptPreview choice={choice} preview={previews[key]} />
                  )}
                </Fragment>
              )
            })}
        <p>
          You approve the exact version you choose. A script can change anything
          on the Mac, so read it first. If someone changes the script later, no
          package is sent until the new version is approved here.
        </p>
      </CreateDialog>
    </>
  )
}

function AttachedScript({ script }: { readonly script: ItemScript | null }) {
  const session = useCapabilities()
  if (script === null) return 'None'
  return (
    <>
      {consoleLinkVisible('managed-script-detail', session) ? (
        <Link
          to={consoleHref('managed-script-detail', {
            scriptId: script.scriptId,
          })}
        >
          {script.name}
        </Link>
      ) : (
        script.name
      )}
      , version {script.approvedRevision}{' '}
      {script.state === 'approved' ? (
        <Badge tone="success">Approved</Badge>
      ) : script.state === 'archived' ? (
        <>
          <Badge tone="warn">Archived</Badge> No package is sent. Choose another
          script or remove this one.
        </>
      ) : (
        <>
          <Badge tone="warn">Script changed</Badge> No package is sent until
          someone approves version {script.latestRevision}.
        </>
      )}
    </>
  )
}
