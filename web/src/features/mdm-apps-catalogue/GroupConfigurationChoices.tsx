import { NativeSelect } from '@m7kni/ui'
import { useId, useState } from 'react'
import { Button, Field } from '../../components'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  sameGroups,
  type GroupOption,
} from '../library-assignments/group-directory'
import { readLibrary } from '../mdm-configuration/builder-client'
import {
  assignmentFor,
  credentialKinds,
  type AppsCatalogueAPI,
  type CredentialKind,
  type CredentialReference,
  type GroupConfigurationEdit,
  type GroupLibraryConfiguration,
  type SavedCredentialReference,
} from './apps-catalogue-api'
import type { AssetKey } from './AppsCataloguePage'

const credentialTypes: Readonly<Record<string, CredentialKind | undefined>> = {
  'com.apple.asset.credential.userpassword': 'password',
  'com.apple.asset.credential.identity': 'identity',
  'com.apple.asset.credential.scep': 'identity',
  'com.apple.asset.credential.acme': 'identity',
  'com.apple.asset.credential.certificate': 'certificate',
}
const kindLabels: Record<CredentialKind, string> = {
  password: 'Password',
  identity: 'Identity',
  certificate: 'Certificate',
}

type CredentialOption = Omit<CredentialReference, 'identifier'> & {
  label: string
}

export function GroupConfigurationChoices({
  api,
  asset,
  bundle,
  groups,
  assigned,
  disabled,
  refresh,
  drafts,
  onChange,
}: {
  readonly api: AppsCatalogueAPI
  readonly asset: AssetKey
  readonly bundle: string
  readonly groups: readonly GroupOption[]
  readonly assigned: readonly string[]
  readonly disabled: boolean
  readonly refresh: number
  readonly drafts: ReadonlyMap<string, GroupConfigurationEdit>
  readonly onChange: (edit: GroupConfigurationEdit) => void
}) {
  const groupField = useId()
  const [selected, setSelected] = useState('')
  const group = groups.find(({ id }) => id === selected) ?? groups[0]
  const assignment = useConsoleQuery({
    key: JSON.stringify([
      asset.unitId,
      asset.adamId,
      asset.pricingParam,
      refresh,
    ]),
    load: async () => assignmentFor(await api.readAssignments(true), asset),
  })
  const library = useConsoleQuery({
    key: `credential-library:${refresh}`,
    load: readLibrary,
  })
  const snapshot =
    assignment.state.status === 'ready' && !assignment.state.refreshing
      ? assignment.state.data
      : null
  const rosterMatches =
    snapshot !== null &&
    sameGroups(
      snapshot.groups.map(({ groupId }) => groupId),
      assigned,
    )
  const saved = snapshot?.groups.find(({ groupId }) => groupId === group?.id)
  const selection = saved?.selection
  const ready =
    rosterMatches && (saved === undefined || selection !== undefined)
  const libraryRead =
    library.state.status === 'ready' && !library.state.refreshing
      ? library.state.data
      : null
  const assets =
    libraryRead?.items.flatMap((item): CredentialOption[] => {
      const kind =
        item.type !== null && Object.hasOwn(credentialTypes, item.type)
          ? credentialTypes[item.type]
          : undefined
      return item.kind === 'declaration' &&
        item.class === 'asset' &&
        item.worst !== 'RETIRED' &&
        kind !== undefined
        ? [
            {
              kind,
              declarationId: item.id,
              revisionId: item.revisionId,
              label: item.name
                ? `${item.name} (${item.identifier})`
                : item.identifier,
            },
          ]
        : []
    }) ?? []
  return (
    <>
      <p>
        Choose Library coverage and credential references for each selected
        group. These choices record intent only. They do not confirm app
        installation or configuration delivery.
      </p>
      <p>
        Removing an app group leaves its Library configuration coverage in
        place. To clear that coverage, save the clear choice before removing the
        group. Other groups and direct assignments still apply.
      </p>
      {assignment.state.status === 'loading' ||
      (assignment.state.status === 'ready' && assignment.state.refreshing) ? (
        <p role="status">Loading saved configuration choices.</p>
      ) : !rosterMatches ? (
        <p role="alert">
          Current configuration choices could not be read for this assignment.
          Refresh the page’s assignments if the groups changed.{' '}
          <Button variant="outline" size="sm" onClick={assignment.reload}>
            Retry configuration choices
          </Button>
        </p>
      ) : null}
      {group === undefined ? (
        <p>Select a group above to choose a configuration.</p>
      ) : (
        <>
          <Field id={groupField} label="Configuration group">
            <NativeSelect
              value={group.id}
              disabled={disabled || !rosterMatches}
              onChange={(event) => setSelected(event.target.value)}
            >
              {groups.map(({ id, name }) => (
                <option key={id} value={id}>
                  {name}
                </option>
              ))}
            </NativeSelect>
          </Field>
          {ready ? (
            (() => {
              const target = group.id
              const draft: GroupConfigurationEdit = drafts.get(target) ?? {
                groupId: target,
                ...(selection === undefined
                  ? {}
                  : { assignmentId: selection.assignmentId }),
              }
              const updateConfiguration = (
                configuration: GroupLibraryConfiguration | undefined,
              ) => {
                const next = { ...draft }
                if (configuration === undefined) delete next.configuration
                else next.configuration = configuration
                onChange(next)
              }
              return (
                <div key={target}>
                  {saved === undefined ? (
                    <NewGroupLibraryChoice
                      api={api}
                      bundle={bundle}
                      groupId={target}
                      refresh={refresh}
                      draft={draft.configuration}
                      disabled={disabled}
                      onChange={updateConfiguration}
                    />
                  ) : selection?.configuration !== undefined &&
                    selection.configuration.bundleIdentifier !== bundle ? (
                    <p role="alert">
                      The configuration bundle no longer matches the recorded
                      app. Refresh before making a Library choice.
                    </p>
                  ) : (
                    <LibraryChoice
                      current={selection?.configuration ?? null}
                      draft={draft.configuration}
                      disabled={disabled}
                      onChange={updateConfiguration}
                    />
                  )}
                  {library.state.status === 'error' ||
                  library.state.status === 'partial' ? (
                    <p role="alert">
                      Credential assets could not be loaded. Saved references
                      can be kept or cleared.{' '}
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={library.reload}
                      >
                        Retry credential assets
                      </Button>
                    </p>
                  ) : libraryRead?.status === 'partial' ? (
                    <p role="status">
                      Only some Library assets could be listed.
                    </p>
                  ) : libraryRead === null ? (
                    <p role="status">Loading credential assets.</p>
                  ) : null}
                  <CredentialChoices
                    options={assets}
                    optionsReady={libraryRead !== null}
                    refs={
                      draft.credentialRefs ?? selection?.credentialRefs ?? []
                    }
                    disabled={disabled}
                    onChange={(credentialRefs) =>
                      onChange({ ...draft, credentialRefs })
                    }
                  />
                </div>
              )
            })()
          ) : rosterMatches ? (
            <p role="status">
              Configuration choices are not available for this group.
            </p>
          ) : null}
        </>
      )}
    </>
  )
}

async function readNewGroupChoice(
  api: AppsCatalogueAPI,
  bundle: string,
  groupId: string,
  signal: AbortSignal,
): Promise<GroupLibraryConfiguration | null> {
  let after = ''
  const revisions = new Set<string>()
  for (;;) {
    signal.throwIfAborted()
    const page = await api.readConfigurations(after)
    const revision = page.configurations.find(
      ({ bundleIdentifier }) => bundleIdentifier === bundle,
    )?.revision
    if (revision !== undefined) {
      let afterId = ''
      const targets = new Set<string>()
      for (;;) {
        signal.throwIfAborted()
        const coverage = await api.readConfigurationTargets(
          bundle,
          'assignments',
          afterId,
        )
        const assigned = coverage.items.find(
          ({ targetKind, targetId }) =>
            targetKind === 'group' && targetId === groupId,
        )
        if (assigned !== undefined)
          return {
            bundleIdentifier: bundle,
            revision,
            assigned: true,
            assignmentId: assigned.id,
          }
        if (coverage.next === undefined)
          return { bundleIdentifier: bundle, revision, assigned: false }
        if (targets.has(coverage.next)) throw ConsoleAPIError.invalidResponse()
        targets.add(coverage.next)
        afterId = coverage.next
      }
    }
    if (page.next === undefined) return null
    if (revisions.has(page.next)) throw ConsoleAPIError.invalidResponse()
    revisions.add(page.next)
    after = page.next
  }
}

function NewGroupLibraryChoice({
  api,
  bundle,
  groupId,
  refresh,
  draft,
  disabled,
  onChange,
}: {
  readonly api: AppsCatalogueAPI
  readonly bundle: string
  readonly groupId: string
  readonly refresh: number
  readonly draft: GroupLibraryConfiguration | undefined
  readonly disabled: boolean
  readonly onChange: (edit: GroupLibraryConfiguration | undefined) => void
}) {
  const query = useConsoleQuery({
    key: JSON.stringify([bundle, groupId, refresh]),
    load: (signal) => readNewGroupChoice(api, bundle, groupId, signal),
  })
  if (query.state.status === 'error' || query.state.status === 'partial')
    return (
      <p role="alert">
        The Library revision and group coverage could not be checked.{' '}
        <Button variant="outline" size="sm" onClick={query.reload}>
          Retry Library configuration
        </Button>
      </p>
    )
  if (query.state.status !== 'ready' || query.state.refreshing)
    return <p role="status">Checking Library configuration.</p>
  return (
    <LibraryChoice
      current={query.state.data}
      draft={draft}
      disabled={disabled}
      onChange={onChange}
    />
  )
}

function LibraryChoice({
  current,
  draft,
  disabled,
  onChange,
}: {
  readonly current: GroupLibraryConfiguration | null
  readonly draft: GroupLibraryConfiguration | undefined
  readonly disabled: boolean
  readonly onChange: (edit: GroupLibraryConfiguration | undefined) => void
}) {
  const id = useId()
  if (current === null && draft === undefined)
    return <p>No current Library configuration for this bundle.</p>
  return (
    <Field id={id} label="Library configuration">
      <NativeSelect
        value={
          draft === undefined ? 'keep' : draft.assigned ? 'assign' : 'clear'
        }
        disabled={disabled}
        onChange={(event) => {
          const value = event.target.value
          if (value === 'keep') onChange(undefined)
          if (current !== null && value === 'assign' && !current.assigned)
            onChange({ ...current, assigned: true })
          if (current?.assigned && value === 'clear')
            onChange({ ...current, assigned: false })
        }}
      >
        <option value="keep">
          {current?.assigned
            ? `Keep group coverage (revision ${current.revision})`
            : 'Leave coverage unchanged'}
        </option>
        {current?.assigned === false || draft?.assigned === true ? (
          <option value="assign" disabled={current?.assigned !== false}>
            Assign revision{' '}
            {draft?.assigned ? draft.revision : current?.revision}
          </option>
        ) : null}
        {current?.assigned || draft?.assigned === false ? (
          <option value="clear" disabled={current?.assigned !== true}>
            Clear this group’s Library coverage
          </option>
        ) : null}
      </NativeSelect>
    </Field>
  )
}

function CredentialChoices({
  options,
  optionsReady,
  refs,
  disabled,
  onChange,
}: {
  readonly options: readonly CredentialOption[]
  readonly optionsReady: boolean
  readonly refs: readonly SavedCredentialReference[]
  readonly disabled: boolean
  readonly onChange: (refs: readonly CredentialReference[]) => void
}) {
  const prefix = useId()
  const [kind, setKind] = useState<CredentialKind>('password')
  const [identifier, setIdentifier] = useState('')
  const [assetId, setAssetId] = useState('')
  const candidates = options.filter((asset) => asset.kind === kind)
  const chosen = candidates.find(
    ({ declarationId }) => declarationId === assetId,
  )
  const match = (ref: SavedCredentialReference) =>
    options.find(
      (asset) =>
        asset.declarationId === ref.declarationId &&
        asset.kind === ref.kind &&
        asset.revisionId === ref.revisionId,
    )
  const editable = (
    refs: readonly SavedCredentialReference[],
  ): refs is readonly CredentialReference[] =>
    refs.every((ref) => match(ref) !== undefined)
  const validIdentifier = identifier.trim() !== '' && !identifier.includes('\0')
  const duplicate = refs.some(
    (ref) => ref.kind === kind && ref.identifier === identifier,
  )
  return (
    <fieldset>
      <legend>Credential references</legend>
      <p>
        Use identifiers supplied by the app developer. The selected assets must
        already cover the group’s devices. No credential values are entered
        here.
      </p>
      {refs.length === 0 ? (
        <p>No credential references selected.</p>
      ) : (
        <>
          <ul>
            {refs.map((ref) => {
              const asset = match(ref)
              const remaining = refs.filter((item) => item !== ref)
              return (
                <li key={JSON.stringify([ref.kind, ref.identifier])}>
                  {ref.identifier} ({kindLabels[ref.kind]})
                  {asset !== undefined
                    ? ` - ${asset.label}`
                    : optionsReady || ref.revisionId === undefined
                      ? ' - unavailable reference'
                      : ''}{' '}
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={disabled || !editable(remaining)}
                    onClick={() => {
                      if (editable(remaining)) onChange(remaining)
                    }}
                  >
                    Remove reference {ref.identifier}
                  </Button>
                </li>
              )
            })}
          </ul>
          <Button
            variant="outline"
            size="sm"
            disabled={disabled}
            onClick={() => onChange([])}
          >
            Clear credential references
          </Button>
        </>
      )}
      {optionsReady && options.length === 0 ? (
        <p>No active typed credential declarations are available.</p>
      ) : null}
      {options.length > 0 ? (
        <>
          <Field id={`${prefix}-kind`} label="Credential type">
            <NativeSelect
              value={kind}
              disabled={disabled}
              onChange={(event) => {
                const picked = credentialKinds.find(
                  (kind) => kind === event.target.value,
                )
                if (picked !== undefined) {
                  setKind(picked)
                  setAssetId('')
                }
              }}
            >
              {credentialKinds.map((kind) => (
                <option key={kind} value={kind}>
                  {kindLabels[kind]}
                </option>
              ))}
            </NativeSelect>
          </Field>
          <Field id={`${prefix}-identifier`} label="App credential identifier">
            <input
              value={identifier}
              disabled={disabled}
              onChange={(event) => setIdentifier(event.target.value)}
            />
          </Field>
          <Field id={`${prefix}-asset`} label="Credential asset">
            <NativeSelect
              value={chosen?.declarationId ?? ''}
              disabled={disabled}
              onChange={(event) => setAssetId(event.target.value)}
            >
              <option value="">Choose an active declaration</option>
              {candidates.map((asset) => (
                <option key={asset.declarationId} value={asset.declarationId}>
                  {asset.label}
                </option>
              ))}
            </NativeSelect>
          </Field>
          {duplicate && (
            <p>That identifier is already selected for this credential type.</p>
          )}
          {refs.length !== 0 && !editable(refs) && (
            <p>Remove unavailable references before adding another.</p>
          )}
          <Button
            variant="secondary"
            disabled={
              disabled ||
              !validIdentifier ||
              duplicate ||
              chosen === undefined ||
              !editable(refs)
            }
            onClick={() => {
              if (
                chosen === undefined ||
                !validIdentifier ||
                duplicate ||
                !editable(refs)
              )
                return
              onChange([
                ...refs,
                {
                  kind,
                  identifier,
                  declarationId: chosen.declarationId,
                  revisionId: chosen.revisionId,
                },
              ])
              setIdentifier('')
              setAssetId('')
            }}
          >
            Add reference
          </Button>
        </>
      ) : null}
    </fieldset>
  )
}
