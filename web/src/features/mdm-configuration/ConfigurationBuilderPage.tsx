import { IdentifierMenu } from '../../components/identifier-menu'
import {
  useCallback,
  useEffect,
  useEffectEvent,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import { flushSync } from 'react-dom'
import {
  Button as PublishedButton,
  Input,
  Textarea,
  NativeSelect,
} from '@m7kni/ui'
import {
  PublishedGroupOverlap,
  SettingOverlapNotice,
  type PublishedOverlapTarget,
} from './SettingOverlapNotice'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router'
import { useCanAssignProfileToGroup } from './AssignProfileToGroup'
import { useCapabilities } from '../../auth/CapabilityContext'
import { currentProtectedRelayProof } from '../../auth/protected-relay-proof'
import { AuthClientError, createAuthClient } from '../../auth-client'
import { createOwnerApiClient, type MDMFleetEnrolment } from '../../admin-api'
import {
  Button,
  ErrorState,
  FactList,
  StatusWord,
  Table,
  Timestamp,
  Field,
} from '../../components'
import { schemaHelpText } from './schema-help'
import { DiscardChangesDialog } from '../../components/dialog'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { deviceCountText } from '../../lib/device-count-text'
import {
  getBuilderType,
  listBuilderTypes,
  readBuilderDocument,
  type BuilderSummary,
  type BuilderType,
} from '../mdm-declarations/builder-api'
import * as cohort from '../mdm-cohorts/cohort-api'
import { FileVaultEditor } from '../mdm-profiles/FileVaultEditor'
import { PPPCEditor } from '../mdm-profiles/PPPCEditor'
import {
  listDeclarationAssignments,
  listMDMDeclarations,
  type DeclarationAssignmentRow,
  type MDMDeclarationAssignment,
} from '../mdm-declarations/mdm-declarations-api'
import {
  assignBaselineDeclaration,
  importMDMProfile,
  replaceLibraryProfile,
  unassignBaselineDeclaration,
} from '../mdm-profiles/mdm-profiles-api'
import { useOwnHeading } from '../../components/page-header-slot'
import { NotFoundPage } from '../../app/NotFoundPage'
import {
  readLibrary,
  readLibraryEntry,
  readRevisions,
  type LibraryItem,
} from './builder-client'
import {
  groupsFailedMessage,
  conflictFallback,
  nameNeedsRepairMessage,
  editReadFailure,
  editBlockMessage,
  editMissingFailure,
  freshOwnerEditMessage,
  identifierTaken,
  loadFailedMessage,
  targetsUnknownMessage,
  capabilityMessage,
  assignPartialMessage,
  failedMessage,
  hostUnavailableMessage,
  pppcCapabilityMessage,
  saveFailure,
  withdrawFailure,
  withdrawNote,
  assetTooLarge,
  unsavedMessage,
  type SaveFailure,
} from './builder-errors'
import {
  assetUploadLimitsText,
  maximumAssetBytes,
  maximumUploadBytes,
  profilePlist,
  relayDeclarationType,
  saveDeclaration,
  saveGeneratedProfile,
  uploadDeclarationFile,
  type DeclarationClass,
  type ProfileIdentity,
} from './builder-save'
import {
  configurationReadCapability,
  NoConfigurationPermission,
  useLibrary,
} from './ConfigurationLibraryPage'
import {
  fieldDomId,
  GeneratedForm,
  initialPayload,
  organisationInfoType,
  parameterDomId,
} from './GeneratedForm'
import { managedAppType, managedAppSourceProblem } from './managed-app-version'
import { loadMDMOnlyEnrolments } from '../fleet/all-devices-sources'
import {
  currentValues,
  organisationSettings,
} from '../organisation/organisation'
import { createRuntimeSettingsApi } from '../runtime-settings/runtime-settings-api'
import {
  activatable,
  canDuplicateDeclaration,
  cohortKind,
  detailPath,
  devicesTruncatedNote,
  directTargetsRefusal,
  displayName,
  revisionText,
  shortType,
} from './library-presentation'
import {
  isManagementProperties,
  managementPropertiesType,
  managementPropertiesValid,
  managementPropertiesView,
  managementPropertySource,
} from './management-property-json'
import {
  changeText,
  managementPropertyChanges,
  payloadChanges,
} from './payload-diff'
import { DraftImpact } from './DraftImpact'
import { AgentBinariesNote } from './AgentBinariesNote'
import { AccountChangeNote } from './account-change'
import { CredentialAssetForm } from './CredentialAssetForm'
import {
  dataAssetType,
  isPublicDataAsset,
  publicDataAssetDraft,
  publicDataAssetReady,
  PublicDataAssetFields,
} from './PublicDataAssetFields'
import {
  RelayAuthenticationForm,
  relayEndpoints,
  relayHeaderProblem,
  type RelayHeaderDraft,
} from './RelayAuthenticationForm'
import {
  credentialAssetKinds,
  independentlyAssignable,
  carriesUpload,
  inlineAssetPayloadTypes,
  type CredentialValues,
} from './credential-asset-forms'
import { carriesSoftware, softwareSaveMessage } from './declaration-software'
import { RenameDeclaration } from './RenameDeclaration'
import { ReplaceAssetFile } from './ReplaceAssetFile'
import { ProfileDuplicateBuilder } from './ProfileDuplicateBuilder'
import {
  enrolmentDetail,
  enrolmentLabel,
  enrolmentMatches,
  EnrolmentsLoadFailure,
  MacEnrolmentSelect,
  type EnrolmentList,
} from './EnrolmentSelect'
import { RevisionHistory } from './revision-history'
import {
  maskSecrets,
  duplicateDeclarationPayload,
  attentionFields,
  draftSettingKeys,
  channels,
  osFloors,
} from './schema-facts'

import {
  fileVaultPayloadType,
  macStarters,
  type ConfigurationStarter,
} from './starters'
import {
  configurationTypeLabel,
  taskName,
  typeMatchesTaskSearch,
} from './task-picker'
import { ExceptionList } from '../mdm-cohorts/ExceptionList'
import { groupNamesLabel } from '../mdm-cohorts/cohort-view'
import { platformCheck, targetPlatforms } from './target-platforms'
import { AppBlockWorkspace } from './AppBlockWorkspace'
import { blockableBundleId, canDraftAppBlock } from './app-block'
import {
  AppManifestCatalogue,
  matchingAppManifests,
} from './AppManifestCatalogue'
import { LibraryProfileImport } from './LibraryProfileImport'
import {
  UnsavedQuery,
  UnsavedScope,
  useUnsavedChanges,
} from '../../components/unsaved-changes'

// Configuration builder (frozen frames BuilderPick, BuilderForm, BuilderPPPC,
// BuilderActivation, BuilderTargets, BuilderEdit, BuilderErrors). Saving uses
// the existing declaration save route and the profile intent route only.

const ownerApi = createOwnerApiClient()
const relayAuth = createAuthClient()
const runtimeSettingsApi = createRuntimeSettingsApi()

async function readOrganisationDefaults(signal: AbortSignal) {
  try {
    const view = await runtimeSettingsApi.read(signal)
    const settings = organisationSettings(view.settings)
    return settings === null ? undefined : currentValues(settings, {})
  } catch {
    // The Settings read is optional. Manual authoring must remain available.
    return undefined
  }
}
const pppcPayloadType = 'com.apple.TCC.configuration-profile-policy'
const activationType = 'com.apple.activation.simple'
// The server derives this declaration from what it supports and refuses a save.
const serverCapabilitiesType = 'com.apple.management.server-capabilities'
const declarationClasses: readonly DeclarationClass[] = [
  'configuration',
  'activation',
  'asset',
  'management',
]

type Step = 'pick' | 'configure' | 'targets'

type TargetDraft = {
  readonly devices?: readonly string[]
  readonly include: readonly string[]
  readonly exclude: readonly string[]
  readonly seeded?: string
  // Set by a tick on this step and cleared once published.
  readonly edited?: boolean
}

const emptyTargetDraft: TargetDraft = { include: [], exclude: [] }

// These parameters choose which workspace is mounted.
const workspaceIdentity = (query: URLSearchParams) =>
  ['blockApp', 'enrolment', 'duplicateProfile', 'duplicate', 'type', 'family']
    .map((key) => query.get(key) ?? '')
    .join('\n')

export function ConfigurationBuilderPage() {
  return (
    <UnsavedQuery value={workspaceIdentity}>
      <BuilderRoute />
    </UnsavedQuery>
  )
}

function BuilderRoute() {
  const [parameters] = useSearchParams()
  const { hasCapability, sessionIdentity } = useCapabilities()
  const scope = useMemo(
    () => ({ identity: sessionIdentity, key: crypto.randomUUID() }),
    [sessionIdentity],
  )
  if (!hasCapability(configurationReadCapability))
    return <NoConfigurationPermission />
  const bundleId = parameters.get('blockApp')
  if (bundleId !== null) {
    if (!canDraftAppBlock(hasCapability))
      return (
        <p role="alert">
          You do not have permission to publish app restrictions.
        </p>
      )
    if (!blockableBundleId(bundleId))
      return <p role="alert">A single app bundle ID is required.</p>
    const enrolmentId = parameters.get('enrolment')
    return (
      <AppBlockWorkspace
        key={JSON.stringify([scope.key, bundleId, enrolmentId])}
        bundleId={bundleId}
        enrolmentId={enrolmentId}
      />
    )
  }
  const profileCopy = parameters.get('duplicateProfile')
  if (profileCopy !== null) {
    if (!hasCapability('operations.create'))
      return <NoConfigurationPermission />
    return (
      <NewProfileCopy
        key={JSON.stringify([scope.key, profileCopy])}
        id={profileCopy}
      />
    )
  }
  return (
    <NewBuilderWorkspace
      key={workspaceIdentity(parameters)}
      initialFamily={parameters.get('family') ?? ''}
      duplicateId={parameters.get('duplicate') ?? undefined}
      initialTypeSearch={parameters.get('type') ?? ''}
    />
  )
}

function NewProfileCopy({ id }: { readonly id: string }) {
  const targets = useEnrolments()
  return <ProfileDuplicateBuilder id={id} targets={targets} />
}

function NewBuilderWorkspace({
  duplicateId,
  initialTypeSearch,
  initialFamily,
}: {
  readonly duplicateId?: string
  readonly initialTypeSearch: string
  readonly initialFamily: string
}) {
  const { sessionIdentity } = useCapabilities()
  const [relaySelected, setRelaySelected] = useState(false)
  const [scope, setScope] = useState({ identity: sessionIdentity, key: 0 })
  if (scope.identity !== sessionIdentity) {
    // Only a new Relay keeps its ordinary fields when protected headers are
    // cleared. Other drafts, including credential assets, keep the session reset.
    setScope({
      identity: sessionIdentity,
      key: relaySelected ? scope.key : scope.key + 1,
    })
  }
  return (
    <BuilderWorkspace
      key={`${scope.key}:${duplicateId ?? ''}`}
      duplicateId={duplicateId}
      initialTypeSearch={initialTypeSearch}
      initialFamily={initialFamily}
      onRelaySelected={setRelaySelected}
    />
  )
}

export function ConfigurationEditPage() {
  const { hasCapability, sessionIdentity } = useCapabilities()
  const { family, configurationId } = useParams()
  const scope = useMemo(
    () => ({ identity: sessionIdentity, key: crypto.randomUUID() }),
    [sessionIdentity],
  )
  if (!hasCapability(configurationReadCapability))
    return <NoConfigurationPermission />
  if (configurationId === undefined) return <NotFoundPage subject="page" />
  if (family !== 'declaration')
    return (
      <UnsupportedConfigurationEdit
        key={configurationId}
        configurationId={configurationId}
      />
    )
  return (
    <BuilderWorkspace
      key={`${scope.key}:${configurationId}`}
      editId={configurationId}
    />
  )
}

function UnsupportedConfigurationEdit({
  configurationId,
}: {
  readonly configurationId: string
}) {
  const [name, setName] = useState<string | null>(null)
  useEffect(() => {
    const controller = new AbortController()
    void readLibraryEntry(configurationId, controller.signal).then(
      (entry) => {
        const item = entry.items.find(
          (candidate) => candidate.id === configurationId,
        )
        if (item !== undefined && !controller.signal.aborted)
          setName(displayName(item))
      },
      () => {},
    )
    return () => controller.abort()
  }, [configurationId])

  return (
    <div className="flex flex-col">
      <Header
        title={`Edit ${name ?? `configuration ${configurationId}`}`}
        back={
          <Button variant="ghost" href="/library">
            ‹ Configuration
          </Button>
        }
      />
      <FailureCard
        failure={{ kind: 'not-editable', reason: 'unsupported-editor' }}
        onRetry={() => undefined}
      />
    </div>
  )
}

function Steps({
  step,
  singleDevice = false,
}: {
  readonly step: Step
  readonly singleDevice?: boolean
}) {
  const steps: [Step, string][] = [
    ['pick', '1 Choose what to build'],
    [
      'configure',
      singleDevice ? '2 Choose device and configure' : '2 Settings',
    ],
  ]
  if (!singleDevice) steps.push(['targets', '3 Scope and review'])
  return (
    <ol className="m-0 flex list-none flex-wrap gap-4 border-b border-border px-6 py-3 text-sm">
      {steps.map(([id, label]) => (
        <li
          key={id}
          aria-current={id === step ? 'step' : undefined}
          className={id === step ? 'font-semibold' : 'text-ink-muted'}
        >
          {label}
        </li>
      ))}
    </ol>
  )
}

function Header({
  back,
  title,
  children,
}: {
  readonly back: ReactNode
  readonly title: string
  readonly children?: ReactNode
}) {
  const heading = useOwnHeading()
  return (
    <header
      ref={heading}
      className="flex flex-wrap items-center gap-3 border-b border-border px-6 py-4"
    >
      {back}
      <h1 className="m-0 min-w-0 flex-1 text-xl font-semibold">{title}</h1>
      {children}
    </header>
  )
}

function FailureCard({
  failure,
  onRetry,
}: {
  readonly failure: SaveFailure
  readonly onRetry: () => void
}) {
  switch (failure.kind) {
    case 'capability':
      return (
        <BuilderError
          message={
            failure.pppc
              ? pppcCapabilityMessage
              : `${capabilityMessage} or ask an Owner for the capability on Access`
          }
        />
      )
    case 'asset-too-large':
    case 'refused':
      return <BuilderError message={failure.message} />
    case 'host-unavailable':
      return (
        <BuilderError
          message={hostUnavailableMessage}
          action={
            <Button variant="secondary" onClick={onRetry}>
              Try again
            </Button>
          }
        />
      )
    case 'failed':
      return <BuilderError message={failedMessage} />
    case 'conflict':
      return (
        <BuilderError
          message={`${failure.cause ?? conflictFallback} ${failedMessage}`}
        />
      )
    case 'name-needs-repair':
      return <BuilderError message={nameNeedsRepairMessage} />
    case 'deadline':
      return <BuilderError message={withCode(failedMessage, failure.code)} />
    case 'fresh-owner':
      return <BuilderError message={freshOwnerEditMessage} />
    case 'not-editable':
      return (
        <p role="alert" className="m-0 px-6 py-3">
          <StatusWord status="info" /> {editBlockMessage(failure.reason)}
        </p>
      )
    case 'partial':
      return (
        <BuilderError
          message={withCode(
            failure.assigned === 0
              ? `Revision ${revisionText(failure.revisionId)} saved. No device delivery was confirmed.`
              : `Revision ${revisionText(failure.revisionId)} saved and assigned to ${deviceCountText(failure.assigned)}`,
            failure.code,
          )}
        />
      )
    case 'assign-partial':
      return (
        <BuilderError
          message={withCode(
            assignPartialMessage(failure.assigned, failure.failed),
            failure.code,
          )}
        />
      )
    case 'withdraw-failed':
      return (
        <BuilderError
          message={withCode(
            `Withdrawn from ${deviceCountText(failure.withdrawn)}; ${failure.remaining} still assigned. ${failure.cause ?? ''}`.trim(),
            failure.code,
          )}
        />
      )
    case 'identifier-taken':
    case 'field':
      return <BuilderError message={failure.message} />
  }
}

/** A failure code stays beside its sentence, for a support request. */
function withCode(message: string, code: string | undefined) {
  return code === undefined || code === '' ? message : `${message} (${code})`
}

function BuilderError({
  message,
  action,
}: {
  readonly message: string
  readonly action?: ReactNode
}) {
  return (
    <div className="px-6 py-3">
      <ErrorState message={message} action={action} />
    </div>
  )
}

type PickerView = { readonly query: string; readonly family: string }

export function Picker({
  types,
  onPick,
  onPPPC,
  onFileVault,
  onStarter,
  onRetry,
  view,
  onViewChange,
  canImport = true,
  canManageSoftware = true,
}: {
  readonly canImport?: boolean
  readonly canManageSoftware?: boolean
  readonly types: readonly BuilderSummary[] | 'failed' | null
  readonly onPick: (type: BuilderSummary) => void
  readonly onPPPC: (type: BuilderSummary) => void
  readonly onFileVault?: (type: BuilderSummary) => void
  readonly onStarter?: (starter: ConfigurationStarter) => void
  readonly onRetry: () => void
  readonly view: PickerView
  readonly onViewChange: (view: PickerView) => void
}) {
  const { query, family } = view
  if (types === null)
    return (
      <p role="status" className="px-6 py-3">
        Loading
      </p>
    )
  if (types === 'failed')
    return (
      <div className="px-6 py-3">
        <ErrorState
          title="The configuration types could not be loaded"
          message="The builder needs this list before you can choose a type."
          action={<Button onClick={onRetry}>Try again</Button>}
        />
      </div>
    )
  const offered = types.filter(
    (t) =>
      t.payloadType !== serverCapabilitiesType &&
      independentlyAssignable(t) &&
      (canManageSoftware || !carriesSoftware(t.payloadType)),
  )
  const declarations = offered.filter((t) => t.family === 'declaration')
  const profiles = offered.filter((t) => t.family === 'profile')
  const configurations = declarations.filter((t) => t.class === 'configuration')
  // The catalogue carries no reviewed domain grouping yet (BMC-0401), so the
  // declarations form one group and the other classes keep their own.
  const families: readonly {
    readonly id: string
    readonly label: string
    readonly items: readonly BuilderSummary[]
  }[] = [
    {
      id: 'tasks',
      label: 'Common tasks',
      items: offered.filter((t) => taskName(t) !== undefined),
    },
    { id: 'all', label: 'All types', items: offered },
    { id: 'declarations', label: 'Configurations', items: configurations },
    {
      id: 'activations',
      label: 'Activations',
      items: declarations.filter((t) => t.class === 'activation'),
    },
    {
      id: 'assets',
      label: 'Assets',
      items: declarations.filter((t) => t.class === 'asset'),
    },
    {
      id: 'management',
      label: 'Management',
      items: declarations.filter((t) => t.class === 'management'),
    },
    {
      id: 'profiles',
      label: 'Profile payloads',
      items: profiles,
    },
    {
      id: 'credentials',
      label: 'Credential assets',
      items: declarations.filter(
        (t) =>
          t.class === 'asset' &&
          Object.hasOwn(credentialAssetKinds, t.payloadType),
      ),
    },
    { id: 'app-settings', label: 'App settings', items: [] },
  ]
  const needle = query.trim().toLowerCase()
  const active = families.find((f) => f.id === family) ?? families[0]!
  const appOnly = active.id === 'app-settings'
  const shown =
    needle === ''
      ? active.items
      : (family === 'credentials' ? active.items : offered).filter((t) =>
          typeMatchesTaskSearch(t, needle),
        )
  const apps =
    family !== 'credentials' &&
    (appOnly || active.id === 'all' || needle !== '')
      ? matchingAppManifests(needle)
      : []
  return (
    <div className="ui-form-grid px-6 py-4">
      {family === 'credentials' ? (
        <p className="m-0 text-sm">
          Choose the credential asset that the app will reference. Review its
          settings and scope before publishing.
        </p>
      ) : null}
      <Field id="builder-type-search" label="Search types">
        <Input
          className="font-mono"
          value={query}
          placeholder={
            appOnly
              ? 'App title or preference domain'
              : 'Task, title or type identifier'
          }
          onChange={(event) =>
            onViewChange({ ...view, query: event.target.value })
          }
        />
      </Field>
      <div
        role="group"
        aria-label="Catalogue views"
        className="flex flex-wrap items-center gap-2"
      >
        {families
          .filter(
            (f) =>
              f.items.length > 0 ||
              f.id === family ||
              f.id === 'all' ||
              f.id === 'app-settings',
          )
          .map((f) => (
            <PublishedButton
              key={f.id}
              type="button"
              size="sm"
              variant={
                needle === '' && f.id === active.id ? 'secondary' : 'ghost'
              }
              aria-pressed={needle === '' && f.id === active.id}
              onClick={() => onViewChange({ query: '', family: f.id })}
            >
              {f.label}
            </PublishedButton>
          ))}
        {canImport ? <LibraryProfileImport compact /> : null}
      </div>
      {needle === '' && active.id === 'tasks' ? (
        <section
          aria-labelledby="builder-starters"
          className="flex flex-col gap-2 border-y border-border py-3"
        >
          <div>
            <h2 id="builder-starters" className="m-0 text-sm font-semibold">
              Starting points
            </h2>
            <p className="m-0 text-sm text-ink-muted">
              Open a reviewed Mac starting configuration in the editor before
              saving or assigning it.
            </p>
          </div>
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
            {macStarters.map((starter) => (
              <div
                key={starter.id}
                className="flex flex-col items-start gap-1 border border-border p-3"
              >
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => onStarter?.(starter)}
                >
                  {starter.title}
                </Button>
                <p className="m-0 text-sm text-ink-muted">{starter.summary}</p>
                <code className="text-xs text-ink-muted">
                  {starter.payloadType}
                </code>
              </div>
            ))}
          </div>
        </section>
      ) : null}
      {!appOnly && (apps.length === 0 || shown.length > 0) && (
        <>
          <Table<BuilderSummary>
            caption={needle === '' ? active.label : 'Search results'}
            rows={shown}
            rowKey={(t) => `${t.family}:${t.schema}`}
            empty={
              needle !== ''
                ? 'No task or configuration type matches.'
                : active.id === 'all'
                  ? 'No configuration types are available.'
                  : 'No types in this view. Try All types.'
            }
            columns={[
              {
                key: 'title',
                header: 'Task or setting',
                render: (t) => (
                  <div className="flex flex-col items-start gap-1">
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() =>
                        t.payloadType === pppcPayloadType
                          ? onPPPC(t)
                          : t.payloadType === fileVaultPayloadType &&
                              onFileVault !== undefined
                            ? onFileVault(t)
                            : onPick(t)
                      }
                    >
                      {taskName(t) === undefined
                        ? t.title
                        : `${taskName(t)} (${t.title})`}
                    </Button>
                    {t.help === '' ? null : (
                      <span className="whitespace-pre-line text-sm text-ink-muted">
                        {schemaHelpText(t.help)}
                      </span>
                    )}
                  </div>
                ),
              },
              {
                key: 'payloadType',
                header: 'Configuration type',
                render: (t) => (
                  <>
                    {configurationTypeLabel(t)}
                    <br />
                    <code>{t.payloadType}</code>
                  </>
                ),
              },
              {
                key: 'support',
                header: 'Eligible platforms',
                render: (t) => (
                  <>
                    {osFloors(t.support) || 'Not specified'}
                    {channels(t.support) === '' ? null : (
                      <>
                        <br />
                        Schema channels: {channels(t.support)}
                      </>
                    )}
                  </>
                ),
              },
            ]}
          />
          <p className="m-0 text-sm text-ink-muted">
            Eligible platforms come from the Apple schema. The server checks
            each target before delivery.
          </p>
        </>
      )}
      {(appOnly || apps.length > 0) && <AppManifestCatalogue apps={apps} />}
    </div>
  )
}

// Loads every enrolment page up to the bound of loadMDMOnlyEnrolments. `list`
// is null while loading and 'failed' when a read failed; `truncated` is true
// when the bound stopped the walk, so the list is not the whole fleet.
function useEnrolments(): EnrolmentList & { readonly retry: () => void } {
  const [attempt, setAttempt] = useState(0)
  const [state, setState] = useState<EnrolmentList>({
    list: null,
    truncated: false,
  })
  const retry = () => {
    setState({ list: null, truncated: false })
    setAttempt((current) => current + 1)
  }
  useEffect(() => {
    let live = true
    loadMDMOnlyEnrolments(ownerApi, 'active')
      .then((result) => {
        if (live) setState({ list: result.items, truncated: result.truncated })
      })
      .catch(() => {
        if (live) setState({ list: 'failed', truncated: false })
      })
    return () => {
      live = false
    }
  }, [attempt])
  return { ...state, retry }
}

export function ActivationPicker({
  library,
  value,
  onChange,
  predicate,
  onPredicate,
}: {
  readonly library: readonly LibraryItem[]
  readonly value: unknown
  readonly onChange: (value: string[]) => void
  readonly predicate: unknown
  readonly onPredicate: (value: string | undefined) => void
}) {
  const chosen = Array.isArray(value)
    ? value.filter((v): v is string => typeof v === 'string')
    : []
  const candidates = library.filter(activatable)
  return (
    <section
      aria-labelledby="activation-pick"
      className="flex flex-col gap-2 py-3"
    >
      <div>
        <div id="activation-pick" className="font-medium">
          Configurations to activate
        </div>
        <span className="flex flex-wrap gap-2 font-mono text-xs text-ink-muted">
          <span>StandardConfigurations</span>
          <span>array of strings, chosen from the library</span>
        </span>
      </div>
      <div
        role="group"
        aria-labelledby="activation-pick"
        className="flex flex-col gap-1"
      >
        {candidates.map((item) => (
          <label key={item.id} className="flex flex-wrap items-baseline gap-2">
            <input
              type="checkbox"
              checked={chosen.includes(item.identifier)}
              onChange={(event) =>
                onChange(
                  event.target.checked
                    ? [...chosen, item.identifier]
                    : chosen.filter((v) => v !== item.identifier),
                )
              }
            />
            <span>{displayName(item)}</span>
            <span className="font-mono text-sm text-ink-muted">
              {shortType(item.type ?? item.class)}
            </span>
          </label>
        ))}
      </div>
      <div>
        <label className="font-medium" htmlFor="activation-predicate">
          Predicate
        </label>
        <span className="flex flex-wrap gap-2 font-mono text-xs text-ink-muted">
          <span>Predicate</span>
          <span>string, optional</span>
        </span>
      </div>
      <Textarea
        id="activation-predicate"
        className="font-mono"
        value={typeof predicate === 'string' ? predicate : ''}
        aria-describedby="activation-predicate-help"
        onChange={(event) =>
          onPredicate(
            event.target.value.trim() === '' ? undefined : event.target.value,
          )
        }
      />
      <p id="activation-predicate-help" className="m-0 text-sm text-ink-muted">
        The device evaluates this and applies the configurations only while it
        is true. Name a management property as @property(name) and a status item
        as @status(item), for example (@property(is-part-time) == FALSE) AND
        (@status(device.model.family) == &apos;Mac&apos;). With no predicate the
        activation always applies.
      </p>
    </section>
  )
}

interface SavedConfiguration {
  readonly sourceId: string
  readonly revisionId: string | null
  readonly assigned: number
  readonly enrolmentIds: readonly string[]
  readonly fingerprint: string
  readonly protectedRelay?: boolean
}

interface ProfileBody {
  readonly identity: ProfileIdentity
  readonly contents: string
}

interface SavedProfile extends SavedConfiguration {
  readonly kind: 'profile'
  readonly revisionId: string
  readonly body: ProfileBody
  readonly libraryRevision?: number
  readonly previousSourceIds: readonly string[]
  readonly previousEnrolmentIds: readonly string[]
}

type Saved =
  (SavedConfiguration & { readonly kind: 'declaration' }) | SavedProfile

function bodyFingerprint(
  identifier: string,
  type: string,
  payload: Record<string, unknown>,
  displayName: string,
): string {
  const body =
    type === managementPropertiesType
      ? Object.fromEntries(
          Object.entries(payload).map(([key, value]) => [
            key,
            managementPropertySource(value),
          ]),
        )
      : payload
  return JSON.stringify([identifier, type, canonical(body), displayName])
}

// Key order is not content: a field edited and reverted is unchanged.
function canonical(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonical)
  if (value !== null && typeof value === 'object')
    return Object.fromEntries(
      Object.keys(value)
        .sort()
        .map((key) => [
          key,
          canonical((value as Record<string, unknown>)[key]),
        ]),
    )
  return value
}

const relayDraftCleared: SaveFailure = {
  kind: 'refused',
  message:
    'Protected headers were cleared. Review relay authentication before publishing.',
}

interface ProtectedRelayDraft {
  readonly headers: readonly RelayHeaderDraft[]
  readonly proof: string
  readonly id: string
}

function isRelayConfiguration(type: BuilderType | null): boolean {
  return (
    type?.payloadType === relayDeclarationType &&
    type.family === 'declaration' &&
    type.class === 'configuration'
  )
}

function BuilderWorkspace({
  editId,
  duplicateId,
  initialTypeSearch = '',
  initialFamily = '',
  onRelaySelected,
}: {
  readonly editId?: string
  readonly duplicateId?: string
  readonly initialTypeSearch?: string
  readonly initialFamily?: string
  readonly onRelaySelected?: (selected: boolean) => void
}) {
  const navigate = useNavigate()
  const {
    administrativeAuthority,
    deviceGroupScoped,
    hasCapability,
    sessionIdentity,
  } = useCapabilities()
  // The hint controls visibility, not whether this session can stage or save.
  const relayWriteEligible =
    'protectedRelayWriteEligible' in sessionIdentity &&
    sessionIdentity.protectedRelayWriteEligible === true
  const pickRequest = useRef<AbortController | null>(null)
  useEffect(() => () => pickRequest.current?.abort(), [])
  const { state: libraryState } = useLibrary()
  const library =
    libraryState.kind === 'loaded' ? libraryState.library.items : []
  const [types, setTypes] = useState<
    readonly BuilderSummary[] | 'failed' | null
  >(null)
  const [typesAttempt, setTypesAttempt] = useState(0)
  const [step, setStep] = useState<Step>(
    editId === undefined && duplicateId === undefined ? 'pick' : 'configure',
  )
  const [pickerView, setPickerView] = useState<PickerView>({
    query:
      initialTypeSearch === 'com.apple.asset.credential.'
        ? ''
        : initialTypeSearch,
    family:
      initialTypeSearch === 'com.apple.asset.credential.'
        ? 'credentials'
        : initialFamily === 'profile'
          ? 'profiles'
          : initialFamily === 'declaration'
            ? 'declarations'
            : 'tasks',
  })
  const [type, setType] = useState<BuilderType | null>(null)
  const [pppc, setPPPC] = useState(false)
  const [fileVault, setFileVault] = useState(false)
  const [payload, setPayload] = useState<Record<string, unknown>>({})
  const [loaded, setLoaded] = useState<Record<string, unknown>>({})
  const [identifier, setIdentifier] = useState('')
  const [displayNameValue, setDisplayName] = useState('')
  const [asset, setAsset] = useState<{
    name: string
    contentType: string
    bytes: Uint8Array
  } | null>(null)
  const [assetContentType, setAssetContentType] = useState('')
  // Bumped after a file replacement, so the revision history reads again.
  const [replacedFiles, setReplacedFiles] = useState(0)
  // The credential form's draft lives here, not in the form: the form unmounts
  // when the operator moves to the targets step, and must come back filled in.
  const [credentialDraft, setCredentialDraft] = useState<{
    kind: string
    values: CredentialValues
    fileName: string
  } | null>(null)
  // The draft and proof stay in memory, outside the payload and preview.
  // A cleared draft cannot silently become an unprotected publish from targets.
  const [relayDraft, setRelayDraft] = useState<
    ProtectedRelayDraft | 'cleared' | null
  >(null)
  const stagedRelay = relayDraft === 'cleared' ? null : relayDraft
  const relayHeaders = stagedRelay?.headers ?? []
  const [saveError, setFailure] = useState<SaveFailure | null>(null)
  const failure = relayDraft === 'cleared' ? relayDraftCleared : saveError
  const [busy, setBusy] = useState(false)
  const [saved, setSaved] = useState<Saved | null>(null)
  const [targetDraft, setTargetDraft] = useState(emptyTargetDraft)
  const relayActive = step !== 'pick'
  const relayScope = useMemo(
    () => ({ sessionIdentity, type, relayActive }),
    [sessionIdentity, type, relayActive],
  )
  const [relayCheck, setRelayCheck] = useState<{
    readonly scope: typeof relayScope
    readonly status: 'checking' | 'unavailable' | 'refused'
  } | null>(null)
  // A denial stays in force for this session even if the operator picks a
  // different type. An interrupted check must not reopen the relay form.
  const relayStatus =
    relayCheck?.scope.sessionIdentity !== sessionIdentity
      ? null
      : relayCheck.status === 'checking' && relayCheck.scope !== relayScope
        ? 'unavailable'
        : relayCheck.status
  const relayFormAvailable =
    relayActive &&
    isRelayConfiguration(type) &&
    relayWriteEligible &&
    editId === undefined &&
    (saved === null || stagedRelay !== null)
  // Clear before rendering so a stale draft never reaches the form under a
  // different proof. The cleared state still blocks unprotected publishing.
  if (
    stagedRelay !== null &&
    currentProtectedRelayProof(sessionIdentity) !== stagedRelay.proof
  )
    setRelayDraft('cleared')

  useLayoutEffect(() => {
    if (!relayFormAvailable) return
    let generation = 0
    const clearCapturedDraft = () => {
      if (stagedRelay !== null)
        setRelayDraft((current) =>
          current === stagedRelay ? 'cleared' : current,
        )
    }
    const recheckOnReturn = () => {
      const request = ++generation
      const proof = currentProtectedRelayProof(relayScope.sessionIdentity)
      if (
        proof === null ||
        (stagedRelay !== null && stagedRelay.proof !== proof)
      ) {
        flushSync(() => {
          clearCapturedDraft()
          setRelayCheck((current) =>
            current?.scope.sessionIdentity === relayScope.sessionIdentity &&
            current.status === 'refused'
              ? current
              : null,
          )
        })
        return
      }
      // A matching cookie does not prove that the writer is still eligible.
      // Suspend the form until the existing session route rechecks it, without
      // adopting that response as a new identity for the console.
      flushSync(() => setRelayCheck({ scope: relayScope, status: 'checking' }))
      void relayAuth.getSession().then(
        (view) => {
          if (request !== generation) return
          if (
            currentProtectedRelayProof(relayScope.sessionIdentity) !== proof
          ) {
            clearCapturedDraft()
            setRelayCheck(null)
          } else if (currentProtectedRelayProof(view) !== proof) {
            clearCapturedDraft()
            setRelayCheck({ scope: relayScope, status: 'refused' })
          } else {
            setRelayCheck(null)
          }
        },
        (error: unknown) => {
          if (request !== generation) return
          if (
            error instanceof AuthClientError &&
            (error.kind === 'unauthenticated' || error.kind === 'forbidden')
          ) {
            clearCapturedDraft()
            setRelayCheck({ scope: relayScope, status: 'refused' })
          } else {
            setRelayCheck({ scope: relayScope, status: 'unavailable' })
          }
        },
      )
    }
    const recheckOnVisibility = () => {
      if (document.visibilityState === 'visible') recheckOnReturn()
    }
    document.addEventListener('visibilitychange', recheckOnVisibility)
    window.addEventListener('focus', recheckOnReturn)
    window.addEventListener('pageshow', recheckOnReturn)
    return () => {
      generation += 1
      document.removeEventListener('visibilitychange', recheckOnVisibility)
      window.removeEventListener('focus', recheckOnReturn)
      window.removeEventListener('pageshow', recheckOnReturn)
    }
  }, [relayFormAvailable, relayScope, stagedRelay])
  // False when the assignments walk failed, so the saved targets are unknown.
  const [targetsKnown, setTargetsKnown] = useState(true)
  const [editName, setEditName] = useState<string | null>(null)
  const [editLoadFailure, setEditLoadFailure] = useState<
    SaveFailure | 'not-found' | null
  >(null)
  const [identity] = useState(() => ({
    profileUuid: crypto.randomUUID(),
    payloadUuid: crypto.randomUUID(),
  }))
  const idempotency = useRef<{ fingerprint: string; key: string } | null>(null)
  // One key per (profile body, enrolment): a retry after a partial failure
  // replays the uploads that already succeeded instead of sending them again.
  const profileKeys = useRef(new Map<string, string>())

  useEffect(() => {
    if (editId === undefined) return
    const controller = new AbortController()
    readBuilderDocument(editId, controller.signal, true)
      .then(async (document) => {
        // The declaration's direct assignments are the ticked devices, read
        // page by page to the end. A failed page cannot say which devices are
        // assigned: the form still opens, but targets are not editable,
        // instead of guessing a list. The walk is not a snapshot, so a save
        // still sends only the difference from what the page saw.
        let rows: readonly DeclarationAssignmentRow[] | null = null
        try {
          rows = await listDeclarationAssignments(
            document.declarationId,
            controller.signal,
          )
        } catch (error) {
          if (controller.signal.aborted) throw error
        }
        const known = rows !== null
        // Only direct rows are the builder's to tick or untick. A cohort-owned
        // row belongs to its cohort workload (targeted by its groups) and the
        // server refuses its direct withdrawal, so it is never offered here.
        const direct = (rows ?? [])
          .filter((assignment) => assignment.ownership === 'direct')
          .map((assignment) => assignment.enrolmentId)
        const summaries = await listBuilderTypes(controller.signal)
        const summary = summaries.find(
          (t) => t.family === 'declaration' && t.payloadType === document.type,
        )
        if (summary === undefined) throw ConsoleAPIError.invalidResponse()
        const full = await getBuilderType(
          'declaration',
          summary.schema,
          controller.signal,
        )
        if (controller.signal.aborted) return
        if (
          document.type === managementPropertiesType &&
          !isManagementProperties(full)
        )
          throw ConsoleAPIError.invalidResponse()
        setType(full)
        setTargetsKnown(known)
        setIdentifier(document.identifier)
        setPayload(document.payload)
        setLoaded(document.payload)
        setSaved({
          sourceId: document.declarationId,
          kind: 'declaration',
          revisionId: document.revisionId,
          assigned: direct.length,
          enrolmentIds: direct,
          fingerprint: bodyFingerprint(
            document.identifier,
            document.type,
            document.payload,
            '',
          ),
        })
      })
      .catch(async (error: unknown) => {
        if (controller.signal.aborted) return
        let failure = editReadFailure(error)
        try {
          const entry = await readLibraryEntry(editId, controller.signal)
          const item = entry.items.find(
            (candidate) =>
              candidate.kind === 'declaration' && candidate.id === editId,
          )
          if (item !== undefined && !controller.signal.aborted)
            setEditName(displayName(item))
          if (failure === 'not-found')
            failure = editMissingFailure(entry, editId)
        } catch {
          // An unreadable library entry cannot establish that the item exists.
        }
        if (!controller.signal.aborted) setEditLoadFailure(failure)
      })
    return () => controller.abort()
  }, [editId])

  useEffect(() => {
    if (duplicateId === undefined) return
    const controller = new AbortController()
    const signal = controller.signal
    async function duplicate(id: string) {
      const { items } = await readLibrary(signal)
      const source = items.find(
        (item) => item.id === id && canDuplicateDeclaration(item),
      )
      if (source === undefined) {
        if (!signal.aborted) setEditLoadFailure('not-found')
        return
      }
      const document = await readBuilderDocument(id, signal)
      if (document.type !== source.type) throw ConsoleAPIError.invalidResponse()
      const summaries = await listBuilderTypes(signal)
      const summary = summaries.find(
        (candidate) =>
          candidate.family === 'declaration' &&
          candidate.payloadType === document.type,
      )
      if (summary === undefined) throw ConsoleAPIError.invalidResponse()
      const descriptor = await getBuilderType(
        'declaration',
        summary.schema,
        signal,
      )
      if (signal.aborted) return
      setType(descriptor)
      setIdentifier(`com.brewmdm.copy.${crypto.randomUUID()}`)
      setDisplayName(`Copy of ${displayName(source)}`)
      setPayload(duplicateDeclarationPayload(document.payload, document.type))
      // Never enter the edit save path or load the source's assignments.
    }
    void duplicate(duplicateId).catch((error: unknown) => {
      if (!signal.aborted) setEditLoadFailure(editReadFailure(error))
    })
    return () => controller.abort()
  }, [duplicateId])

  const handleEditorSaved = useCallback(() => {
    void navigate('/library')
  }, [navigate])

  const dataAsset = type?.payloadType === dataAssetType
  const publicAsset = dataAsset && isPublicDataAsset(payload)
  const incompletePublicAsset = publicAsset && !publicDataAssetReady(payload)
  const exactProperties = type !== null && isManagementProperties(type)
  const invalidProperties =
    exactProperties && !managementPropertiesValid(payload)
  const changes = exactProperties
    ? managementPropertyChanges(loaded, payload, managementPropertiesType)
    : payloadChanges(loaded, payload, type?.payloadType)
  const fingerprint =
    type === null
      ? ''
      : bodyFingerprint(identifier, type.payloadType, payload, displayNameValue)
  const payloadDirty =
    saved === null ? editId === undefined : saved.fingerprint !== fingerprint
  const dirty =
    step !== 'pick' &&
    type !== null &&
    !pppc &&
    !fileVault &&
    !busy &&
    (stagedRelay !== null || payloadDirty)
  useUnsavedChanges(
    dirty,
    unsavedMessage(
      Math.max(
        1,
        editId === undefined ? Object.keys(payload).length : changes.length,
      ),
    ),
  )
  useUnsavedChanges(step !== 'pick' && targetDraft.edited === true)

  const resume = (draft: BuilderType) => {
    pickRequest.current?.abort()
    setFailure(null)
    setStep('configure')
    onRelaySelected?.(isRelayConfiguration(draft))
  }

  const pick = (
    summary: Pick<BuilderSummary, 'family' | 'schema' | 'payloadType'>,
    options?: {
      readonly asPPPC?: boolean
      readonly asFileVault?: boolean
      readonly payload?: Record<string, unknown>
      readonly displayName?: string
    },
  ) => {
    const asPPPC = options?.asPPPC === true
    const asFileVault = options?.asFileVault === true
    if (
      !asPPPC &&
      !asFileVault &&
      options?.payload === undefined &&
      type?.family === summary.family &&
      type.schema === summary.schema &&
      type.payloadType === summary.payloadType
    ) {
      // The workspace still owns this draft; only the picker was showing.
      return resume(type)
    }
    pickRequest.current?.abort()
    setFailure(null)
    const controller = new AbortController()
    pickRequest.current = controller
    getBuilderType(summary.family, summary.schema, controller.signal)
      .then(async (full) => {
        if (
          full.family === 'declaration' &&
          full.payloadType === managementPropertiesType &&
          !isManagementProperties(full)
        )
          throw ConsoleAPIError.invalidResponse()
        const organisation =
          full.family === 'declaration' &&
          full.payloadType === organisationInfoType &&
          hasCapability('governance.read')
            ? await readOrganisationDefaults(controller.signal)
            : undefined
        if (controller.signal.aborted) return
        // Nothing staged for the previous type may reach the new one: a
        // credential form's bytes or a chosen file would otherwise ride along
        // with, say, an inline user identity that takes no upload.
        setAsset(null)
        setAssetContentType('')
        setCredentialDraft(null)
        setRelayDraft(null)
        setTargetDraft(emptyTargetDraft)
        setSaved(null)
        setIdentifier('')
        setDisplayName(options?.displayName ?? '')
        setType(full)
        setPPPC(asPPPC)
        setFileVault(asFileVault)
        setPayload(
          options?.payload !== undefined
            ? structuredClone(options.payload)
            : full.payloadType === dataAssetType
              ? {}
              : initialPayload(full, organisation),
        )
        setLoaded({})
        setStep('configure')
        onRelaySelected?.(isRelayConfiguration(full))
      })
      .catch((error: unknown) => {
        if (!controller.signal.aborted)
          setFailure(
            saveFailure(error, {
              family: summary.family,
              pppc: false,
              identifier: '',
              library,
            }),
          )
      })
  }

  // Apps supplies an exact managed-app type or a credential family. Only
  // the former can skip the picker. Never guess a missing catalogue entry.
  const openedIntent = useRef(false)
  const openManagedApp = useEffectEvent(
    (summaries: readonly BuilderSummary[]) => {
      if (
        editId !== undefined ||
        duplicateId !== undefined ||
        initialTypeSearch !== managedAppType ||
        openedIntent.current
      )
        return
      const summary = summaries.find(
        (entry) =>
          entry.family === 'declaration' &&
          entry.class === 'configuration' &&
          entry.payloadType === managedAppType,
      )
      if (!summary) return
      openedIntent.current = true
      pick(summary)
    },
  )

  useEffect(() => {
    const controller = new AbortController()
    listBuilderTypes(controller.signal)
      .then((summaries) => {
        if (controller.signal.aborted) return
        setTypes(summaries)
        openManagedApp(summaries)
      })
      .catch(() => {
        if (!controller.signal.aborted) setTypes('failed')
      })
    return () => controller.abort()
  }, [typesAttempt])

  const start = (starter: ConfigurationStarter) =>
    pick(
      {
        family: starter.family,
        schema: starter.schema,
        payloadType: starter.payloadType,
      },
      {
        asFileVault: starter.payloadType === fileVaultPayloadType,
        payload: starter.payload,
        displayName: starter.displayName,
      },
    )

  const family = type?.family ?? 'declaration'
  const declarationClass = declarationClasses.find((c) => c === type?.class)
  const credentialKind =
    type === null ? undefined : credentialAssetKinds[type.payloadType]
  const replacingHostedAsset =
    editId !== undefined && type !== null && carriesUpload(type) && !publicAsset
  const authorRelayHeaders = relayFormAvailable && relayStatus === null
  const endpoints = authorRelayHeaders ? relayEndpoints(payload) : []
  const relayCheckNotice =
    relayStatus === 'checking'
      ? 'Checking protected relay authoring eligibility.'
      : relayStatus === 'unavailable'
        ? 'Protected relay authoring could not be checked. Return to this tab to try again.'
        : null
  const relayHeaderIssue =
    saved !== null
      ? 'This declaration was saved without these headers. Remove the unsent headers before continuing.'
      : relayHeaderProblem(relayHeaders, endpoints)
  const relayProblem =
    stagedRelay === null ? null : (relayCheckNotice ?? relayHeaderIssue)
  const relayNotice =
    relayProblem ?? (relayFormAvailable ? relayCheckNotice : null)
  const attention = type === null ? [] : attentionFields(type.fields, payload)
  const serverErrors: Record<string, string> =
    failure?.kind === 'field' ? { [failure.parameter]: failure.message } : {}

  const keyFor = (fingerprint: string) => {
    if (idempotency.current?.fingerprint !== fingerprint)
      idempotency.current = { fingerprint, key: crypto.randomUUID() }
    return idempotency.current.key
  }

  const canManageReserved =
    administrativeAuthority &&
    hasCapability('software.manage') &&
    !deviceGroupScoped
  const canSaveProfile = canManageReserved
  const saveProfile = async (
    profileType: BuilderType,
    enrolmentIds: readonly string[],
  ): Promise<SavedProfile | null> => {
    const previous = saved?.kind === 'profile' ? saved : null
    let current = previous?.fingerprint === fingerprint ? previous : null
    const revisionKey = JSON.stringify([previous?.sourceId, fingerprint])
    const profileIdentity = current?.body.identity ?? {
      identifier,
      displayName: displayNameValue || identifier,
      profileUuid: stableKey('profile-uuid:' + revisionKey),
      payloadUuid: stableKey('payload-uuid:' + revisionKey),
    }
    const body = current?.body ?? {
      identity: profileIdentity,
      contents: profilePlist(
        profileType.payloadType,
        payload,
        profileIdentity,
        profileType.fields,
      ),
    }
    const remember = (
      sourceId: string,
      libraryRevision: number | undefined,
      enrolmentId?: string,
    ) => {
      const from = current ?? previous
      const enrolmentIds = [
        ...(current?.enrolmentIds ?? []),
        ...(enrolmentId === undefined ? [] : [enrolmentId]),
      ]
      const next: SavedProfile = {
        kind: 'profile',
        sourceId,
        revisionId: sourceId,
        libraryRevision,
        body,
        fingerprint,
        enrolmentIds,
        assigned: enrolmentIds.length,
        previousSourceIds:
          from !== null && from.sourceId !== sourceId
            ? [from.sourceId, ...from.previousSourceIds]
            : (from?.previousSourceIds ?? []),
        previousEnrolmentIds:
          current === null && previous !== null
            ? [
                ...new Set([
                  ...previous.previousEnrolmentIds,
                  ...previous.enrolmentIds,
                ]),
              ]
            : (current?.previousEnrolmentIds ?? []),
      }
      setSaved(next)
      return next
    }
    if (current === null && canSaveProfile) {
      if (previous !== null) {
        // Direct uploads name the stored file without its library number.
        // Read the head only to confirm that number for the same saved file.
        let expected = previous.libraryRevision
        if (expected === undefined) {
          const entry = await readLibraryEntry(previous.sourceId)
          expected = entry.items.find(
            (item) =>
              item.kind === 'profile' && item.revisionId === previous.sourceId,
          )?.libraryRevision
          if (expected === undefined) {
            setFailure({
              kind: 'conflict',
              cause:
                'Open the current profile revision in the library before saving this draft again.',
            })
            return null
          }
          // Retain the precondition before the write. If its reply is lost,
          // an exact retry can replay it even after the library head moved.
          setSaved({ ...previous, libraryRevision: expected })
        }
        const replacement = await replaceLibraryProfile(
          previous.sourceId,
          new TextEncoder().encode(body.contents),
          expected,
          false,
          stableKey('profile-replacement:' + revisionKey),
        )
        current = remember(replacement.profileId, replacement.revision)
      } else if (enrolmentIds.length === 0) {
        const sourceId = await importMDMProfile(
          new TextEncoder().encode(body.contents),
          stableKey(body.contents),
        )
        current = remember(sourceId, 1)
      }
    }

    // Capture the selected devices before recording a new revision with no
    // deliveries. A partial failure must leave the unfinished targets ticked.
    setTargetDraft((draft) =>
      draft.devices === undefined ? { ...draft, devices: enrolmentIds } : draft,
    )
    try {
      for (const enrolmentId of enrolmentIds) {
        if (current?.enrolmentIds.includes(enrolmentId)) continue
        const sourceId = await saveGeneratedProfile(
          enrolmentId,
          body.contents,
          body.identity.identifier,
          stableKey(JSON.stringify([body.contents, enrolmentId])),
        )
        current = remember(
          sourceId,
          current?.sourceId === sourceId ? current.libraryRevision : undefined,
          enrolmentId,
        )
      }
    } catch (error) {
      if (current === null || current === previous) throw error
      setFailure({
        kind: 'partial',
        revisionId: current.revisionId,
        assigned: current.assigned,
        code:
          error instanceof ConsoleAPIError && error.cause.kind === 'http-status'
            ? (error.cause.code ?? String(error.cause.status))
            : undefined,
      })
      return null
    }
    return current
  }

  // One key per request body: a retry after a partial failure replays what
  // already succeeded instead of sending it again.
  const stableKey = (fingerprint: string) => {
    let key = profileKeys.current.get(fingerprint)
    if (key === undefined) {
      key = crypto.randomUUID()
      profileKeys.current.set(fingerprint, key)
    }
    return key
  }

  // An assignment is keyed per (declaration, device, direction, count of
  // changes already made): a retry replays the same key, but assigning again
  // after a withdrawal is a new request, never a replay of the old receipt.
  const assignmentChanges = useRef(new Map<string, number>())
  const assignmentKey = (
    direction: 'assign' | 'unassign',
    sourceId: string,
    enrolmentId: string,
  ) =>
    stableKey(
      `${direction}:${sourceId}:${enrolmentId}:${assignmentChanges.current.get(`${sourceId}:${enrolmentId}`) ?? 0}`,
    )
  const assignmentDone = (sourceId: string, enrolmentId: string) => {
    const id = `${sourceId}:${enrolmentId}`
    assignmentChanges.current.set(
      id,
      (assignmentChanges.current.get(id) ?? 0) + 1,
    )
  }

  // Withdraws the unticked saved devices, one assignment at a time. Each
  // success is kept in the saved state so a failure part way says what is
  // still assigned.
  const withdraw = async (
    from: Saved,
    enrolmentIds: readonly string[],
  ): Promise<Saved | null> => {
    if (from.kind !== 'declaration') return from
    setFailure(null)
    setBusy(true)
    let remaining = from.enrolmentIds
    try {
      for (const enrolmentId of enrolmentIds) {
        await unassignBaselineDeclaration(
          from.sourceId,
          enrolmentId,
          assignmentKey('unassign', from.sourceId, enrolmentId),
        )
        assignmentDone(from.sourceId, enrolmentId)
        remaining = remaining.filter((id) => id !== enrolmentId)
      }
      const result: Saved = {
        ...from,
        assigned: remaining.length,
        enrolmentIds: remaining,
      }
      setSaved(result)
      return result
    } catch (error) {
      setSaved({ ...from, assigned: remaining.length, enrolmentIds: remaining })
      setFailure(
        withdrawFailure(
          error,
          from.enrolmentIds.length - remaining.length,
          enrolmentIds.filter((id) => remaining.includes(id)).length,
        ),
      )
      return null
    } finally {
      setBusy(false)
    }
  }

  const save = async (
    enrolmentIds: readonly string[],
  ): Promise<Saved | null> => {
    if (type === null || invalidProperties || incompletePublicAsset) return null
    setFailure(null)
    if (
      relayDraft === 'cleared' ||
      (stagedRelay !== null &&
        currentProtectedRelayProof(sessionIdentity) !== stagedRelay.proof)
    ) {
      setRelayDraft('cleared')
      return null
    }
    if (
      (relayHeaders.length > 0 &&
        (!authorRelayHeaders || relayProblem !== null)) ||
      (saved?.protectedRelay === true && !relayWriteEligible)
    ) {
      setFailure({
        kind: 'refused',
        message:
          relayProblem ??
          'Protected relay authoring is not available in this session.',
      })
      return null
    }
    const assetLimit = maximumUploadBytes(type.payloadType, assetContentType)
    if (asset !== null && asset.bytes.length > assetLimit) {
      setFailure(assetTooLarge(asset.name, asset.bytes.length, assetLimit))
      return null
    }
    setBusy(true)
    const union = (previous: readonly string[], next: readonly string[]) => [
      ...new Set([...previous, ...next]),
    ]
    try {
      if (type.family === 'declaration') {
        const savedDeclaration = saved?.kind === 'declaration' ? saved : null
        // Unchanged since the last save: no new revision. Only targets not yet
        // assigned are added, through the assignment route.
        if (
          savedDeclaration !== null &&
          savedDeclaration.fingerprint === fingerprint
        ) {
          const added = enrolmentIds.filter(
            (id) => !savedDeclaration.enrolmentIds.includes(id),
          )
          if (added.length === 0) return savedDeclaration
          let result: Saved = savedDeclaration
          // Each success is kept in the saved state as it happens: a failure
          // part way never re-sends a device that was already assigned.
          let assignedNow = 0
          try {
            for (const enrolmentId of added) {
              await assignBaselineDeclaration(
                savedDeclaration.sourceId,
                enrolmentId,
                assignmentKey('assign', savedDeclaration.sourceId, enrolmentId),
              )
              assignmentDone(savedDeclaration.sourceId, enrolmentId)
              assignedNow += 1
              const assignedSoFar = union(result.enrolmentIds, [enrolmentId])
              result = {
                ...result,
                assigned: assignedSoFar.length,
                enrolmentIds: assignedSoFar,
              }
              setSaved(result)
            }
          } catch (error) {
            if (assignedNow === 0) throw error
            // Some devices were assigned: say so, never "Nothing was saved".
            setFailure({
              kind: 'assign-partial',
              assigned: assignedNow,
              failed: added.length - assignedNow,
              code:
                error instanceof ConsoleAPIError &&
                error.cause.kind === 'http-status'
                  ? (error.cause.code ?? String(error.cause.status))
                  : undefined,
            })
            return null
          }
          return result
        }
        // A new revision of a saved declaration keeps its assignments on the
        // server: only devices not already in the saved set are sent, so a
        // device another operator withdrew is not silently assigned again.
        const sent =
          savedDeclaration === null
            ? enrolmentIds
            : enrolmentIds.filter(
                (id) => !savedDeclaration.enrolmentIds.includes(id),
              )
        const input = {
          ...(savedDeclaration === null
            ? {}
            : { declarationId: savedDeclaration.sourceId }),
          class: declarationClass ?? 'configuration',
          type: type.payloadType,
          identifier,
          ...(duplicateId === undefined
            ? {}
            : { displayName: displayNameValue.trim() }),
          payload,
          enrolmentIds: sent,
          ...(publicAsset ||
          asset === null ||
          savedDeclaration !== null ||
          !carriesUpload(type)
            ? {}
            : { asset: { contentType: assetContentType, bytes: asset.bytes } }),
        }
        const requestKey = keyFor(
          JSON.stringify({
            ...input,
            asset: 'asset' in input ? (asset?.name ?? null) : null,
            ...(stagedRelay === null ? {} : { relayDraftId: stagedRelay.id }),
          }),
        )
        // A file larger than the JSON save carries goes as raw bytes instead.
        const declarationId =
          'asset' in input &&
          asset !== null &&
          asset.bytes.length > maximumAssetBytes
            ? await uploadDeclarationFile(
                {
                  type: input.type,
                  identifier,
                  ...(duplicateId === undefined
                    ? {}
                    : { displayName: displayNameValue.trim() }),
                  payload,
                  enrolmentIds: sent,
                  file: {
                    name: asset.name,
                    contentType: assetContentType,
                    bytes: asset.bytes,
                  },
                },
                requestKey,
              )
            : await saveDeclaration(
                relayHeaders.length === 0
                  ? input
                  : {
                      ...input,
                      protectedValues: relayHeaders.map(
                        ({ relayIndex, header, value }) => ({
                          relayIndex,
                          header,
                          value,
                        }),
                      ),
                    },
                requestKey,
                stagedRelay?.proof,
              )
        const protectedRelay = relayHeaders.length > 0
        const revisions = await readRevisions(declarationId).catch(() => null)
        const current = revisions?.revisions.find((r) => r.current)?.id ?? null
        const assigned = union(savedDeclaration?.enrolmentIds ?? [], sent)
        const result: Saved = {
          sourceId: declarationId,
          kind: 'declaration',
          protectedRelay,
          revisionId: current,
          assigned: assigned.length,
          enrolmentIds: assigned,
          fingerprint,
        }
        setSaved(result)
        // An ordinary save can finish after the operator returns to Configure
        // and stages headers. Only consume the protected draft actually sent.
        if (stagedRelay !== null)
          setRelayDraft((current) => (current === stagedRelay ? null : current))
        return result
      }
      return await saveProfile(type, enrolmentIds)
    } catch (thrown) {
      if (stagedRelay !== null) {
        const status =
          thrown instanceof ConsoleAPIError &&
          thrown.cause.kind === 'http-status'
            ? thrown.cause.status
            : null
        if (
          (status !== null && status >= 400 && status < 500) ||
          currentProtectedRelayProof(sessionIdentity) !== stagedRelay.proof
        ) {
          setRelayDraft((current) =>
            current === stagedRelay ? 'cleared' : current,
          )
        } else {
          setFailure({ kind: 'failed' })
        }
        return null
      }
      setFailure(
        saveFailure(thrown, {
          family: type.family,
          pppc: false,
          identifier,
          library,
          asset:
            asset === null
              ? undefined
              : { name: asset.name, bytes: asset.bytes.length },
        }),
      )
      return null
    } finally {
      setBusy(false)
    }
  }

  const sourceId = editId ?? duplicateId
  if (sourceId !== undefined && editLoadFailure !== null)
    return (
      <div className="flex flex-col">
        <Header
          back={
            <Button
              variant="ghost"
              href={detailPath({ kind: 'declaration', id: sourceId })}
            >
              ‹ Configuration
            </Button>
          }
          title={`${editId === undefined ? 'Duplicate' : 'Edit'} ${editName ?? `configuration ${sourceId}`}`}
        />
        {editLoadFailure === 'not-found' ? (
          <NotFoundPage subject="page" />
        ) : editLoadFailure.kind === 'failed' ? (
          <BuilderError message={loadFailedMessage} />
        ) : (
          <FailureCard failure={editLoadFailure} onRetry={() => undefined} />
        )}
      </div>
    )

  if (step === 'pick')
    return (
      <div className="flex min-w-0 flex-col">
        <Header
          back={
            <Button variant="ghost" href="/library">
              ‹ Configuration
            </Button>
          }
          title={
            pickerView.family === 'credentials'
              ? 'New credential asset'
              : pickerView.family === 'profiles'
                ? 'New profile'
                : pickerView.family === 'declarations'
                  ? 'New declaration'
                  : pickerView.query === managedAppType
                    ? 'New managed app'
                    : 'New configuration'
          }
        >
          <Button variant="ghost" href="/library">
            Cancel
          </Button>
        </Header>
        <Steps step="pick" />
        {type !== null && !pppc && !fileVault ? (
          <div className="flex flex-wrap items-center gap-3 px-6 pt-3">
            <Button variant="secondary" onClick={() => resume(type)}>
              Resume draft
            </Button>
            <span className="text-sm text-ink-muted">
              {type.title}. Choosing a different type replaces this draft and
              its targets.
            </span>
          </div>
        ) : null}
        {failure !== null ? (
          <FailureCard failure={failure} onRetry={() => undefined} />
        ) : null}
        <Picker
          canImport={canManageReserved}
          canManageSoftware={canManageReserved}
          types={types}
          view={pickerView}
          onViewChange={setPickerView}
          onPick={(t) => pick(t)}
          onPPPC={(t) => pick(t, { asPPPC: true })}
          onFileVault={(t) => pick(t, { asFileVault: true })}
          onStarter={start}
          onRetry={() => {
            setTypes(null)
            setTypesAttempt((current) => current + 1)
          }}
        />
      </div>
    )

  if (type === null)
    return (
      <p role="status" className="px-6 py-3">
        Loading
      </p>
    )

  if (pppc)
    return (
      <PPPCStep
        onBack={() => setStep('pick')}
        onSaved={handleEditorSaved}
        failure={failure}
        setFailure={setFailure}
      />
    )

  if (fileVault)
    return (
      <FileVaultStep
        onBack={() => setStep('pick')}
        onSaved={handleEditorSaved}
        failure={failure}
        setFailure={setFailure}
      />
    )

  if (step === 'targets')
    return (
      <TargetsStep
        canSaveProfile={canSaveProfile}
        type={type}
        title={`${identifier || type.title}: targets`}
        identifier={identifier}
        settingKeys={draftSettingKeys(type, payload)}
        editing={editId !== undefined}
        saved={saved}
        draft={targetDraft}
        onDraftChange={setTargetDraft}
        pending={saved !== null && saved.fingerprint !== fingerprint}
        busy={busy}
        owner={administrativeAuthority}
        directOnly={relayDraft !== null || saved?.protectedRelay === true}
        relayProblem={relayProblem}
        failure={failure}
        onBack={() => {
          if (saved?.protectedRelay === true)
            navigate(detailPath({ kind: 'declaration', id: saved.sourceId }))
          else setStep('configure')
        }}
        onSave={save}
        onWithdraw={withdraw}
        onRetry={() => setFailure(null)}
      />
    )

  const declarationPreview = invalidProperties
    ? null
    : JSON.stringify(
        {
          Type: type.payloadType,
          Identifier: identifier,
          ServerToken: 'assigned by the server on save',
          Payload: maskSecrets(
            exactProperties ? managementPropertiesView(payload) : payload,
            type.payloadType,
          ),
        },
        null,
        2,
      )
  // A value the plist cannot carry (a JSON null in an "any" field) must not
  // crash the page: the preview says so and the server decides on save.
  let preview: string | null
  try {
    preview =
      family === 'declaration'
        ? declarationPreview
        : profilePlist(
            type.payloadType,
            maskSecrets(payload, type.payloadType) as Record<string, unknown>,
            {
              identifier,
              displayName: displayNameValue || identifier,
              ...(saved?.kind === 'profile' && !payloadDirty
                ? saved.body.identity
                : identity),
            },
            type.fields,
          )
  } catch {
    preview = null
  }
  const identifierError =
    failure?.kind === 'identifier-taken' ? failure.message : null
  const canSaveUnassigned = editId !== undefined && family === 'declaration'
  const softwareRefused =
    carriesSoftware(type.payloadType, payload) && !canManageReserved
  const current =
    libraryState.kind === 'loaded'
      ? libraryState.library.items.find((item) => item.id === editId)
      : undefined
  return (
    <div className="flex min-w-0 flex-col">
      <Header
        back={
          editId === undefined ? (
            <Button
              variant="ghost"
              onClick={() => {
                // Drop protected values as before, but tell the returning
                // editor they were cleared before continuing without them.
                setRelayDraft((draft) => (draft === null ? null : 'cleared'))
                setStep('pick')
                onRelaySelected?.(false)
              }}
            >
              ‹ Choose type
            </Button>
          ) : (
            <Button
              variant="ghost"
              href={detailPath({ kind: 'declaration', id: editId })}
            >
              ‹ {identifier}
            </Button>
          )
        }
        title={
          editId === undefined ? `New ${type.title}` : `Edit ${identifier}`
        }
      >
        {editId === undefined ? null : (
          <Button
            variant="ghost"
            href={detailPath({ kind: 'declaration', id: editId })}
          >
            Discard changes
          </Button>
        )}
        {softwareRefused ? null : (
          <Button
            disabled={
              identifier.trim() === '' ||
              !targetsKnown ||
              invalidProperties ||
              incompletePublicAsset ||
              (type.payloadType === managedAppType &&
                managedAppSourceProblem(payload) !== null) ||
              relayProblem !== null
            }
            onClick={() => {
              // A new configuration may not take an identifier the library
              // already lists (identifiers are never reused across types).
              if (
                editId === undefined &&
                saved === null &&
                library.some((item) => item.identifier === identifier.trim())
              ) {
                setFailure({
                  kind: 'identifier-taken',
                  message: identifierTaken(identifier.trim(), library),
                })
                return
              }
              if (relayDraft === 'cleared') {
                setRelayDraft(null)
                setFailure(null)
              }
              setStep('targets')
            }}
          >
            Next: targets
          </Button>
        )}
      </Header>
      {editId === undefined ? <Steps step="configure" /> : null}
      {softwareRefused ? (
        <p role="note" className="m-0 px-6 py-3">
          <StatusWord status="warn" /> {softwareSaveMessage}
        </p>
      ) : null}
      {duplicateId !== undefined ? (
        <p className="m-0 px-6 py-3 text-sm">
          Assignments and credentials from the original were not copied. Add
          them again if needed.
        </p>
      ) : null}
      {editId !== undefined && current !== undefined ? (
        <>
          <div role="note" className="px-6 py-3">
            <StatusWord status="warn" /> Revision{' '}
            {revisionText(current.revisionId)} is in use on{' '}
            {deviceCountText(current.targets.total)}. Saving creates revision{' '}
            {current.revisionCount + 1};{' '}
            {current.targets.total === 1 ? 'the device keeps' : 'devices keep'}{' '}
            revision {current.revisionCount} until you publish the new one.
          </div>
          <div
            role="status"
            className="flex flex-wrap items-center gap-3 px-6 pb-3"
          >
            <span className="text-sm text-ink-muted">
              Unsaved changes: {changes.length}{' '}
              {changes.length === 1 ? 'field' : 'fields'}.
            </span>
            {softwareRefused ? null : (
              <Button
                variant="secondary"
                disabled={
                  !canSaveUnassigned ||
                  changes.length === 0 ||
                  busy ||
                  invalidProperties ||
                  incompletePublicAsset
                }
                onClick={() => {
                  void save([]).then((result) => {
                    if (result !== null)
                      navigate(
                        detailPath({
                          kind: 'declaration',
                          id: result.sourceId,
                        }),
                      )
                  })
                }}
              >
                Save without assigning
              </Button>
            )}
          </div>
        </>
      ) : null}
      {editId !== undefined && !targetsKnown ? (
        <p role="note" className="m-0 px-6 py-3">
          <StatusWord status="warn" /> {targetsUnknownMessage}
        </p>
      ) : null}
      {failure !== null &&
      failure.kind !== 'identifier-taken' &&
      failure.kind !== 'field' ? (
        // On the form the field itself carries a named refusal.
        <FailureCard failure={failure} onRetry={() => setFailure(null)} />
      ) : null}
      <div className="flex flex-wrap gap-6 px-6 py-4">
        {editId !== undefined ? (
          <div className="w-full md:w-64">
            <RevisionHistory key={replacedFiles} declarationId={editId} />
          </div>
        ) : null}
        <div className="flex min-w-0 flex-1 flex-col">
          {editId !== undefined ? (
            <section
              aria-labelledby="edit-diff"
              className="flex flex-col gap-1 pb-3"
            >
              <h2
                id="edit-diff"
                className="m-0 font-mono text-xs uppercase text-ink-muted"
              >
                Changes against revision {current?.revisionCount ?? ''}
              </h2>
              <ul className="m-0 flex list-none flex-col gap-1 p-0 font-mono text-sm">
                {changes.map((change) => (
                  <li key={change.path}>
                    {change.path}{' '}
                    <span className="text-ink-muted">
                      {changeText(change, 'before')}
                    </span>
                    {'  →  '}
                    {changeText(change, 'after')}
                  </li>
                ))}
              </ul>
            </section>
          ) : null}
          <div className="flex flex-wrap gap-2 py-2">
            <span className="min-w-0 break-all font-mono">
              {type.payloadType}
            </span>
            <span className="font-mono text-sm text-ink-muted">
              {[
                type.class,
                osFloors(type.support),
                channels(type.support) && `${channels(type.support)} channel`,
              ]
                .filter(Boolean)
                .join(', ')}
            </span>
          </div>
          {family === 'profile' || duplicateId !== undefined ? (
            <div className="grid gap-2 border-b border-border py-3 md:grid-cols-2">
              <div className="flex flex-col gap-1">
                <label className="font-medium" htmlFor="builder-name">
                  Name
                </label>
                <span className="text-sm text-ink-muted">
                  Shown in the console only.
                </span>
              </div>
              <Input
                id="builder-name"
                value={displayNameValue}
                onChange={(event) => setDisplayName(event.target.value)}
              />
            </div>
          ) : null}
          {editId !== undefined &&
          current !== undefined &&
          family === 'declaration' ? (
            <RenameDeclaration declarationId={editId} name={current.name} />
          ) : null}
          {replacingHostedAsset ? (
            <ReplaceAssetFile
              declarationId={editId}
              type={type.payloadType}
              identifier={identifier}
              payload={loaded}
              onReplaced={() => setReplacedFiles((count) => count + 1)}
            />
          ) : null}
          <div className="grid gap-2 border-b border-border py-3 md:grid-cols-2">
            <div className="flex flex-col gap-1">
              <label className="font-medium" htmlFor="builder-identifier">
                Identifier
              </label>
              <span className="text-sm text-ink-muted">
                Unique, never reused. A new revision keeps it.
              </span>
            </div>
            <div className="flex flex-col gap-1">
              <Input
                id="builder-identifier"
                className="font-mono"
                value={identifier}
                disabled={
                  busy || editId !== undefined || saved?.kind === 'profile'
                }
                aria-invalid={identifierError !== null || undefined}
                aria-describedby={
                  identifierError !== null
                    ? 'builder-identifier-error'
                    : undefined
                }
                onChange={(event) => {
                  setIdentifier(event.target.value)
                  if (failure?.kind === 'identifier-taken') setFailure(null)
                }}
              />
              {identifierError !== null ? (
                <span
                  id="builder-identifier-error"
                  className="text-sm text-fail"
                >
                  ● {identifierError}
                </span>
              ) : null}
            </div>
          </div>
          <AgentBinariesNote payloadType={type.payloadType} />
          {type.payloadType === 'com.apple.configuration.app.managed' ? (
            <p>
              Use an App Store ID, a bundle ID or an HTTPS manifest URL. For app
              configuration passwords, identities or certificates, create the
              matching credential asset first and enter its declaration
              identifier as the asset reference. Do not enter credential values
              here. On devices using declarative management, include this app in
              an activation assigned to the same devices.
            </p>
          ) : null}
          <AccountChangeNote
            type={type.payloadType}
            before={editId === undefined ? undefined : loaded}
            after={payload}
          />
          {type.payloadType === activationType ? (
            <ActivationPicker
              library={library}
              value={payload.StandardConfigurations}
              onChange={(value) =>
                setPayload({ ...payload, StandardConfigurations: value })
              }
              predicate={payload.Predicate}
              onPredicate={(value) => {
                const { Predicate: _removed, ...rest } = payload
                setPayload(
                  value === undefined ? rest : { ...rest, Predicate: value },
                )
              }}
            />
          ) : dataAsset ? (
            <>
              {saved === null && editId === undefined ? (
                <label className="flex flex-col gap-2 text-sm">
                  Asset delivery
                  <NativeSelect
                    value={publicAsset ? 'public' : 'mdm'}
                    onChange={(event) => {
                      setAsset(null)
                      setAssetContentType('')
                      setFailure(null)
                      setPayload(
                        event.target.value === 'public'
                          ? publicDataAssetDraft()
                          : {},
                      )
                    }}
                  >
                    <option value="mdm">
                      Upload a file (MDM authentication)
                    </option>
                    <option value="public">
                      Link to an already-public file (no authentication)
                    </option>
                  </NativeSelect>
                </label>
              ) : null}
              {publicAsset ? (
                <PublicDataAssetFields
                  payload={payload}
                  onChange={setPayload}
                />
              ) : null}
            </>
          ) : replacingHostedAsset ? null : (
            <GeneratedForm
              type={type}
              payload={payload}
              onChange={setPayload}
              serverErrors={serverErrors}
            />
          )}
          {authorRelayHeaders ? (
            <RelayAuthenticationForm
              endpoints={endpoints}
              drafts={relayHeaders}
              allowAdd={saved === null}
              onChange={(drafts) => {
                const proof = currentProtectedRelayProof(sessionIdentity)
                if (
                  proof === null ||
                  (stagedRelay !== null && stagedRelay.proof !== proof)
                ) {
                  setRelayDraft('cleared')
                  return
                }
                setRelayDraft(
                  drafts.length === 0
                    ? null
                    : {
                        headers: drafts,
                        proof,
                        id: crypto.randomUUID(),
                      },
                )
                if (relayDraft === 'cleared') setFailure(null)
              }}
            />
          ) : null}
          {relayNotice === null ? null : <p role="status">{relayNotice}</p>}
          {declarationClass === 'asset' &&
          editId === undefined &&
          credentialKind !== undefined ? (
            <CredentialAssetForm
              key={credentialKind}
              kind={credentialKind}
              values={
                credentialDraft?.kind === credentialKind
                  ? credentialDraft.values
                  : {}
              }
              fileName={
                credentialDraft?.kind === credentialKind
                  ? credentialDraft.fileName
                  : ''
              }
              onValuesChange={(values, fileName) =>
                setCredentialDraft({ kind: credentialKind, values, fileName })
              }
              onChange={(built) => {
                if (!built.ok) {
                  setAsset(null)
                  return
                }
                setAssetContentType(built.contentType)
                setAsset({
                  name: 'credential.json',
                  contentType: built.contentType,
                  bytes: built.bytes,
                })
              }}
            />
          ) : declarationClass === 'asset' &&
            editId === undefined &&
            !publicAsset &&
            !inlineAssetPayloadTypes.has(type?.payloadType ?? '') ? (
            <section
              aria-labelledby="asset-file"
              className="flex flex-col gap-2 py-3"
            >
              <h2 id="asset-file" className="m-0 text-sm font-semibold">
                Asset
              </h2>
              <label
                className="text-sm text-ink-muted"
                htmlFor="asset-content-type"
              >
                Content type
              </label>
              <Input
                id="asset-content-type"
                className="font-mono"
                value={assetContentType}
                onChange={(event) => setAssetContentType(event.target.value)}
              />
              <label
                className="text-sm text-ink-muted"
                htmlFor="asset-file-input"
              >
                File: up to {assetUploadLimitsText}
              </label>
              <Input
                id="asset-file-input"
                type="file"
                onChange={(event) => {
                  const file = event.target.files?.[0]
                  if (file === undefined) return
                  void file.arrayBuffer().then((buffer) => {
                    const bytes = new Uint8Array(buffer)
                    setAsset({ name: file.name, contentType: file.type, bytes })
                    const media =
                      assetContentType === '' ? file.type : assetContentType
                    if (assetContentType === '' && file.type !== '')
                      setAssetContentType(file.type)
                    const limit = maximumUploadBytes(type.payloadType, media)
                    if (bytes.length > limit)
                      setFailure(assetTooLarge(file.name, bytes.length, limit))
                    else if (failure?.kind === 'asset-too-large')
                      setFailure(null)
                  })
                }}
              />
              {asset !== null ? (
                <dl className="m-0 grid grid-cols-2 gap-1 text-sm">
                  <dt className="text-ink-muted">File</dt>
                  <dd className="m-0 font-mono">{asset.name}</dd>
                  <dt className="text-ink-muted">Size</dt>
                  <dd className="m-0 font-mono">
                    {asset.bytes.length.toLocaleString('en-GB')} bytes
                  </dd>
                </dl>
              ) : null}
              <p className="m-0 text-sm text-ink-muted">
                The device checks the content type, size and SHA-256 before it
                uses the file. To change the file later, edit this asset and use
                Replace file.
              </p>
            </section>
          ) : null}
        </div>
        <aside
          aria-label="Preview and validation"
          className="flex w-full flex-col gap-3 xl:w-96"
        >
          <div className="flex flex-col gap-1">
            <span className="font-mono text-xs uppercase text-ink-muted">
              Validation
            </span>
            {failure?.kind === 'field' ? (
              <>
                <span className="text-fail">
                  ● The server refused the save: 1 field. Nothing was saved.
                </span>
                <a
                  href={`#${type === null ? fieldDomId(failure.parameter) : parameterDomId(type.fields, failure.parameter)}`}
                >
                  {failure.parameter}
                </a>
              </>
            ) : attention.length > 0 ? (
              <span className="text-warn">
                ◆ {attention.length}{' '}
                {attention.length === 1 ? 'field needs' : 'fields need'}{' '}
                attention:{' '}
                {attention.map((f) => f.title || f.wireKey).join(', ')}.
              </span>
            ) : null}
            <span className="text-sm text-ink-muted">
              Checks here are hints while you type. The server validates on save
              and is the only authority.
            </span>
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-xs uppercase text-ink-muted">
              {family === 'declaration'
                ? 'Declaration JSON, read-only'
                : 'Profile plist, read-only'}
            </span>
            <Button
              size="sm"
              variant="secondary"
              disabled={preview === null}
              onClick={() =>
                preview === null
                  ? undefined
                  : void navigator.clipboard?.writeText(preview)
              }
            >
              Copy
            </Button>
          </div>
          {preview === null ? (
            <p role="status" className="m-0">
              <StatusWord
                status="fail"
                note={invalidProperties ? 'JSON' : 'plist'}
              />
            </p>
          ) : (
            <pre
              className="m-0 max-h-96 overflow-auto border border-border p-3 font-mono text-xs"
              tabIndex={0}
              aria-label="Configuration preview"
            >
              {preview}
            </pre>
          )}
        </aside>
      </div>
    </div>
  )
}

function DevicesTruncatedNote({ truncated }: { readonly truncated: boolean }) {
  return truncated ? (
    <p role="status" className="m-0 text-sm">
      <StatusWord status="warn" /> {devicesTruncatedNote}
    </p>
  ) : null
}

function DeviceEditorStep({
  title,
  note,
  payloadType,
  selectId,
  summary,
  onBack,
  failure,
  setFailure,
  children,
}: {
  readonly title: string
  readonly note: string
  readonly payloadType: string
  readonly selectId: string
  readonly summary?: ReactNode
  readonly onBack: () => void
  readonly failure: SaveFailure | null
  readonly setFailure: (failure: SaveFailure | null) => void
  readonly children: (props: {
    readonly enrolmentId: string
    readonly busy: boolean
    readonly setBusy: (busy: boolean) => void
  }) => ReactNode
}) {
  const enrolments = useEnrolments()
  const [enrolmentId, setEnrolmentId] = useState('')
  const [busy, setBusy] = useState(false)
  const [edited, setEdited] = useState(false)
  const [pendingChange, setPendingChange] = useState<(() => void) | null>(null)
  const claimEdit = useCallback(() => {
    setEdited(true)
    return () => setEdited(false)
  }, [])
  // A change within the step does not navigate the router. It still replaces
  // the keyed editor, so ask before dropping input just as the shell does.
  const changeEditor = (change: () => void) => {
    if (edited) setPendingChange(() => change)
    else change()
  }
  return (
    <div className="flex min-w-0 flex-col">
      <Header
        back={
          <Button
            variant="ghost"
            disabled={busy}
            onClick={() => changeEditor(onBack)}
          >
            ‹ Choose type
          </Button>
        }
        title={title}
      />
      <Steps step="configure" singleDevice />
      <div role="note" className="flex flex-wrap items-center gap-3 px-6 py-3">
        <StatusWord status="warn" />
        <span>{note}</span>
      </div>
      {failure !== null ? (
        <FailureCard failure={failure} onRetry={() => setFailure(null)} />
      ) : null}
      <div className="flex flex-col gap-3 px-6 py-4">
        <span className="font-mono">Profile, {payloadType}</span>
        {summary}
        <MacEnrolmentSelect
          {...enrolments}
          id={selectId}
          label="Target Mac"
          value={enrolmentId}
          disabled={busy}
          onChange={(next) =>
            changeEditor(() => {
              setFailure(null)
              setEnrolmentId(next)
            })
          }
        />
        {enrolmentId === '' ? null : (
          <UnsavedScope value={claimEdit}>
            {children({ enrolmentId, busy, setBusy })}
          </UnsavedScope>
        )}
      </div>
      <DiscardChangesDialog
        open={pendingChange !== null}
        discardLabel="Discard"
        onKeep={() => setPendingChange(null)}
        onDiscard={() => {
          setPendingChange(null)
          pendingChange?.()
        }}
      />
    </div>
  )
}

function PPPCStep({
  onBack,
  onSaved,
  failure,
  setFailure,
}: {
  readonly onBack: () => void
  readonly onSaved: () => void
  readonly failure: SaveFailure | null
  readonly setFailure: (failure: SaveFailure | null) => void
}) {
  const handleSaved = useCallback(async () => onSaved(), [onSaved])
  const handleError = useCallback(
    (message: string) =>
      setFailure(message === '' ? null : { kind: 'refused', message }),
    [setFailure],
  )
  return (
    <DeviceEditorStep
      title="New privacy preferences profile"
      note="Saving a privacy preferences profile needs a recent sign-in confirmed with your identity provider. An API token or an older sign-in is not enough."
      payloadType={pppcPayloadType}
      selectId="pppc-enrolment"
      onBack={onBack}
      failure={failure}
      setFailure={setFailure}
    >
      {({ enrolmentId, busy, setBusy }) => (
        <PPPCEditor
          key={enrolmentId}
          enrolmentId={enrolmentId}
          disabled={busy}
          onBusyChange={setBusy}
          onSaved={handleSaved}
          onError={handleError}
        />
      )}
    </DeviceEditorStep>
  )
}

function FileVaultStep({
  onBack,
  onSaved,
  failure,
  setFailure,
}: {
  readonly onBack: () => void
  readonly onSaved: () => void
  readonly failure: SaveFailure | null
  readonly setFailure: (failure: SaveFailure | null) => void
}) {
  const handleSaved = useCallback(async () => onSaved(), [onSaved])
  const handleAnomalyResolved = useCallback(async () => {}, [])
  const handleError = useCallback(
    (message: string) =>
      setFailure(message === '' ? null : { kind: 'refused', message }),
    [setFailure],
  )
  return (
    <DeviceEditorStep
      title="New FileVault profile"
      note="Saving a FileVault profile requires a recent sign-in confirmed with your identity provider and instance escrow custody."
      payloadType={fileVaultPayloadType}
      selectId="filevault-enrolment"
      summary={
        <p className="m-0 text-sm text-ink-muted">
          Starting values: Enable On, Defer true, UseRecoveryKey true
          (ForceEnableInSetupAssistant unset), with recovery-key escrow compiled
          by the server when saved for a macOS device enrolment.
        </p>
      }
      onBack={onBack}
      failure={failure}
      setFailure={setFailure}
    >
      {({ enrolmentId, busy, setBusy }) => (
        <FileVaultEditor
          key={enrolmentId}
          enrolmentId={enrolmentId}
          disabled={busy}
          onBusyChange={setBusy}
          onSaved={handleSaved}
          onAnomalyResolved={handleAnomalyResolved}
          onError={handleError}
        />
      )}
    </DeviceEditorStep>
  )
}

type ShownPreview = {
  readonly key: string
  readonly preview: cohort.Preview
  readonly page: cohort.Page
}

export function TargetsStep({
  canSaveProfile,
  type,
  title,
  identifier,
  settingKeys,
  editing,
  saved,
  draft,
  onDraftChange,
  pending,
  busy,
  owner,
  directOnly,
  relayProblem,
  failure,
  onBack,
  onSave,
  onWithdraw,
  onRetry,
}: {
  readonly type: BuilderType
  readonly title: string
  readonly canSaveProfile: boolean
  // The declaration or profile identifier, to find its overlapping settings.
  readonly identifier: string
  readonly settingKeys: string[]
  readonly editing: boolean
  readonly saved: Saved | null
  readonly draft: TargetDraft
  readonly onDraftChange: (draft: TargetDraft) => void
  // The form holds changes the saved source does not have yet.
  readonly pending: boolean
  readonly busy: boolean
  readonly owner: boolean
  readonly directOnly: boolean
  readonly relayProblem: string | null
  readonly failure: SaveFailure | null
  readonly onBack: () => void
  readonly onSave: (enrolmentIds: readonly string[]) => Promise<Saved | null>
  readonly onWithdraw: (
    from: Saved,
    enrolmentIds: readonly string[],
  ) => Promise<Saved | null>
  readonly onRetry: () => void
}) {
  const reviewRef = useRef<HTMLElement>(null)
  const scopeRef = useRef<HTMLElement>(null)
  const canAssignGroup = useCanAssignProfileToGroup()
  const {
    list: enrolments,
    truncated: enrolmentsTruncated,
    retry: retryEnrolments,
  } = useEnrolments()
  const [deviceQuery, setDeviceQuery] = useState('')
  const [choices, setChoices] = useState<cohort.Choices | 'failed' | null>(null)
  const [groupQuery, setGroupQuery] = useState('')
  const { include, exclude } = draft
  // The devices already assigned start ticked. Keep the operator's changes
  // in the workspace so returning to Configure does not reset their scope.
  const devices = draft.devices ?? saved?.enrolmentIds ?? []
  const [withdrawn, setWithdrawn] = useState(0)
  const [shown, setShown] = useState<ShownPreview | null>(null)
  const [computingKey, setComputingKey] = useState<string | null>(null)
  const [reason, setReason] = useState('')
  const [working, setWorking] = useState(false)
  const [savedOnly, setSavedOnly] = useState<string | null>(null)
  const [published, setPublished] = useState<{
    revision: string | null
    count: number
    evidenceHref: string
    // The groups a cohort publish reached, to warn about their members.
    groups: PublishedOverlapTarget | null
  } | null>(null)
  useUnsavedChanges(reason !== '' && published === null)
  // A preview or publish failure: what was saved, and the cohort refusal.
  const [previewFailure, setPreviewFailure] = useState<{
    readonly key: string
    readonly saved: Saved | null
    readonly code: string | undefined
  } | null>(null)
  const request = useRef(0)
  useEffect(() => {
    if (directOnly) return
    let live = true
    cohort
      .loadChoices()
      .then((value) => {
        if (live) setChoices(value)
      })
      .catch(() => {
        if (live) setChoices('failed')
      })
    return () => {
      live = false
    }
  }, [directOnly])
  const kind = cohortKind(type.family, type.payloadType)
  const loadedChoices =
    choices !== null && choices !== 'failed' ? choices : null
  // The cohort engine keys a workload by its proposal id, so a source that
  // already has a published workload is revised under that id, not given a
  // second workload.
  const existing =
    saved === null || loadedChoices === null
      ? undefined
      : loadedChoices.workloads.find(
          (w) =>
            w.kind === kind &&
            (w.sourceId === saved.sourceId ||
              (saved.kind === 'profile' &&
                saved.previousSourceIds.includes(w.sourceId))),
        )
  const [newWorkloadId] = useState(() => crypto.randomUUID())
  const workloadId = existing?.id ?? newWorkloadId
  useEffect(() => {
    if (existing !== undefined && draft.seeded !== existing.id) {
      onDraftChange({
        ...draft,
        seeded: existing.id,
        include: existing.includeGroups,
        exclude: existing.excludeGroups,
      })
    }
  }, [existing, draft, onDraftChange])
  const groups = loadedChoices?.groups ?? []
  const shownGroups = groups.filter((g) =>
    g.name.toLowerCase().includes(groupQuery.trim().toLowerCase()),
  )
  const grouped = !directOnly && include.length + exclude.length > 0
  const selectedAll = include.includes(cohort.allMacOSDevices)
  const missingGroupInclude =
    grouped && include.length === 0 && !existing?.roles.length
  const previewKey =
    saved === null
      ? ''
      : JSON.stringify([
          saved.sourceId,
          saved.fingerprint,
          saved.revisionId,
          [...devices].sort(),
          [...saved.enrolmentIds].sort(),
          workloadId,
          [...include].sort(),
          [...exclude].sort(),
        ])
  const impactInput =
    grouped &&
    !missingGroupInclude &&
    loadedChoices !== null &&
    (saved === null || pending)
      ? JSON.stringify([
          {
            id: workloadId,
            kind,
            revision: '',
            sourceId: saved?.sourceId ?? workloadId,
            roles: existing?.roles ?? [],
            includeGroups: include,
            excludeGroups: exclude,
            exceptions: existing?.exceptions ?? {},
          },
          {
            identifier,
            payloadType: type.payloadType,
            keys: settingKeys,
            changed: pending,
          },
        ])
      : null
  const previewable =
    grouped &&
    !missingGroupInclude &&
    loadedChoices !== null &&
    saved !== null &&
    !pending &&
    !busy
  const computing = previewable && computingKey === previewKey
  const previewFailed =
    previewFailure?.key === previewKey ? previewFailure : null
  const current =
    previewable && shown !== null && shown.key === previewKey ? shown : null

  const runPreview = async (source: Saved) => {
    const token = ++request.current
    setReason('')
    setPreviewFailure(null)
    setShown(null)
    setComputingKey(previewKey)
    try {
      const preview = await cohort.preview([
        {
          id: workloadId,
          kind,
          revision: '',
          sourceId: source.sourceId,
          roles: existing?.roles ?? [],
          includeGroups: [...include],
          excludeGroups: [...exclude],
          exceptions: existing?.exceptions ?? {},
        },
      ])
      const page = await cohort.previewPage(preview.id)
      if (request.current === token)
        setShown({ key: previewKey, preview, page })
    } catch (error) {
      if (request.current === token)
        setPreviewFailure({
          key: previewKey,
          saved: source,
          code: cohortCode(error),
        })
    } finally {
      if (request.current === token) setComputingKey(null)
    }
  }

  // The preview follows the group choice once the source is saved; publish
  // only ever acts on the preview that is on screen.
  useEffect(() => {
    if (!previewable || saved === null || previewKey === '') return
    const scheduled = request.current
    // Defer state changes and discard responses for a scope no longer shown.
    void Promise.resolve().then(() => {
      if (request.current === scheduled) return runPreview(saved)
    })
    return () => {
      request.current += 1
    }
    // runPreview reads the same inputs previewKey is built from.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [previewable, previewKey])

  // A declaration's unticked saved enrolments are withdrawn on publish. A
  // profile's earlier delivery requests are not part of the draft scope.
  const removed =
    saved === null || saved.kind !== 'declaration'
      ? []
      : saved.enrolmentIds.filter((id) => !devices.includes(id))
  const retainedDeclaration = saved?.kind === 'declaration' ? saved : null
  const retained = devices.filter((id) =>
    retainedDeclaration?.enrolmentIds.includes(id),
  )
  const hasNewDirect = devices.length > retained.length
  const priorProfileEnrolments =
    saved?.kind === 'profile'
      ? [
          ...new Set([
            ...saved.previousEnrolmentIds,
            ...saved.enrolmentIds.filter(
              (id) => pending || !devices.includes(id),
            ),
          ]),
        ]
      : []
  const reach =
    current === null
      ? devices.length
      : publishedCount(devices, current.page, current.preview)
  const blocked = current !== null && !current.preview.publishable
  const knownEnrolments =
    enrolments === null || enrolments === 'failed' ? [] : enrolments
  const visibleEnrolments = knownEnrolments.filter((enrolment) =>
    enrolmentMatches(enrolment, deviceQuery),
  )
  const enrolmentTypes = new Map(
    knownEnrolments.map((enrolment) => [
      enrolment.enrolmentId,
      enrolment.enrolmentType,
    ]),
  )
  const platforms = targetPlatforms(knownEnrolments, [
    ...devices,
    ...(current?.page.items ?? [])
      .filter((row) => row.class === 'included')
      .map((row) => row.enrolmentId),
  ])
  const incompleteGroupPreview =
    grouped &&
    (current === null ||
      current.page.nextCursor !== '' ||
      !current.page.complete ||
      current.page.items.length < current.page.total ||
      current.preview.counts.unknown + current.preview.counts.conflicting > 0)
  const groupNames = (ids: readonly string[]) => groupNamesLabel(groups, ids)
  const byId = new Map(knownEnrolments.map((row) => [row.enrolmentId, row]))
  const deviceContext = (id: string) => {
    const row = byId.get(id)
    if (!row || enrolmentLabel(row) === id) return id
    return enrolmentLabel(row) + ' (' + id + ')'
  }
  const checks = devices.map((id) => ({
    id,
    ...platformCheck(byId.get(id), type.support),
  }))
  const incompatible = checks.filter((check) => check.status === 'incompatible')
  const unknown = checks.filter((check) => check.status === 'unknown')
  const matches = checks.length - incompatible.length - unknown.length
  // Withdrawing a declaration does not send a new assignment to the retained devices.
  const changesDirect =
    saved === null ||
    pending ||
    devices.some((id) => !saved.enrolmentIds.includes(id))
  const platformBlocked = changesDirect && incompatible.length > 0
  const writesBeforePreview = grouped && (changesDirect || removed.length > 0)
  const partialPage =
    current !== null &&
    (!current.page.complete ||
      current.page.nextCursor !== '' ||
      current.page.items.length < current.page.total)

  // Without groups the click assigns exactly the ticked devices. With
  // groups and no preview on screen yet, the click saves and assigns the
  // ticked devices only, then puts the preview on screen; the cohort publish
  // waits for a second click on that preview.
  const act = async (overrideReason: string) => {
    if (platformBlocked || (writesBeforePreview && overrideReason !== ''))
      return
    // A refusal from an earlier click is not this click's outcome.
    onRetry()
    setWorking(true)
    setSavedOnly(null)
    setPublished(null)
    let source = saved
    try {
      let savedNow = false
      if (
        source === null ||
        pending ||
        devices.some((id) => !source!.enrolmentIds.includes(id))
      ) {
        source = await onSave(devices)
        if (source === null) return
        savedNow = true
      }
      if (removed.length > 0) {
        source = await onWithdraw(source, removed)
        if (source === null) return
        setWithdrawn((count) => count + removed.length)
      }
      // A preview captured before a save or a withdrawal no longer describes
      // the source; the effect computes a fresh one, and publishing waits for
      // it to be on screen.
      if (grouped && (savedNow || removed.length > 0)) return
      if (!grouped) {
        onDraftChange({ ...draft, edited: false })
        // A withdrawal alone publishes nothing: its own line says what left.
        if (savedNow || removed.length === 0) {
          const enrolment =
            source.kind === 'profile' && source.enrolmentIds.length === 1
              ? source.enrolmentIds[0]
              : undefined
          setPublished({
            revision: source.revisionId,
            count: source.assigned,
            evidenceHref:
              detailPath({ kind: source.kind, id: source.sourceId }) +
              (enrolment === undefined
                ? ''
                : `?${new URLSearchParams({ enrolment })}`),
            groups: null,
          })
        }
        return
      }
      // The preview effect computes it from the saved source; publishing
      // waits for it to be on screen.
      if (current === null) return
      if (!current.preview.publishable && overrideReason === '') return
      await cohort.publish(current.preview.id, overrideReason)
      onDraftChange({ ...draft, seeded: workloadId, edited: false })
      setPublished({
        revision: source.revisionId,
        count: current.preview.counts.included,
        evidenceHref: detailPath({ kind: source.kind, id: source.sourceId }),
        groups: {
          payloadKind: source.kind,
          sourceId: source.sourceId,
          include: [...include],
          exclude: [...exclude],
          exceptions: Object.keys(existing?.exceptions ?? {}).length > 0,
        },
      })
    } catch (error) {
      setShown((value) => (value?.key === previewKey ? null : value))
      setPreviewFailure({
        key: previewKey,
        saved: source,
        code: cohortCode(error),
      })
    } finally {
      setWorking(false)
    }
  }

  // One save sends at most maximumDirectTargets devices: a saved declaration
  // sends only those it is not yet assigned to. A profile is sent one device
  // at a time and has no such bound.
  const directRefusal =
    type.family === 'declaration'
      ? directTargetsRefusal(
          saved === null
            ? devices.length
            : devices.filter((id) => !saved.enrolmentIds.includes(id)).length,
        )
      : null
  // A new declaration needs a direct enrolment. A profile can be imported
  // or replaced without delivery, including before a group preview.
  const saveProfileOnly =
    type.family === 'profile' &&
    canSaveProfile &&
    devices.length === 0 &&
    (saved === null || (pending && saved.kind === 'profile'))
  const unassignedProfile = !grouped && saveProfileOnly
  const saveOnly = async () => {
    const result = await onSave([])
    if (result === null) return
    setSavedOnly(result.sourceId)
    // Saving a declaration revision leaves any scope edits pending.
    if (unassignedProfile) onDraftChange({ ...draft, edited: false })
  }
  const saveForGroup = grouped && !missingGroupInclude && saveProfileOnly
  const canAct =
    relayProblem === null &&
    !busy &&
    !working &&
    !computing &&
    // A group refusal cannot prevent the direct writes needed for a
    // fresh preview. act returns after those writes, before cohort.publish.
    (!blocked || writesBeforePreview) &&
    !platformBlocked &&
    !missingGroupInclude &&
    (!grouped || loadedChoices !== null) &&
    directRefusal === null &&
    (removed.length > 0 ||
      (current !== null
        ? reach > 0
        : grouped
          ? previewable
            ? false
            : saveForGroup ||
              devices.length > 0 ||
              (saved?.kind === 'declaration' && pending)
          : devices.length > 0))
  // Unticking alone only withdraws, so the button says that; otherwise it
  // names both counts.
  const withdrawOnly =
    removed.length > 0 &&
    !grouped &&
    !pending &&
    devices.every((id) => saved?.enrolmentIds.includes(id))
  const actLabel = platformBlocked
    ? 'Resolve incompatible targets'
    : writesBeforePreview && !saveForGroup
      ? 'Apply direct changes and preview group'
      : partialPage
        ? 'Publish group preview'
        : saveForGroup
          ? 'Save and preview group'
          : removed.length === 0
            ? `Publish to ${deviceCountText(reach)}`
            : withdrawOnly
              ? `Withdraw from ${deviceCountText(removed.length)}`
              : `Publish to ${deviceCountText(reach)}, withdraw from ${removed.length}`
  const rows =
    current === null
      ? []
      : [...current.page.items].sort((a, b) => rank(a.class) - rank(b.class))
  const routeColumn = rows.some(
    (row) =>
      typeof (row as unknown as Record<string, unknown>).profileRouteReason ===
      'string',
  )
  const counts = current?.preview.counts
  return (
    <div className="flex min-w-0 flex-col">
      <Header
        back={
          <Button
            variant="ghost"
            disabled={
              (directOnly || type.family === 'profile') && (busy || working)
            }
            onClick={onBack}
          >
            {saved?.protectedRelay === true ? '‹ Configuration' : '‹ Configure'}
          </Button>
        }
        title={title}
      >
        <Button variant="secondary" onClick={() => reviewRef.current?.focus()}>
          Review changes
        </Button>
      </Header>
      {editing ? null : <Steps step="targets" />}
      {platformBlocked ? (
        <p role="alert" id="target-incompatible" className="m-0 px-6 py-3">
          Remove incompatible direct targets or choose another configuration.
          Supported platforms include {osFloors(type.support) || 'none listed'}.
        </p>
      ) : null}
      {writesBeforePreview ? (
        <p id="before-preview" className="m-0 px-6 py-3">
          {changesDirect ? 'This saves the revision. ' : null}
          {changesDirect && devices.length > 0
            ? `Direct assignments are requested for ${deviceCountText(devices.length)} before group review. `
            : null}
          {removed.length > 0
            ? `This withdraws ${deviceCountText(removed.length)} before group review. `
            : null}
          These changes persist if the preview fails or you leave. Group
          publication needs a separate action.
        </p>
      ) : null}
      {relayProblem === null ? null : (
        <p role="status" className="m-0 px-6 py-3">
          {relayProblem}
        </p>
      )}
      {failure !== null ? (
        <FailureCard failure={failure} onRetry={onRetry} />
      ) : null}
      {withdrawn > 0 ? (
        <p role="status" className="m-0 px-6 py-3">
          <StatusWord status="ok" /> Withdrawn from {deviceCountText(withdrawn)}
        </p>
      ) : null}
      {removed.length > 0 ? (
        <p className="m-0 px-6 py-3">
          <StatusWord status="warn" /> {withdrawNote(removed.length)}
        </p>
      ) : null}
      <div className="grid min-w-0 items-start gap-4 px-6 py-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
        <section
          ref={scopeRef}
          tabIndex={-1}
          aria-label="Assignment scope"
          className="flex min-w-0 flex-col gap-4"
        >
          <h2 className="m-0 text-base font-semibold">Scope</h2>
          {directOnly ? (
            <p className="m-0 text-sm text-ink-muted">
              Relays with protected headers can only be assigned to individual
              devices.
            </p>
          ) : (
            <div className="flex min-w-0 flex-1 flex-col gap-2">
              <div className="font-medium">Fleet groups</div>
              {type.family === 'profile' && grouped ? (
                <p className="m-0">
                  Group previews here cover Macs.{' '}
                  {canAssignGroup
                    ? 'For iPhones and iPads, open the saved profile and choose Assign to a group.'
                    : 'Ask an administrator to assign the saved profile to iPhones and iPads.'}
                  {saved?.kind === 'profile' && !pending ? (
                    <>
                      {' '}
                      <Link
                        className="ui-inline-link"
                        to={detailPath({ kind: 'profile', id: saved.sourceId })}
                      >
                        Open saved profile
                      </Link>
                    </>
                  ) : null}
                </p>
              ) : null}
              {choices === 'failed' ? (
                <ErrorState message={groupsFailedMessage} />
              ) : null}
              <label className="sr-only" htmlFor="target-group-search">
                Search groups
              </label>
              <Input
                id="target-group-search"
                placeholder="Search groups"
                value={groupQuery}
                onChange={(event) => setGroupQuery(event.target.value)}
              />
              {shownGroups.map((group) => (
                <label key={group.id} className="flex items-baseline gap-2">
                  <input
                    type="checkbox"
                    aria-describedby={
                      group.memberCount !== null
                        ? 'group-size-' + group.id
                        : undefined
                    }
                    checked={include.includes(group.id)}
                    disabled={
                      busy ||
                      working ||
                      (selectedAll && group.id !== cohort.allMacOSDevices)
                    }
                    onChange={(event) =>
                      onDraftChange({
                        ...draft,
                        edited: true,
                        include: event.target.checked
                          ? group.id === cohort.allMacOSDevices
                            ? [group.id]
                            : [...include, group.id]
                          : include.filter((id) => id !== group.id),
                      })
                    }
                  />
                  <span>{group.name}</span>
                  {group.memberCount !== null ? (
                    <span
                      id={'group-size-' + group.id}
                      aria-hidden="true"
                      className="text-ink-muted"
                    >
                      {group.memberCount}{' '}
                      {group.memberCount === 1 ? 'member' : 'members'}
                    </span>
                  ) : null}
                </label>
              ))}
              {missingGroupInclude && (
                <p role="status" className="m-0">
                  Choose an include group or All devices before excluding
                  groups.
                </p>
              )}
              {shownGroups
                .filter((group) => group.id !== cohort.allMacOSDevices)
                .map((group) => (
                  <label
                    key={`exclude-${group.id}`}
                    className="flex items-baseline gap-2"
                  >
                    <input
                      type="checkbox"
                      checked={exclude.includes(group.id)}
                      onChange={(event) =>
                        onDraftChange({
                          ...draft,
                          edited: true,
                          exclude: event.target.checked
                            ? [...exclude, group.id]
                            : exclude.filter((id) => id !== group.id),
                        })
                      }
                    />
                    <span>Exclude: {group.name}</span>
                  </label>
                ))}
            </div>
          )}
          <div className="flex min-w-0 flex-1 flex-col gap-2">
            <div className="font-medium">Individual devices</div>
            {enrolments === null ? <p role="status">Loading devices…</p> : null}
            {enrolments === 'failed' ? (
              <EnrolmentsLoadFailure retry={retryEnrolments} />
            ) : null}
            {knownEnrolments.length > 0 ? (
              <div>
                <label htmlFor="builder-device-search">
                  Search individual devices
                </label>
                <Input
                  id="builder-device-search"
                  type="search"
                  value={deviceQuery}
                  onChange={(event) => setDeviceQuery(event.target.value)}
                />
              </div>
            ) : null}
            {enrolments !== null &&
            enrolments !== 'failed' &&
            visibleEnrolments.length === 0 ? (
              <p role="status">
                {knownEnrolments.length === 0
                  ? 'No active MDM enrolments are listed.'
                  : 'No listed devices match this search.'}
              </p>
            ) : null}
            {visibleEnrolments.map((enrolment) => (
              <label
                key={enrolment.enrolmentId}
                className="flex flex-wrap items-baseline gap-2"
              >
                <input
                  type="checkbox"
                  checked={devices.includes(enrolment.enrolmentId)}
                  disabled={busy || working}
                  onChange={(event) =>
                    onDraftChange({
                      ...draft,
                      edited: true,
                      devices: event.target.checked
                        ? [...devices, enrolment.enrolmentId]
                        : devices.filter((id) => id !== enrolment.enrolmentId),
                    })
                  }
                />
                <span>{enrolmentLabel(enrolment)}</span>
                <span className="text-sm text-ink-muted">include</span>
                <span className="font-mono text-sm text-ink-muted">
                  {enrolmentDetail(enrolment)}
                </span>
              </label>
            ))}
            <DevicesTruncatedNote truncated={enrolmentsTruncated} />
            {directRefusal !== null ? (
              <ErrorState message={directRefusal} />
            ) : null}
          </div>
        </section>
        <div className="min-w-0">
          {priorProfileEnrolments.length === 0 ? null : (
            <section
              aria-labelledby="prior-profile-heading"
              className="flex flex-col gap-2 px-6 py-3"
            >
              <h2
                id="prior-profile-heading"
                className="m-0 text-sm font-semibold"
              >
                Prior profile delivery requests
              </h2>
              <p className="m-0 text-sm text-ink-muted">
                Earlier delivery requests were accepted for these enrolments.
                This is not proof of delivery or installation. Unticking an
                enrolment does not withdraw its earlier request.
              </p>
              <p className="m-0 break-words font-mono text-sm">
                {priorProfileEnrolments.map(deviceContext).join(', ')}
              </p>
            </section>
          )}
          <section
            ref={reviewRef}
            tabIndex={-1}
            aria-labelledby="preview-heading"
            className="flex min-w-0 flex-col gap-3 rounded border border-border p-4"
          >
            <div className="flex flex-wrap items-baseline gap-3">
              <h2 id="preview-heading" className="m-0 text-sm font-semibold">
                Preview before publish
              </h2>
              {current !== null ? (
                <span className="font-mono text-sm text-ink-muted">
                  Cohort preview computed{' '}
                  <Timestamp
                    value={{ kind: 'rfc3339', value: current.preview.asOf }}
                  />
                  , preview token pv {current.preview.id.slice(0, 8)}
                </span>
              ) : null}
            </div>
            <div className="flex flex-col gap-1 rounded border border-border p-3 text-sm">
              {impactInput !== null ? (
                <DraftImpact
                  key={impactInput}
                  input={impactInput}
                  label={deviceContext}
                />
              ) : null}
              <strong>Direct targets</strong>
              <p role="status" className="m-0">
                {checks.length} selected · {matches} platform{' '}
                {matches === 1 ? 'match' : 'matches'} · {incompatible.length}{' '}
                incompatible · {unknown.length} unknown
              </p>
              {checks.length === 0 ? (
                <p className="m-0">No direct devices selected.</p>
              ) : (
                <p className="m-0 text-ink-muted">
                  The server checks final eligibility, including channels,
                  supervision and individual settings.
                </p>
              )}
              {checks
                .filter((item) => item.status !== 'match')
                .map((item) => (
                  <p className="m-0 break-words" key={item.id}>
                    {deviceContext(item.id)} · {item.reason}
                  </p>
                ))}
              {removed.length > 0 ? (
                <p className="m-0 break-words">
                  Withdraw from {removed.map(deviceContext).join(', ')}
                </p>
              ) : null}
            </div>
            <FactList
              label="Intended scope"
              items={[
                {
                  label: 'Configuration type',
                  value: configurationTypeLabel(type),
                },
                {
                  label: 'Included groups',
                  value: groupNames(directOnly ? [] : include),
                },
                {
                  label: 'Excluded groups',
                  value: groupNames(directOnly ? [] : exclude),
                },
                {
                  label: 'Checked direct enrolments',
                  value: devices.map(deviceContext).join(', ') || 'None',
                },
                {
                  label: 'Schema platforms',
                  value:
                    osFloors(type.support) || 'Not specified by the schema',
                },
                {
                  label: 'Platforms in scope',
                  value: (
                    <>
                      {platforms.known.join(', ') ||
                        (devices.length === 0 && !grouped
                          ? 'None selected'
                          : 'None known')}
                      {platforms.unknown > 0
                        ? `; unknown on ${platforms.unknown} targets`
                        : ''}
                      {incompleteGroupPreview
                        ? '; group scope not fully known'
                        : ''}
                    </>
                  ),
                },
                ...(hasNewDirect
                  ? [
                      {
                        label:
                          type.family === 'profile'
                            ? 'Profile draft channel'
                            : 'New direct assignment channel',
                        value: 'Device',
                      },
                    ]
                  : []),
                ...(retainedDeclaration !== null && retained.length > 0
                  ? [
                      {
                        label: 'Retained direct assignment channels',
                        value: (
                          <RetainedDeclarationChannels
                            key={retainedDeclaration.sourceId}
                            sourceId={retainedDeclaration.sourceId}
                            enrolmentIds={retained}
                          />
                        ),
                      },
                    ]
                  : []),
              ]}
            />
            <p className="m-0 text-sm text-ink-muted">
              Scope is intent, not delivery. Group exclusions do not remove
              separately selected direct devices. Within the group preview,
              precedence is device exception, then exclude, then include.
            </p>
            {!directOnly &&
            existing !== undefined &&
            (existing.roles.length > 0 ||
              Object.keys(existing.exceptions).length > 0) ? (
              <div className="text-sm text-ink-muted">
                Existing cohort filters ·{' '}
                {existing.roles.length > 0
                  ? `roles ${existing.roles.join(', ')}`
                  : 'all roles'}
                <ExceptionList
                  devices={loadedChoices?.devices ?? []}
                  exceptions={existing.exceptions}
                />
              </div>
            ) : null}
            {computing ? <p role="status">Computing group preview</p> : null}
            {grouped && previewFailed !== null ? (
              <div className="flex flex-col gap-1">
                {previewFailed.saved === null ? (
                  <ErrorState message={failedMessage} />
                ) : (
                  <ErrorState
                    title={[
                      'Revision',
                      previewFailed.saved.revisionId === null
                        ? ''
                        : revisionText(previewFailed.saved.revisionId),
                      previewFailed.saved.kind === 'profile'
                        ? `saved; delivery requested for ${deviceCountText(previewFailed.saved.assigned)}`
                        : `saved and assigned to ${deviceCountText(previewFailed.saved.assigned)}`,
                    ]
                      .filter(Boolean)
                      .join(' ')}
                    message={withCode(
                      'The group preview or publication could not be confirmed.',
                      previewFailed.code,
                    )}
                  />
                )}
                {previewable && saved !== null ? (
                  <div>
                    <Button
                      variant="secondary"
                      disabled={working || computing}
                      onClick={() => void runPreview(saved)}
                    >
                      Retry group preview
                    </Button>
                  </div>
                ) : null}
              </div>
            ) : null}
            {counts !== undefined && current !== null ? (
              <>
                <div className="flex flex-wrap items-center gap-3">
                  <strong>Group changes</strong>
                  <span>
                    {counts.add} new · {counts.change} changed ·{' '}
                    {counts.withdraw} withdrawn · {counts.unchanged} unchanged
                  </span>
                  <span>
                    Expires{' '}
                    <Timestamp
                      value={{
                        kind: 'rfc3339',
                        value: current.preview.expiresAt,
                      }}
                    />
                  </span>
                  <Button
                    variant="secondary"
                    disabled={working || computing || saved === null}
                    onClick={() => {
                      if (saved !== null) void runPreview(saved)
                    }}
                  >
                    Refresh group preview
                  </Button>
                </div>
                {partialPage ? (
                  <p className="m-0">
                    Only part of this preview is visible. Counts cover the full
                    group preview. Direct devices may overlap.
                  </p>
                ) : null}
                <dl className="m-0 flex flex-wrap gap-6">
                  {(
                    [
                      ['Included', counts.included],
                      ['Excluded', counts.excluded],
                      ['Unknown', counts.unknown],
                      ['Conflicting', counts.conflicting],
                    ] as const
                  ).map(([label, value]) => (
                    <div key={label}>
                      <dt className="font-mono text-xs uppercase text-ink-muted">
                        {label}
                      </dt>
                      <dd className="m-0 text-2xl font-semibold">{value}</dd>
                    </div>
                  ))}
                </dl>
                <div
                  className="overflow-x-auto"
                  role="region"
                  aria-label="Preview targets"
                  tabIndex={0}
                >
                  <table className="w-full text-sm">
                    <caption className="sr-only">Preview targets</caption>
                    <thead>
                      <tr>
                        <th scope="col" className="text-left">
                          Device
                        </th>
                        <th scope="col" className="text-left">
                          Outcome
                        </th>
                        <th scope="col" className="text-left">
                          Channel
                        </th>
                        <th scope="col" className="text-left">
                          Reason
                        </th>
                        <th scope="col" className="text-left">
                          Source freshness
                        </th>
                        {routeColumn ? (
                          <th scope="col" className="text-left">
                            Predicted route
                          </th>
                        ) : null}
                      </tr>
                    </thead>
                    <tbody>
                      {rows.map((row) => (
                        <tr key={`${row.deviceId}:${row.workloadId}`}>
                          <td>
                            {byId.has(row.enrolmentId) ? (
                              <div>
                                {enrolmentLabel(byId.get(row.enrolmentId)!)}
                              </div>
                            ) : null}
                            {byId.has(row.enrolmentId) ? null : (
                              <span className="font-mono">{row.deviceId}</span>
                            )}
                            <IdentifierMenu
                              subject="Device"
                              ids={[
                                { label: 'device ID', value: row.deviceId },
                                ...(row.enrolmentId &&
                                row.deviceId !== row.enrolmentId
                                  ? [
                                      {
                                        label: 'enrolment ID',
                                        value: row.enrolmentId,
                                      },
                                    ]
                                  : []),
                              ]}
                            />
                          </td>
                          <td>
                            <StatusWord
                              status={outcomeStatus(row.class)}
                              note={row.class}
                            />
                          </td>
                          <td>
                            {row.class === 'included'
                              ? enrolmentChannel(
                                  enrolmentTypes.get(row.enrolmentId),
                                )
                              : row.class === 'excluded'
                                ? 'Not included'
                                : 'Unresolved'}
                          </td>
                          <td>
                            {row.delta} {row.reasons.at(-1)?.detail ?? ''}
                          </td>
                          <td className="font-mono">
                            {row.sources
                              .map((s) => `${s.kind} ${s.freshness}`)
                              .join(', ')}
                          </td>
                          {routeColumn ? (
                            <td className="font-mono">
                              {String(
                                (row as unknown as Record<string, unknown>)
                                  .profileRouteReason ?? 'none',
                              )}
                            </td>
                          ) : null}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <p className="m-0 text-sm text-ink-muted">
                  Showing {rows.length} of {current.page.total}. Unknown and
                  conflicting rows sort first. Channels come from matching fleet
                  enrolments, not the group preview itself.
                </p>
              </>
            ) : null}
            {blocked && counts !== undefined ? (
              <section
                aria-labelledby="override-heading"
                className="flex flex-col gap-2 border border-border p-4"
              >
                <div id="publish-blocked">
                  <StatusWord status="warn" />{' '}
                  <span id="override-heading">
                    Publication blocked · {counts.unknown} unknown ·{' '}
                    {counts.conflicting} conflicting.
                  </span>{' '}
                  {writesBeforePreview
                    ? 'Apply direct changes first. This group preview will be replaced before publication.'
                    : 'Refresh the facts or correct the enrolments.'}
                </div>
                {owner ? (
                  <>
                    <div className="text-sm text-ink-muted">
                      Owner override publishes to the included targets.
                      Unresolved targets retain their previous desired state.
                      Your reason is kept in the audit log.
                    </div>
                    <label
                      htmlFor="override-reason"
                      className="text-sm text-ink-muted"
                    >
                      Reason
                    </label>
                    <Input
                      id="override-reason"
                      disabled={writesBeforePreview || working || computing}
                      placeholder={`Why it is safe to leave these ${counts.unknown + counts.conflicting} out for now`}
                      value={reason}
                      onChange={(event) => setReason(event.target.value)}
                    />
                  </>
                ) : null}
                <div className="flex flex-wrap gap-2">
                  <Button
                    variant="secondary"
                    disabled={working || computing || saved === null}
                    onClick={() => {
                      if (saved !== null) void runPreview(saved)
                    }}
                  >
                    Refresh facts
                  </Button>
                  {owner ? (
                    <Button
                      variant="secondary"
                      disabled={
                        platformBlocked ||
                        writesBeforePreview ||
                        working ||
                        computing ||
                        reason.trim() === ''
                      }
                      onClick={() => void act(reason.trim())}
                    >
                      {`Publish to ${counts.included}, leave ${counts.unknown + counts.conflicting} out`}
                    </Button>
                  ) : null}
                </div>
              </section>
            ) : null}
            {type.family === 'declaration' &&
            saved === null &&
            devices.length === 0 ? (
              <p className="m-0 text-sm text-ink-muted">
                A new declaration requires at least one direct device. The first
                save assigns it to those devices.
              </p>
            ) : null}
            {unassignedProfile ? (
              <p className="m-0 text-sm text-ink-muted">
                Save to the library now and choose the devices later. No
                delivery will be requested.
              </p>
            ) : null}
            {savedOnly !== null ? (
              <p role="status">
                Revision saved without changing assignments.{' '}
                <Link
                  className="ui-inline-link"
                  to={detailPath({ kind: type.family, id: savedOnly })}
                >
                  Open saved configuration
                </Link>
              </p>
            ) : null}
            <div className="flex flex-wrap gap-2 border-t border-border pt-3">
              <Button variant="ghost" onClick={() => scopeRef.current?.focus()}>
                Back to scope
              </Button>
              {unassignedProfile ||
              (editing && type.family === 'declaration') ? (
                <Button
                  variant={unassignedProfile ? 'primary' : 'secondary'}
                  disabled={busy || working || (!unassignedProfile && !pending)}
                  onClick={() => void saveOnly()}
                >
                  Save without assigning
                </Button>
              ) : null}
              {unassignedProfile ||
              (savedOnly !== null &&
                !canAct &&
                devices.length === 0 &&
                !grouped) ? null : (
                <Button
                  disabled={!canAct}
                  aria-describedby={
                    platformBlocked
                      ? 'target-incompatible'
                      : writesBeforePreview
                        ? 'before-preview'
                        : blocked
                          ? 'publish-blocked'
                          : undefined
                  }
                  onClick={() => void act('')}
                >
                  {actLabel}
                </Button>
              )}
            </div>
            {published !== null ? (
              <div
                role="status"
                className="flex flex-col gap-1 border border-border p-4"
              >
                <div>
                  Revision{' '}
                  {published.revision === null
                    ? ''
                    : revisionText(published.revision)}{' '}
                  {published.groups === null
                    ? `saved and assigned to ${deviceCountText(published.count)}`
                    : `saved; cohort publication accepted for a group preview of ${deviceCountText(published.count)}`}
                </div>
                <div className="text-sm text-ink-muted">
                  This confirms intent, not delivery or application. Check
                  delivery evidence for device reports.
                </div>
                <div>
                  <Button variant="secondary" href={published.evidenceHref}>
                    View delivery evidence
                  </Button>
                </div>
                {saved !== null ? (
                  <SettingOverlapNotice
                    kind={saved.kind}
                    identifier={identifier}
                    enrolmentIds={saved.enrolmentIds}
                  />
                ) : null}
                {published.groups !== null ? (
                  <PublishedGroupOverlap target={published.groups} />
                ) : null}
              </div>
            ) : null}
          </section>
        </div>
      </div>
    </div>
  )
}

function enrolmentChannel(
  type: MDMFleetEnrolment['enrolmentType'] | undefined,
): string {
  switch (type) {
    case 'device':
    case 'user-enrollment-device':
      return 'Device'
    case 'user':
    case 'shared-ipad':
    case 'user-enrollment':
      return 'User'
    case undefined:
      return 'Unknown'
  }
}

function RetainedDeclarationChannels({
  sourceId,
  enrolmentIds,
}: {
  readonly sourceId: string
  readonly enrolmentIds: readonly string[]
}) {
  const [evidence, setEvidence] = useState<{
    readonly readAt: string
    readonly channels: ReadonlyMap<string, MDMDeclarationAssignment['channel']>
  } | null>(null)
  useEffect(() => {
    const controller = new AbortController()
    listMDMDeclarations(controller.signal)
      .then((result) => {
        if (controller.signal.aborted) return
        const assignmentRows =
          result.items.find((item) => item.id === sourceId)?.assignments ?? []
        const channels = new Map<string, MDMDeclarationAssignment['channel']>()
        for (const row of assignmentRows) {
          if (row.ownership === 'direct')
            channels.set(row.enrolmentId, row.channel)
        }
        setEvidence({ readAt: result.readAt, channels })
      })
      .catch(() => {
        // Neither an unavailable read nor an omitted row proves a channel.
      })
    return () => controller.abort()
  }, [sourceId])
  return (
    <>
      <ul className="m-0 list-none p-0 font-mono">
        {enrolmentIds.map((id) => {
          const channel = evidence?.channels.get(id)
          return (
            <li key={id}>
              {id}:{' '}
              {channel === 'user'
                ? 'User'
                : channel === 'device'
                  ? 'Device'
                  : 'Unknown'}
            </li>
          )
        })}
      </ul>
      {evidence === null ? null : (
        <span className="text-sm text-ink-muted">
          Declaration assignments read{' '}
          <Timestamp value={{ kind: 'rfc3339', value: evidence.readAt }} />
        </span>
      )}
    </>
  )
}

// Devices both ticked and covered by an included group count once. When the
// preview page is incomplete the overlap is unknown, so the larger side is
// reported rather than a sum that could overstate the change.
function publishedCount(
  direct: readonly string[],
  page: cohort.Page | null,
  preview: cohort.Preview,
): number {
  if (page === null || !page.complete || page.items.length < page.total)
    return Math.max(direct.length, preview.counts.included)
  const union = new Set(direct)
  for (const item of page.items)
    if (item.class === 'included') union.add(item.enrolmentId)
  return union.size
}

function cohortCode(error: unknown): string | undefined {
  return error instanceof ConsoleAPIError &&
    error.cause.kind === 'http-status' &&
    error.cause.code !== null
    ? error.cause.code
    : undefined
}

function rank(value: cohort.Decision['class']): number {
  return value === 'unknown' || value === 'conflicting'
    ? 0
    : value === 'excluded'
      ? 1
      : 2
}

function outcomeStatus(value: cohort.Decision['class']) {
  switch (value) {
    case 'included':
      return 'ok' as const
    case 'excluded':
      return 'info' as const
    case 'unknown':
      return 'warn' as const
    case 'conflicting':
      return 'fail' as const
  }
}
