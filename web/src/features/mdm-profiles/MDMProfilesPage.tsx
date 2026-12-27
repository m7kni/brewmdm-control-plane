import { useCallback, useEffect, useRef, useState } from 'react'
import { Link } from 'react-router'
import { CreateDrawer } from '../../components/create-drawer'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Button,
  CreateDialog,
  Field,
  IdentifierCopy,
  ListPage,
  Table,
  type TableColumn,
} from '../../components'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { consoleLinkVisible } from '../../lib/console-links'
import { enrolmentPath, groupDetailPath } from '../fleet-groups/group-model'
import { loadGroupDirectory } from '../library-assignments/group-directory'
import { ProfileImportTarget } from '../mdm-configuration/ProfileImportTarget'
import {
  noImportTarget,
  type ResolvedImportTarget,
  type ImportTargets,
} from '../mdm-configuration/import-target'
import {
  profileAPIErrorMessage,
  profileUUIDRefusalMessage,
  profileRejectionMessages,
} from './profile-refusal'
import { queueProfileUploads } from './queue-profile-uploads'
import {
  GroupSettingOverlapNotice,
  SettingOverlapNotice,
} from '../mdm-configuration/SettingOverlapNotice'
import {
  createGroupProfileAssignment,
  listMDMProfileDeliveryHistory,
  getSystemExtensionsEditorSchema,
  getSystemExtensionsEditorDocument,
  importMDMProfile,
  saveSystemExtensionsEditor,
  type MDMProfileDelivery,
  type MDMProfileDeliveryHistory,
  uploadMDMProfile,
} from './mdm-profiles-api'
import { profileTooLarge, profileTooLargeMessage } from './profile-upload-limit'
import { AssignmentProfileDownloads } from './AssignmentProfileDownloads'
import { GroupDeliveryPanel } from './GroupDeliveryPanel'
import { ProfileDownloadButton } from './ProfileDownloadButton'
import { PPPCEditor } from './PPPCEditor'
import { FileVaultEditor } from './FileVaultEditor'
import { SystemExtensionsEditor } from './SystemExtensionsEditor'
import { BaselineDeclarationEditor } from './BaselineDeclarationEditor'
import { baselineTitles, type BaselineKind } from './baseline-form'
import { ProfileBaselineEditor } from './ProfileBaselineEditor'
import { CustomPreferenceEditor } from './CustomPreferenceEditor'
import {
  profileBaselineKinds,
  profileBaselineTitles,
  type ProfileBaselineKind,
} from './profile-baseline-form'

const baselineKinds: readonly BaselineKind[] = [
  'passcode',
  'diskmanagement',
  'background_tasks',
  'extensible_sso',
]

// Stable transport identity prevents schema reloads while the page rerenders.
const systemExtensionsAPI = {
  schema: getSystemExtensionsEditorSchema,
  document: getSystemExtensionsEditorDocument,
  save: saveSystemExtensionsEditor,
}

export function MDMProfilesPage() {
  const {
    hasCapability,
    administrativeAuthority,
    deviceGroupScoped,
    sessionIdentity,
  } = useCapabilities()
  const canRead = hasCapability('operations.read')
  // Reuse the device selector's authorised read. The assignment read may
  // only know an enrolment ID for a device without an agent.
  const [names, setNames] = useState<{
    session: object
    byEnrolment: ReadonlyMap<string, string>
  }>()
  const rememberNames = useCallback(
    (targets: ImportTargets) => {
      const byEnrolment = new Map<string, string>()
      for (const option of targets.devices) {
        if (option.via === 'enrolment')
          byEnrolment.set(option.enrolmentId, option.name)
      }
      setNames({ session: sessionIdentity, byEnrolment })
    },
    [sessionIdentity],
  )
  const canUpload = hasCapability('operations.create')
  const canEdit = canUpload
  // Importing raw profile files is reserved to fleet-wide Owners and Admins
  // with software.manage. Typed settings forms (including FileVault and custom
  // preferences) use operations.create.
  const canAddCustom =
    administrativeAuthority &&
    hasCapability('software.manage') &&
    !deviceGroupScoped
  // Keep the chosen file and target's key on failure so Retry can replay a
  // receipt that was committed but did not reach the browser.
  const requestKeys = useRef(new Map<string, string>())
  const fileInput = useRef<HTMLInputElement>(null)
  const [target, setTarget] = useState<ResolvedImportTarget>(noImportTarget)
  // The policy editors and the delivery history work on one device.
  const enrolmentId = target.kind === 'device' ? target.enrolmentId : ''
  const [notice, setNotice] = useState('')
  const [importedProfileId, setImportedProfileId] = useState<string | null>(
    null,
  )
  // Keep the exact direct-upload receipt so older or unrelated layer
  // evaluations cannot stand in for this revision.
  const [uploaded, setUploaded] = useState<{
    readonly receipt: MDMProfileDelivery
    readonly enrolmentId: string
  } | null>(null)
  // The standing group assignment of the last group import, read back for
  // members that already set the same key.
  const [importedGroup, setImportedGroup] = useState<string | null>(null)
  const [interactive, setInteractive] = useState(false)
  const [visibleName, setVisibleName] = useState('')
  const [file, setFile] = useState<File | null>(null)
  const [history, setHistory] = useState<{
    readonly enrolmentId: string
    readonly sessionIdentity: object
    readonly read: MDMProfileDeliveryHistory
  } | null>(null)
  const currentHistory =
    canRead &&
    history?.enrolmentId === enrolmentId &&
    history.sessionIdentity === sessionIdentity
      ? history.read
      : undefined
  const deliveries = currentHistory?.deliveries ?? []
  const hasGroupConflict =
    hasCapability('device-groups.read') &&
    deliveries.some((delivery) =>
      delivery.layerConflict?.claimants.some(
        (claimant) => claimant.selectorKind === 'group',
      ),
    )
  const [conflictDirectory, setConflictDirectory] = useState<{
    readonly session: object
    readonly names: ReadonlyMap<string, string>
  }>()
  useEffect(() => {
    if (!hasGroupConflict) return
    let active = true
    void loadGroupDirectory().then(
      ({ groups }) => {
        if (active)
          setConflictDirectory({
            session: sessionIdentity,
            names: new Map(groups.map(({ id, name }) => [id, name])),
          })
      },
      () => {
        if (active) setConflictDirectory(undefined)
      },
    )
    return () => {
      active = false
    }
  }, [hasGroupConflict, sessionIdentity, currentHistory])
  const conflictGroupNames =
    hasGroupConflict && conflictDirectory?.session === sessionIdentity
      ? conflictDirectory?.names
      : undefined
  const [historyError, setHistoryError] = useState('')
  const [error, setError] = useState('')
  const [importOpen, setImportOpen] = useState(false)
  const [drawerOpen, setDrawerOpen] = useState(false)
  // The policy editor shown in the drawer; each stays mounted, hidden when not chosen.
  const [activeEditor, setActiveEditor] = useState<string | null>('pppc')
  // Bumped after a group import so the standing assignments are read again.
  const [assignmentsVersion, setAssignmentsVersion] = useState(0)
  const [busy, setBusy] = useState(false)
  // Busy notifications belong to one editor; an idle sibling (including its
  // unmount cleanup) must not release another editor's in-flight operation.
  const [privacyBusy, setPrivacyBusy] = useState(false)
  const [fileVaultBusy, setFileVaultBusy] = useState(false)
  const editorBusy = privacyBusy || fileVaultBusy
  const [documentId, setDocumentId] = useState<string | undefined>()
  const [fileVaultDocumentId, setFileVaultDocumentId] = useState<
    string | undefined
  >()
  const [editorVersion, setEditorVersion] = useState(0)
  const [fileVaultVersion, setFileVaultVersion] = useState(0)
  const [systemExtensionsDocumentId, setSystemExtensionsDocumentId] = useState<
    string | undefined
  >()
  const [systemExtensionsVersion, setSystemExtensionsVersion] = useState(0)
  const [systemExtensionsBusy, setSystemExtensionsBusy] = useState(false)
  const [baselineBusy, setBaselineBusy] = useState<
    Record<BaselineKind, boolean>
  >({
    passcode: false,
    diskmanagement: false,
    background_tasks: false,
    extensible_sso: false,
  })
  const [baselineVersion, setBaselineVersion] = useState<
    Record<BaselineKind, number>
  >({ passcode: 0, diskmanagement: 0, background_tasks: 0, extensible_sso: 0 })
  const [customPreferenceBusy, setCustomPreferenceBusy] = useState(false)
  const [customPreferenceVersion, setCustomPreferenceVersion] = useState(0)
  const baselineWorking = Object.values(baselineBusy).some(Boolean)
  const [profileBaselineBusy, setProfileBaselineBusy] = useState<
    Record<ProfileBaselineKind, boolean>
  >({
    firewall: false,
    gatekeeper: false,
    managed_login_items: false,
    notifications: false,
  })
  const [profileBaselineVersion, setProfileBaselineVersion] = useState<
    Record<ProfileBaselineKind, number>
  >({ firewall: 0, gatekeeper: 0, managed_login_items: 0, notifications: 0 })
  const profileBaselineWorking =
    Object.values(profileBaselineBusy).some(Boolean)
  const locked =
    busy ||
    editorBusy ||
    systemExtensionsBusy ||
    customPreferenceBusy ||
    baselineWorking ||
    profileBaselineWorking

  // One generation counts every delivery-history read, automatic and explicit.
  // A read applies its result only while it is still the newest one started,
  // so a slow older response never replaces newer deliveries.
  const historyGeneration = useRef(0)

  const refresh = async () => {
    if (!canRead || enrolmentId.trim() === '') return
    const generation = ++historyGeneration.current
    setBusy(true)
    try {
      const read = await listMDMProfileDeliveryHistory(enrolmentId.trim())
      if (generation === historyGeneration.current) {
        setHistory({ enrolmentId, sessionIdentity, read })
        setHistoryError('')
      }
    } catch (caught) {
      if (generation === historyGeneration.current)
        setHistoryError(
          profileError('The delivery history could not be loaded.', caught),
        )
    } finally {
      setBusy(false)
    }
  }

  // Choosing a device reads its delivery history at once; Refresh re-reads it.
  // It never touches the shared busy flag, so a change of device mid-load
  // cannot leave the page locked.
  useEffect(() => {
    // Choosing another device, or none, retires any read still in flight.
    const generation = ++historyGeneration.current
    if (!canRead || enrolmentId.trim() === '') return
    listMDMProfileDeliveryHistory(enrolmentId.trim())
      .then((read) => {
        if (generation === historyGeneration.current) {
          setHistory({ enrolmentId, sessionIdentity, read })
          setHistoryError('')
        }
      })
      .catch((caught: unknown) => {
        if (generation === historyGeneration.current)
          setHistoryError(
            profileError('The delivery history could not be loaded.', caught),
          )
      })
  }, [canRead, enrolmentId, sessionIdentity])

  // A successful import closes the dialog, without confirming device delivery.
  const upload = async (): Promise<boolean> => {
    if (!canAddCustom || locked || file === null) return false
    if (profileTooLarge(file.size)) {
      setError(profileTooLargeMessage())
      return false
    }
    setBusy(true)
    setError('')
    setNotice('')
    setImportedProfileId(null)
    setUploaded(null)
    setImportedGroup(null)
    try {
      const bytes = new Uint8Array(await file.arrayBuffer())
      if (target.kind === 'none') {
        const scope = 'library'
        const key = requestKeys.current.get(scope) ?? crypto.randomUUID()
        requestKeys.current.set(scope, key)
        setImportedProfileId(await importMDMProfile(bytes, key))
        requestKeys.current.delete(scope)
      } else if (target.kind === 'group') {
        const scope = `group:${target.groupId}`
        const key = requestKeys.current.get(scope) ?? crypto.randomUUID()
        requestKeys.current.set(scope, key)
        const assignmentId = await createGroupProfileAssignment(
          target.groupId,
          file.name.trim() || 'Imported profile',
          bytes,
          key,
        )
        requestKeys.current.delete(scope)
        setImportedGroup(assignmentId)
        setAssignmentsVersion((value) => value + 1)
      } else {
        const { failure } = await queueProfileUploads(
          [target.enrolmentId],
          requestKeys.current,
          async (id, key) => {
            const receipt = await uploadMDMProfile(
              id,
              bytes,
              key,
              interactive ? visibleName.trim() : undefined,
            )
            setUploaded({ receipt, enrolmentId: id })
          },
        )
        if (failure !== null) throw failure
      }
      setFile(null)
      if (fileInput.current !== null) fileInput.current.value = ''
      if (target.kind === 'group') {
        setNotice(
          `Standing profile assignment created for ${target.name}. Evaluation pending.`,
        )
      } else if (target.kind === 'device') {
        await refresh()
      } else {
        setNotice('Profile saved to the library. No devices were assigned.')
      }
      return true
    } catch (caught) {
      setError(
        target.kind === 'group'
          ? groupImportError(caught)
          : profileError(
              target.kind === 'none'
                ? 'The profile could not be saved to the library.'
                : 'The profile could not be queued.',
              caught,
            ),
      )
      return false
    } finally {
      setBusy(false)
    }
  }

  const openEditor = (name: string) => {
    setActiveEditor(name)
    setDrawerOpen(true)
  }
  const deliveryColumns: readonly TableColumn<DeliveryRow>[] = [
    {
      key: 'delivery',
      header: 'Profile',
      primary: true,
      render: ({ delivery }) => (
        <>
          {delivery.displayName || delivery.profileIdentifier}
          {delivery.displayName ? (
            <span className="ui-machine-value">
              {' '}
              {delivery.profileIdentifier}
            </span>
          ) : null}
        </>
      ),
    },
    {
      key: 'source',
      header: 'Source',
      render: ({ delivery }) => sourceLabels[delivery.source],
    },
    {
      key: 'state',
      header: 'Delivery state',
      render: ({ delivery }) => (
        <>
          {delivery.rejectionReason
            ? profileRejectionMessages[delivery.rejectionReason]
            : `${delivery.state || 'queued'}${delivery.status ? ` (${delivery.status})` : ''}`}
          {delivery.layerConflict ? (
            <LayerConflictEvidence
              conflict={delivery.layerConflict}
              groupNames={conflictGroupNames}
              target={target}
            />
          ) : null}
        </>
      ),
    },
    {
      key: 'route',
      header: 'Route',
      render: ({ delivery }) =>
        [
          delivery.selectedRoute ? `via ${delivery.selectedRoute}` : '',
          delivery.transitionState ? `- ${delivery.transitionState}` : '',
        ]
          .filter(Boolean)
          .join(' ') || 'Not selected',
    },
    {
      key: 'effective',
      header: 'Effective state',
      render: ({ delivery }) =>
        delivery.effectiveRoute
          ? `effective via ${delivery.effectiveRoute}`
          : 'effective state pending',
    },
    {
      key: 'actions',
      header: 'Actions',
      render: ({ delivery }) => (
        <>
          {canRead && delivery.downloadAvailable && delivery.id ? (
            <ProfileDownloadButton
              key={`${enrolmentId}:${delivery.id}`}
              enrolmentId={enrolmentId}
              deliveryId={delivery.id}
            />
          ) : null}
          {canEdit &&
          delivery.documentId &&
          delivery.source === 'editor_filevault' ? (
            <Button
              variant="secondary"
              size="sm"
              disabled={locked}
              onClick={() => {
                setFileVaultDocumentId(delivery.documentId)
                openEditor('filevault')
              }}
            >
              Edit FileVault policy
            </Button>
          ) : null}
          {canUpload &&
          delivery.documentId &&
          delivery.source === 'editor_sysext' ? (
            <Button
              variant="secondary"
              size="sm"
              disabled={locked}
              onClick={() => {
                setSystemExtensionsDocumentId(delivery.documentId)
                openEditor('sysext')
              }}
            >
              Edit system extensions policy
            </Button>
          ) : null}
          {canUpload &&
          delivery.documentId &&
          delivery.source === 'editor_pppc' ? (
            <Button
              variant="secondary"
              size="sm"
              disabled={locked}
              onClick={() => {
                setDocumentId(delivery.documentId)
                openEditor('pppc')
              }}
            >
              Edit privacy policy
            </Button>
          ) : null}
        </>
      ),
    },
  ]
  const deliveryRows: readonly DeliveryRow[] = deliveries.map(
    (delivery, index) => ({
      id: `${delivery.id ?? delivery.documentId ?? 'delivery'}:${index}`,
      delivery,
      state: delivery.state ?? '',
      source: delivery.source,
      route: delivery.selectedRoute ?? '',
      effective: delivery.effectiveRoute ?? '',
      actions: '',
    }),
  )
  const downloadForProfile = (profileId: string) =>
    canRead
      ? (deliveries.find(
          (delivery) =>
            delivery.profileId === profileId && delivery.downloadAvailable,
        )?.id ?? undefined)
      : undefined
  const receipt = uploaded?.receipt
  const hasLayerReceipt =
    receipt?.layerAssignmentId !== undefined &&
    receipt.layerRevision !== undefined
  const evaluated = hasLayerReceipt
    ? deliveries.find(
        (delivery) =>
          delivery.layerAssignmentId === receipt.layerAssignmentId &&
          delivery.layerRevision === receipt.layerRevision,
      )
    : undefined
  const alerts = (
    <>
      {error ? <p role="alert">{error}</p> : null}
      {historyError ? <p role="alert">{historyError}</p> : null}
      {notice ? <p role="status">{notice}</p> : null}
      {hasLayerReceipt ? (
        <div role="status">
          <p>
            <strong>{receipt.displayName || receipt.profileIdentifier}:</strong>{' '}
            {evaluated?.rejectionReason
              ? profileRejectionMessages[evaluated.rejectionReason]
              : layerUploadOutcome(evaluated?.state)}
          </p>
          {evaluated?.layerConflict ? (
            <LayerConflictEvidence
              conflict={evaluated.layerConflict}
              groupNames={conflictGroupNames}
              target={target}
            />
          ) : null}
        </div>
      ) : null}
      {importedProfileId !== null ? (
        <Button
          variant="secondary"
          href={`/library/configuration/profile/${importedProfileId}`}
        >
          Open profile to assign groups
        </Button>
      ) : null}
      {uploaded !== null ? (
        <SettingOverlapNotice
          kind="profile"
          identifier={uploaded.receipt.profileIdentifier}
          enrolmentIds={[uploaded.enrolmentId]}
        />
      ) : null}
      {importedGroup !== null ? (
        <GroupSettingOverlapNotice
          query={{ layerAssignmentId: importedGroup }}
        />
      ) : null}
    </>
  )
  return (
    <>
      <ListPage
        eyebrow="Library"
        title="Import a configuration profile"
        description="Import an unsigned XML mobile configuration profile into the library, or assign it to a device or group."
        about={
          <>
            <p>
              MDM delivery uses the XML bytes directly and does not use a CMS
              signature.
            </p>
            <p>
              Signed profiles are refused. See the profile upload documentation
              for the local OpenSSL command that extracts an authorised signed
              profile.
            </p>
            <p>
              The policy editors and the delivery history work on one device.
              Choose a device to use them. A group takes a standing assignment
              that follows its membership.
            </p>
          </>
        }
        filters={
          <ProfileImportTarget
            onTargets={rememberNames}
            disabled={locked}
            onChange={(next) => {
              requestKeys.current.clear()
              setTarget(next)
              setDocumentId(undefined)
              setFileVaultDocumentId(undefined)
              setSystemExtensionsDocumentId(undefined)
              setUploaded(null)
              historyGeneration.current++
              setHistory(null)
              setHistoryError('')
              setError('')
              setNotice('')
            }}
          />
        }
        toolbarActions={
          <>
            {canRead ? (
              <Button
                variant="secondary"
                disabled={locked || enrolmentId.trim() === ''}
                disabledReason={
                  enrolmentId.trim() === ''
                    ? 'Choose a device to read its delivery history.'
                    : undefined
                }
                onClick={() => void refresh()}
              >
                Refresh delivery history
              </Button>
            ) : null}
            {canUpload ? (
              <>
                <Button
                  variant="secondary"
                  icon="plus"
                  onClick={() => setDrawerOpen(true)}
                >
                  New policy
                </Button>
                {canAddCustom ? (
                  <Button
                    icon="plus"
                    disabled={locked}
                    onClick={() => {
                      setError('')
                      setInteractive(false)
                      setVisibleName('')
                      setImportOpen(true)
                    }}
                  >
                    Import profile
                  </Button>
                ) : null}
              </>
            ) : null}
          </>
        }
      >
        {!drawerOpen && !importOpen ? alerts : null}
        <GroupDeliveryPanel
          reloadKey={assignmentsVersion}
          names={
            names !== undefined &&
            names.session === sessionIdentity &&
            hasCapability('fleet.read')
              ? names.byEnrolment
              : undefined
          }
        />
        <Table
          caption="Delivery history"
          columns={deliveryColumns}
          rows={deliveryRows}
          rowKey={(row) => row.id}
          empty={
            enrolmentId.trim() === ''
              ? 'Choose a device to read its delivery history.'
              : historyError !== ''
                ? 'Refresh delivery history to check this device.'
                : currentHistory === undefined
                  ? 'Loading delivery history…'
                  : 'No profile deliveries are recorded for this device. Refresh the delivery history to read it again.'
          }
        />
        <AssignmentProfileDownloads
          enrolmentId={enrolmentId}
          files={currentHistory?.assignmentDownloads ?? []}
        />
      </ListPage>
      {canUpload ? (
        <>
          <CreateDialog
            open={importOpen}
            title="Import profile"
            description={
              target.kind === 'group'
                ? `Assign an unsigned profile to ${target.name}. A standing assignment follows group membership. The server evaluates the profile for devices as they join or leave.`
                : target.kind === 'device'
                  ? `Queue an unsigned profile for ${target.name}.`
                  : 'Save an unsigned profile without assigning it. You can assign it to groups from its library page.'
            }
            submitLabel={
              target.kind === 'group'
                ? 'Assign profile to group'
                : target.kind === 'device'
                  ? 'Queue profile'
                  : 'Save to library'
            }
            submitDisabled={
              locked ||
              file === null ||
              (target.kind === 'device' && interactive && !visibleName.trim())
            }
            busy={busy}
            error={error === '' ? undefined : error}
            onSubmit={async () => {
              if (await upload()) setImportOpen(false)
            }}
            onClose={() => {
              setImportOpen(false)
              setFile(null)
              requestKeys.current.clear()
            }}
          >
            {target.kind === 'device' ? (
              <>
                <label>
                  <input
                    type="checkbox"
                    checked={interactive}
                    disabled={locked}
                    onChange={(event) => {
                      requestKeys.current.clear()
                      setInteractive(event.target.checked)
                    }}
                  />{' '}
                  Let the device user choose whether to install this profile
                </label>
                {interactive ? (
                  <Field
                    id="mdm-visible-name"
                    label="Profile name shown on the device"
                  >
                    <input
                      id="mdm-visible-name"
                      disabled={locked}
                      value={visibleName}
                      onChange={(event) => {
                        requestKeys.current.clear()
                        setVisibleName(event.target.value)
                      }}
                    />
                  </Field>
                ) : null}
              </>
            ) : null}
            <Field id="mdm-profile-file" label="Unsigned mobileconfig file">
              <input
                ref={fileInput}
                type="file"
                disabled={locked}
                accept="application/x-apple-aspen-config,.mobileconfig,.plist,.xml"
                onChange={(event) => {
                  requestKeys.current.clear()
                  setFile(event.target.files?.[0] ?? null)
                }}
              />
            </Field>
          </CreateDialog>
          <CreateDrawer
            open={drawerOpen}
            title="New policy"
            onClose={() => setDrawerOpen(false)}
          >
            {drawerOpen ? alerts : null}
            <p>
              Policy editors work on one device. Choose a device on the page,
              then pick the policy to author.
            </p>
            {canUpload ? (
              <div className="console-list-page__actions">
                <Button
                  variant="secondary"
                  disabled={locked}
                  onClick={() => {
                    setDocumentId(undefined)
                    setEditorVersion((value) => value + 1)
                    setActiveEditor('pppc')
                  }}
                >
                  New privacy policy
                </Button>
                {canEdit ? (
                  <Button
                    variant="secondary"
                    disabled={locked}
                    onClick={() => {
                      setFileVaultDocumentId(undefined)
                      setFileVaultVersion((value) => value + 1)
                      setActiveEditor('filevault')
                    }}
                  >
                    New FileVault policy
                  </Button>
                ) : null}
                <Button
                  variant="secondary"
                  disabled={locked}
                  onClick={() => {
                    setSystemExtensionsDocumentId(undefined)
                    setSystemExtensionsVersion((value) => value + 1)
                    setActiveEditor('sysext')
                  }}
                >
                  New system extensions policy
                </Button>
                <Button
                  variant="secondary"
                  disabled={locked || !enrolmentId.trim()}
                  onClick={() => {
                    setCustomPreferenceVersion((value) => value + 1)
                    setActiveEditor('custom-preference')
                  }}
                >
                  New custom preference domain
                </Button>
                {baselineKinds.map((kind) => (
                  <Button
                    key={kind}
                    variant="secondary"
                    disabled={locked || !enrolmentId.trim()}
                    onClick={() => {
                      setBaselineVersion((current) => ({
                        ...current,
                        [kind]: current[kind] + 1,
                      }))
                      setActiveEditor(kind)
                    }}
                  >
                    New {baselineTitles[kind].toLowerCase()} declaration
                  </Button>
                ))}
                {profileBaselineKinds.map((kind) => (
                  <Button
                    key={kind}
                    variant="secondary"
                    disabled={locked || !enrolmentId.trim()}
                    onClick={() => {
                      setProfileBaselineVersion((current) => ({
                        ...current,
                        [kind]: current[kind] + 1,
                      }))
                      setActiveEditor(kind)
                    }}
                  >
                    New {profileBaselineTitles[kind].toLowerCase()} profile
                  </Button>
                ))}
              </div>
            ) : null}
            {canUpload ? (
              <div hidden={activeEditor !== 'pppc'}>
                <PPPCEditor
                  key={`pppc:${enrolmentId.trim()}:${documentId ?? 'new'}:${editorVersion}`}
                  enrolmentId={enrolmentId.trim()}
                  documentId={documentId}
                  downloadForProfile={downloadForProfile}
                  disabled={
                    busy ||
                    systemExtensionsBusy ||
                    baselineWorking ||
                    profileBaselineWorking
                  }
                  onBusyChange={setPrivacyBusy}
                  onSaved={refresh}
                  onError={setError}
                />
              </div>
            ) : null}
            {canEdit ? (
              <div hidden={activeEditor !== 'filevault'}>
                <FileVaultEditor
                  key={`filevault:${enrolmentId.trim()}:${fileVaultDocumentId ?? 'new'}:${fileVaultVersion}`}
                  enrolmentId={enrolmentId.trim()}
                  documentId={fileVaultDocumentId}
                  active={drawerOpen && activeEditor === 'filevault'}
                  disabled={
                    busy ||
                    systemExtensionsBusy ||
                    baselineWorking ||
                    profileBaselineWorking
                  }
                  onBusyChange={setFileVaultBusy}
                  onSaved={refresh}
                  onError={setError}
                />
              </div>
            ) : null}
            {canUpload ? (
              <div hidden={activeEditor !== 'sysext'}>
                <SystemExtensionsEditor
                  key={`sysext:${enrolmentId.trim()}:${systemExtensionsDocumentId ?? 'new'}:${systemExtensionsVersion}`}
                  enrolmentId={enrolmentId.trim()}
                  documentId={systemExtensionsDocumentId}
                  downloadForProfile={downloadForProfile}
                  api={systemExtensionsAPI}
                  disabled={
                    busy ||
                    editorBusy ||
                    baselineWorking ||
                    profileBaselineWorking
                  }
                  onBusyChange={setSystemExtensionsBusy}
                  onSaved={refresh}
                  onError={setError}
                />
              </div>
            ) : null}
            {canUpload ? (
              <div hidden={activeEditor !== 'custom-preference'}>
                <CustomPreferenceEditor
                  key={`custom-preference:${enrolmentId.trim()}:${customPreferenceVersion}`}
                  enrolmentId={enrolmentId.trim()}
                  targetName={target.kind === 'device' ? target.name : ''}
                  disabled={
                    busy ||
                    editorBusy ||
                    systemExtensionsBusy ||
                    baselineWorking ||
                    profileBaselineWorking
                  }
                  onBusyChange={setCustomPreferenceBusy}
                  onSaved={refresh}
                  onError={setError}
                />
              </div>
            ) : null}
            {canUpload
              ? baselineKinds.map((kind) => (
                  <div key={kind} hidden={activeEditor !== kind}>
                    <BaselineDeclarationEditor
                      key={`${kind}:${enrolmentId.trim()}:${baselineVersion[kind]}`}
                      kind={kind}
                      enrolmentId={enrolmentId.trim()}
                      disabled={
                        busy ||
                        editorBusy ||
                        systemExtensionsBusy ||
                        profileBaselineWorking ||
                        baselineKinds.some(
                          (sibling) =>
                            sibling !== kind && baselineBusy[sibling],
                        )
                      }
                      onBusyChange={(value) =>
                        setBaselineBusy((current) => ({
                          ...current,
                          [kind]: value,
                        }))
                      }
                      onError={setError}
                    />
                  </div>
                ))
              : null}
            {canUpload
              ? profileBaselineKinds.map((kind) => (
                  <div key={kind} hidden={activeEditor !== kind}>
                    <ProfileBaselineEditor
                      key={`${kind}:${enrolmentId.trim()}:${profileBaselineVersion[kind]}`}
                      kind={kind}
                      enrolmentId={enrolmentId.trim()}
                      disabled={
                        busy ||
                        editorBusy ||
                        systemExtensionsBusy ||
                        baselineWorking ||
                        profileBaselineKinds.some(
                          (sibling) =>
                            sibling !== kind && profileBaselineBusy[sibling],
                        )
                      }
                      onBusyChange={(value) =>
                        setProfileBaselineBusy((current) => ({
                          ...current,
                          [kind]: value,
                        }))
                      }
                      onError={setError}
                      onSaved={refresh}
                    />
                  </div>
                ))
              : null}
          </CreateDrawer>
        </>
      ) : null}
    </>
  )
}

function layerUploadOutcome(state: string | undefined): string {
  switch (state) {
    case 'evaluation_withheld':
      return 'Delivery history last reported this revision as withheld by a layer conflict. The conflict blocked delivery from that evaluation.'
    case 'evaluation_selected':
      return 'Delivery history last reported this revision as selected for delivery. Device installation is not confirmed.'
    case 'evaluation_pending':
      return 'This revision is waiting for layer evaluation. Refresh delivery history to check again.'
    default:
      return 'No current layer result is available for this revision. Refresh delivery history to check again.'
  }
}

function LayerConflictEvidence({
  conflict,
  groupNames,
  target,
}: {
  readonly conflict: NonNullable<MDMProfileDelivery['layerConflict']>
  readonly groupNames: ReadonlyMap<string, string> | undefined
  readonly target: ResolvedImportTarget
}) {
  const session = useCapabilities()
  const canLinkGroup = consoleLinkVisible('fleet-group-detail', session)
  const canLinkDevice = consoleLinkVisible('mdm-enrolment-detail', session)
  return (
    <div>
      Blocking key: <code>{conflict.key}</code>
      <ul>
        {conflict.claimants.map(
          ({
            assignmentId,
            revision,
            selectorKind,
            selectorId,
            groupPriority,
          }) => {
            const group = selectorKind === 'group'
            const device = selectorKind === 'device'
            const name = group
              ? (groupNames?.get(selectorId) ??
                'Device group (name unavailable)')
              : device
                ? target.kind === 'device' && target.enrolmentId === selectorId
                  ? target.name
                  : 'Device (name unavailable)'
                : 'All devices'
            const path =
              group && canLinkGroup
                ? groupDetailPath(selectorId)
                : device && canLinkDevice
                  ? enrolmentPath(selectorId)
                  : null
            return (
              <li key={`${assignmentId}:${revision}`}>
                {path === null ? (
                  name
                ) : (
                  <Link className="ui-inline-link" to={path}>
                    {name}
                  </Link>
                )}
                {group
                  ? ` · Group priority: ${groupPriority ?? 'Not set'}`
                  : device
                    ? ' · Device assignment'
                    : null}
                <details>
                  <summary>Assignment revision {revision}</summary>
                  <IdentifierCopy
                    value={assignmentId}
                    label="assignment identifier"
                  />
                </details>
              </li>
            )
          },
        )}
      </ul>
    </div>
  )
}

type DeliveryRow = {
  readonly id: string
  readonly delivery: MDMProfileDelivery
  readonly state: string
  readonly source: string
  readonly route: string
  readonly effective: string
  readonly actions: string
}

export const sourceLabels: Readonly<
  Record<MDMProfileDelivery['source'], string>
> = {
  // The server stores a custom preference as a raw upload, so one label
  // covers both ways of authoring it.
  raw_upload: 'Uploaded profile or custom preference',
  editor_pppc: 'Privacy policy editor',
  editor_filevault: 'FileVault policy editor',
  editor_sysext: 'System extensions editor',
  layer_compiled: 'Group assignment',
  patcher_publication: 'Patcher publication',
}

function groupImportError(error: unknown): string {
  if (error instanceof ConsoleAPIError && error.cause.kind === 'http-status') {
    const uuidRefusal = profileUUIDRefusalMessage(error)
    if (uuidRefusal !== null) return uuidRefusal
    if (error.cause.status === 404)
      return 'Group profile import is not available on this server, or the group no longer exists.'
    if (
      error.cause.status === 409 &&
      error.cause.code === 'invalid-state' &&
      error.cause.detail === 'group-priority-unset'
    )
      return 'This group has no layer priority. Set its layer priority before assigning the profile.'
    if (error.cause.status === 409)
      return 'The group profile assignment conflicted with server state. Check that the group still exists, has a layer priority, and does not already have a standing assignment for this profile.'
  }
  return profileError(
    'The group profile assignment could not be confirmed.',
    error,
  )
}

function profileError(prefix: string, error: unknown): string {
  if (
    error instanceof ConsoleAPIError &&
    error.cause.kind === 'http-status' &&
    error.cause.status === 400 &&
    error.cause.code === 'invalid-request' &&
    error.cause.detail === 'invalid-profile' &&
    error.cause.parameter === 'payloadType'
  ) {
    return "FileVault escrow and FileVault enablement payloads can't be uploaded as raw profiles."
  }
  return error instanceof ConsoleAPIError
    ? `${prefix} ${profileAPIErrorMessage(error)}`
    : prefix
}
