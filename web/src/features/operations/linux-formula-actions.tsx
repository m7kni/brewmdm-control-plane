import { useEffect, useRef, useState } from 'react'
import { Link, useNavigate } from 'react-router'
import {
  createOwnerApiClient,
  type DeviceSummary,
  type HomebrewInventoryItem,
} from '../../admin-api'
import { useCapability } from '../../auth/CapabilityContext'
import { Button, Field } from '../../components'
import { ConfirmWithBlastRadius } from '../../components/confirm-with-blast-radius'
import { validateUUIDIdentifier } from '../../components/entity-picker'
import { DevicePicker, agentDeviceSource } from '../../components/device-picker'
import { consoleHref } from '../../lib/console-links'
import {
  createIntentKeyHolder,
  submitWithIntentKey,
} from '../../lib/intent-idempotency-key'
import { createOperationsApiClient, type OperationKind } from './operations-api'
import {
  buildOperationCreationRequest,
  newTapRefusal,
  operationErrorMessage,
} from './operation-presentation'
import {
  createUpgradeSafetyApi,
  upgradeSafetyStates,
} from '../upgrade-safety/upgrade-safety-api'
import { createVersionLockApi } from '../version-locks/version-lock-api'

const api = createOwnerApiClient()
const operations = createOperationsApiClient()
const linuxDevices = agentDeviceSource(api, {
  status: 'active',
  platform: 'linux',
})
type Device = Pick<
  DeviceSummary,
  'id' | 'name' | 'platform' | 'authorityStatus' | 'linuxFormulaExecutor'
>
const updateAgent =
  'Update the Linux agent and let it check in because no active session supports formula changes.'
const qualified = (identity: string) =>
  /^[^/\s]+\/[^/\s]+\/[^/\s]+$/u.test(identity)
function ready(device: Device) {
  return (
    device.platform === 'linux' &&
    device.authorityStatus === 'active' &&
    device.linuxFormulaExecutor === true
  )
}

export function LinuxInstall({ device }: { readonly device: Device }) {
  const [draft, setDraft] = useState('')
  const identity = draft.trim()
  if (!ready(device)) return <p>{updateAgent}</p>
  return (
    <div className="ui-panel__actions">
      <Field id="linux-install-formula" label="Formula to install">
        <input
          id="linux-install-formula"
          value={draft}
          onChange={(event) => setDraft(event.target.value)}
          placeholder="homebrew/core/tree"
        />
      </Field>
      {qualified(identity) ? (
        <FormulaActions key={identity} device={device} identity={identity} />
      ) : (
        <span>Enter a full formula name including its tap.</span>
      )}
    </div>
  )
}

export function LinuxInventoryActions({
  device,
  item,
}: {
  readonly device: Device
  readonly item: HomebrewInventoryItem
}) {
  if (!ready(device) || item.kind !== 'formula') return null
  if (!item.tap)
    return <span>The inventory does not identify this formula’s tap.</span>
  return (
    <FormulaActions
      device={device}
      identity={item.tap + '/' + item.token}
      item={item}
    />
  )
}

export function LinuxFormulaPicker({
  identity,
}: {
  readonly identity: string
}) {
  const [selected, setSelected] = useState<readonly string[]>([])
  if (!qualified(identity))
    return (
      <p>
        To change a Linux formula, open the device’s Software tab and check its
        full tap name.
      </p>
    )
  return (
    <section aria-label="Manage a Linux formula">
      <DevicePicker
        label="Choose one Linux device"
        source={linuxDevices}
        validateIdentifier={validateUUIDIdentifier}
        selectionLimit={1}
        selectedIdentifiers={selected}
        onChange={setSelected}
        allowPaste={false}
      />
      {selected[0] && (
        <SelectedFormula
          key={JSON.stringify([selected[0], identity])}
          id={selected[0]}
          identity={identity}
        />
      )}
    </section>
  )
}

function SelectedFormula({
  id,
  identity,
}: {
  readonly id: string
  readonly identity: string
}) {
  const [result, setResult] = useState<{
    device: Device
    item?: HomebrewInventoryItem
  }>()
  const [error, setError] = useState(false)
  useEffect(() => {
    let active = true
    async function read() {
      const device = await api.getDevice(id)
      if (!active) return
      if (!ready(device)) {
        setResult({ device })
        return
      }
      // Do not infer absence from a filtered or truncated fleet roll-up.
      const token = identity.split('/')[2]!
      const inventory = await api.getHomebrewInventory(id, {
        search: token,
        filters: { kind: 'formula' },
      })
      const item = inventory.items.find(
        (row) =>
          row.kind === 'formula' && row.tap + '/' + row.token === identity,
      )
      if (
        !item &&
        (!inventory.itemsComplete ||
          inventory.nextCursor !== null ||
          inventory.items.some((row) => row.token === token && !row.tap))
      )
        throw new Error('Unconfirmed inventory')
      if (active) setResult({ device, item })
    }
    void read().catch(() => {
      if (active) setError(true)
    })
    return () => {
      active = false
    }
  }, [id, identity])
  if (error)
    return (
      <p>
        Could not verify the device inventory. Refresh the page and try again.
      </p>
    )
  if (!result) return <p role="status">Checking this device…</p>
  if (!ready(result.device)) return <p>{updateAgent}</p>
  return (
    <FormulaActions
      device={result.device}
      identity={identity}
      item={result.item}
    />
  )
}

const verbs = {
  'homebrew-install': 'Install',
  'homebrew-upgrade': 'Upgrade',
  'homebrew-uninstall': 'Remove',
}
function FormulaActions({
  device,
  identity,
  item,
}: {
  readonly device: Device
  readonly identity: string
  readonly item?: HomebrewInventoryItem
}) {
  const [pending, setPending] = useState<OperationKind>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const navigate = useNavigate()
  const intent = useRef(createIntentKeyHolder())
  const installed = !!item?.installedVersions.length
  const choices: OperationKind[] = !installed
    ? ['homebrew-install']
    : item?.outdated
      ? ['homebrew-upgrade', 'homebrew-uninstall']
      : ['homebrew-uninstall']
  const label = (verb: OperationKind) =>
    verbs[verb] + ' ' + identity.split('/').at(-1)
  async function confirm(verb: OperationKind) {
    if (busy || !ready(device) || !choices.includes(verb)) return
    setBusy(true)
    setError('')
    const body = buildOperationCreationRequest({
      operationKind: verb,
      packageKind: 'formula',
      packageIdentity: identity,
      targetEndpointIds: [device.id],
    })
    try {
      const created = await submitWithIntentKey(
        intent.current,
        JSON.stringify(body),
        (key) => operations.createOperation(body, key),
      )
      void navigate(
        consoleHref('operation-detail', { operationId: created.operationId }),
      )
    } catch (e) {
      setError(
        newTapRefusal(e, verb, identity) ?? operationErrorMessage(e, 'create'),
      )
    } finally {
      setBusy(false)
      setPending(undefined)
    }
  }
  return (
    <>
      {choices.map((verb) => (
        <Button
          key={verb}
          size="sm"
          variant="outline"
          disabled={busy}
          onClick={() => {
            setError('')
            setPending(verb)
          }}
        >
          {label(verb)}
        </Button>
      ))}
      {pending && (
        <ConfirmWithBlastRadius
          open
          title={label(pending)}
          actionLabel={label(pending)}
          object={{ kind: 'Formula', name: identity }}
          blastRadius={device.name + ' (one Linux device)'}
          impact={{
            kind: 'fleet-change',
            description:
              pending === 'homebrew-uninstall'
                ? 'The agent checks required packages and dependencies before removing this formula.'
                : 'The agent checks policy and a matching Linux bottle before changing this formula.',
          }}
          busy={busy}
          portal
          onCancel={() => setPending(undefined)}
          onConfirm={() => void confirm(pending)}
        >
          {pending === 'homebrew-upgrade' && (
            <UpgradeEvidence device={device} identity={identity} />
          )}
        </ConfirmWithBlastRadius>
      )}
      {error && <p role="alert">{error}</p>}
    </>
  )
}

function UpgradeEvidence({
  device,
  identity,
}: {
  readonly device: Device
  readonly identity: string
}) {
  const canReadSafety = useCapability('policy.activate')
  const [lock, setLock] = useState('')
  const [hold, setHold] = useState('')
  useEffect(() => {
    let current = true
    const controller = new AbortController()
    void createVersionLockApi()
      .drift(controller.signal)
      .then((rows) => {
        const row = rows.find(
          (row) =>
            row.endpointId === device.id &&
            row.groupId === null &&
            row.identity === identity,
        )
        if (current && row)
          setLock('The last version lock comparison was ' + row.status + '.')
      })
      .catch(() => {
        if (current) setLock('Version lock information is unavailable.')
      })
    if (canReadSafety)
      void createUpgradeSafetyApi()
        .deferrals(controller.signal)
        .then((page) => {
          const latest = page.items
            .filter(
              (row) =>
                row.deviceId === device.id &&
                row.packageKind === 'formula' &&
                row.packageIdentity === identity,
            )
            .sort(
              (a, b) => Date.parse(b.acceptedAt) - Date.parse(a.acceptedAt),
            )[0]
          if (current && latest && latest.offerLeaseElapsed === false)
            setHold(
              'Last reported status — ' +
                upgradeSafetyStates[latest.state] +
                '.',
            )
        })
        .catch(() => {
          if (current) setHold('Upgrade hold information is unavailable.')
        })
    return () => {
      current = false
      controller.abort()
    }
  }, [device.id, identity, canReadSafety])
  return (
    <>
      <p>
        {lock} Version locks are advisory. The agent checks whether an app or
        quiet hours hold the upgrade.
      </p>
      {canReadSafety && (
        <p>
          {hold}{' '}
          <Link
            to={consoleHref('upgrade-safety', undefined, { search: identity })}
          >
            Check upgrade holds
          </Link>
        </p>
      )}
    </>
  )
}
