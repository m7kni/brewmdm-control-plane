import { NativeSelect } from '@m7kni/ui'
import { useEffect, useRef, useState } from 'react'
import { createOwnerApiClient } from '../../admin-api'
import { Field, StatusWord } from '../../components'
import { createDeviceGroupsAPI } from '../fleet/device-groups-api'
import {
  loadImportTargets,
  noImportTarget,
  resolveImportSelection,
  type ImportTargets,
  type ResolvedImportTarget,
} from './import-target'

const owner = createOwnerApiClient()
const groups = createDeviceGroupsAPI()

type Progress =
  | { readonly kind: 'idle' }
  | { readonly kind: 'resolving' }
  | { readonly kind: 'refused'; readonly message: string }

// Only a single device resolves to an MDM channel. A group is a standing
// selector in its own right and needs no membership read.
export function ProfileImportTarget({
  disabled,
  onTargets,
  onChange,
}: {
  readonly onTargets: (targets: ImportTargets) => void
  readonly disabled: boolean
  readonly onChange: (target: ResolvedImportTarget) => void
}) {
  const [targets, setTargets] = useState<ImportTargets | null>(null)
  const [loadFailed, setLoadFailed] = useState(false)
  const [choice, setChoice] = useState('')
  const [progress, setProgress] = useState<Progress>({ kind: 'idle' })
  const request = useRef(0)
  useEffect(() => {
    let live = true
    loadImportTargets(owner, groups)
      .then((value) => {
        if (live) {
          setTargets(value)
          onTargets(value)
        }
      })
      .catch(() => {
        if (live) setLoadFailed(true)
      })
    return () => {
      live = false
    }
  }, [onTargets])

  const choose = (key: string) => {
    const mine = ++request.current
    setChoice(key)
    onChange(noImportTarget)
    const selection =
      targets?.devices.find((option) => option.key === key) ??
      targets?.groups.find((option) => option.key === key)
    if (selection === undefined) {
      setProgress({ kind: 'idle' })
      return
    }
    setProgress({ kind: 'id' in selection ? 'idle' : 'resolving' })
    resolveImportSelection(owner, selection)
      .then((result) => {
        if (request.current !== mine) return
        if ('refusal' in result) {
          setProgress({ kind: 'refused', message: result.refusal })
          return
        }
        setProgress({ kind: 'idle' })
        onChange(result)
      })
      .catch(() => {
        if (request.current !== mine) return
        setProgress({
          kind: 'refused',
          message: `${selection.name} could not be resolved to an MDM device. Nothing was changed. Try choosing it again.`,
        })
      })
  }

  const failed = loadFailed || (targets !== null && targets.devicesFailed)
  return (
    <div className="flex flex-col gap-2">
      <Field id="mdm-profile-target" label="Device or group">
        <NativeSelect
          value={choice}
          disabled={
            disabled ||
            targets === null ||
            (failed && targets.groups.length === 0)
          }
          onChange={(event) => choose(event.target.value)}
        >
          <option value="">
            {targets === null && !failed
              ? 'Loading devices and groups'
              : 'Choose a device or group'}
          </option>
          {targets !== null && targets.devices.length > 0 ? (
            <optgroup label="Devices">
              {targets.devices.map((option) => (
                <option key={option.key} value={option.key}>
                  {option.name}
                </option>
              ))}
            </optgroup>
          ) : null}
          {targets !== null && targets.groups.length > 0 ? (
            <optgroup label="Groups">
              {targets.groups.map((option) => (
                <option key={option.key} value={option.key}>
                  {option.name}
                </option>
              ))}
            </optgroup>
          ) : null}
        </NativeSelect>
      </Field>
      {failed ? (
        <p role="alert" className="m-0">
          <StatusWord status="fail" /> The device list could not be loaded.
          {targets?.groups.length
            ? ' Groups are still available.'
            : ' Nothing was changed.'}{' '}
          Reload the page to try again.
        </p>
      ) : null}
      {targets !== null && targets.devicesPartial ? (
        <p role="status" className="m-0 text-sm">
          <StatusWord status="warn" /> One device list could not be loaded, so
          some devices are missing from this list. Reload the page to try again.
        </p>
      ) : null}
      {targets !== null && targets.groupsFailed ? (
        <p role="status" className="m-0 text-sm">
          <StatusWord status="warn" /> The group list could not be loaded, so
          only devices are offered.
        </p>
      ) : null}
      {targets !== null && targets.truncated ? (
        <p role="status" className="m-0 text-sm">
          <StatusWord status="warn" /> More devices or groups exist than this
          list loads. The list is partial.
        </p>
      ) : null}
      {progress.kind === 'resolving' ? (
        <p role="status" className="m-0 text-sm">
          Finding the MDM channel
        </p>
      ) : null}
      {progress.kind === 'refused' ? (
        <p role="alert" className="m-0">
          <StatusWord status="warn" /> {progress.message}
        </p>
      ) : null}
    </div>
  )
}
