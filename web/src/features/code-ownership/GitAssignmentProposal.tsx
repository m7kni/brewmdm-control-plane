import { Input, NativeSelect } from '@m7kni/ui'
import { useId } from 'react'
import { Field } from '../../components'
import { updateTimingDays } from '../mdm-package-catalogue/package-catalogue-api'
import { GitProposal } from './GitProposal'

type Package = {
  groupKey: string
  installerIdentifier: string
  versionPolicy: string
  contentDigest?: string
  mode: string
  releaseDelayDays?: number | string
  deadlineDays?: number | string
  minimumOsVersion?: string
  prerequisiteInstallerIdentifier?: string
}
type App = {
  groupKey: string
  adamId: string
  pricingParam: string
  installMode: string
  removeOnUnassign?: boolean
  removeOnUnenrol?: boolean
}

export function GitAssignmentProposal({
  id,
  resource,
}: {
  id: string
  resource: 'package-assignments' | 'app-store-assignments'
}) {
  const prefix = useId()
  if (resource === 'app-store-assignments')
    return (
      <GitProposal<App>
        resource={resource}
        id={id}
        prepare={async (raw) => {
          const spec = raw as App
          if (
            !spec.groupKey ||
            !spec.adamId ||
            !spec.pricingParam ||
            !['required', 'optional'].includes(spec.installMode)
          )
            throw new Error()
          return spec
        }}
        serialize={(spec) => spec}
        fields={(spec, change, busy) => (
          <>
            <p>
              App Store app {spec.adamId} ({spec.pricingParam}) for group{' '}
              {spec.groupKey}. Licence allocation and automatic updates stay on
              this installation.
            </p>
            <Field id={prefix + '-mode'} label="Install mode">
              <NativeSelect
                disabled={busy}
                value={spec.installMode}
                onChange={(event) =>
                  change({ ...spec, installMode: event.target.value })
                }
              >
                <option value="required">Required</option>
                <option value="optional">Optional</option>
              </NativeSelect>
            </Field>
            <label>
              <input
                type="checkbox"
                disabled={busy}
                checked={spec.removeOnUnassign ?? false}
                onChange={(e) =>
                  change({ ...spec, removeOnUnassign: e.target.checked })
                }
              />{' '}
              Remove the app when unassigned
            </label>
            <label>
              <input
                type="checkbox"
                disabled={busy}
                checked={spec.removeOnUnenrol ?? false}
                onChange={(e) =>
                  change({ ...spec, removeOnUnenrol: e.target.checked })
                }
              />{' '}
              Remove the app on unenrolment
            </label>
          </>
        )}
      />
    )
  return (
    <GitProposal<Package>
      resource={resource}
      id={id}
      prepare={async (raw) => {
        const spec = raw as Package
        if (
          !spec.groupKey ||
          !spec.installerIdentifier ||
          !['required', 'update-only'].includes(spec.mode) ||
          !['fixed', 'follow-approved'].includes(spec.versionPolicy)
        )
          throw new Error()
        return spec
      }}
      serialize={({
        contentDigest,
        releaseDelayDays,
        deadlineDays,
        ...spec
      }) => ({
        ...spec,
        ...(spec.versionPolicy === 'fixed' ? { contentDigest } : {}),
        ...(releaseDelayDays === undefined
          ? {}
          : { releaseDelayDays: Number(releaseDelayDays) }),
        ...(deadlineDays === undefined
          ? {}
          : { deadlineDays: Number(deadlineDays) }),
      })}
      fields={(spec, change, busy) => (
        <>
          <p>
            Package {spec.installerIdentifier} for group {spec.groupKey}.
          </p>
          <Field id={prefix + '-mode'} label="Install mode">
            <NativeSelect
              disabled={busy}
              value={spec.mode}
              onChange={(event) =>
                change({ ...spec, mode: event.target.value })
              }
            >
              <option value="required">Required</option>
              <option value="update-only">Update only</option>
            </NativeSelect>
          </Field>
          <Field id={prefix + '-policy'} label="Version policy">
            <NativeSelect
              disabled={busy}
              value={spec.versionPolicy}
              onChange={(event) =>
                change({ ...spec, versionPolicy: event.target.value })
              }
            >
              <option value="follow-approved">Follow approved releases</option>
              <option value="fixed">Pin a revision</option>
            </NativeSelect>
          </Field>
          {spec.versionPolicy === 'fixed' && (
            <Field id={prefix + '-digest'} label="Approved package SHA-256">
              <Input
                disabled={busy}
                required
                pattern="[0-9a-f]{64}"
                value={spec.contentDigest ?? ''}
                onChange={(event) =>
                  change({ ...spec, contentDigest: event.target.value })
                }
              />
            </Field>
          )}
          {(
            [
              ['releaseDelayDays', 'Release delay (days)'],
              ['deadlineDays', 'Update deadline (days)'],
            ] as const
          ).map(([key, label]) => (
            <Field key={key} id={prefix + key} label={label}>
              <Input
                disabled={busy}
                type="number"
                min={0}
                max={updateTimingDays}
                required
                value={spec[key] ?? 0}
                onChange={(event) =>
                  change({ ...spec, [key]: event.target.value })
                }
              />
            </Field>
          ))}
          <Field id={prefix + '-os'} label="Minimum macOS version">
            <Input
              disabled={busy}
              value={spec.minimumOsVersion ?? ''}
              onChange={(event) =>
                change({ ...spec, minimumOsVersion: event.target.value })
              }
            />
          </Field>
          <Field
            id={prefix + '-prerequisite'}
            label="Prerequisite installer identifier"
          >
            <Input
              disabled={busy}
              value={spec.prerequisiteInstallerIdentifier ?? ''}
              onChange={(event) =>
                change({
                  ...spec,
                  prerequisiteInstallerIdentifier: event.target.value,
                })
              }
            />
          </Field>
        </>
      )}
    />
  )
}
