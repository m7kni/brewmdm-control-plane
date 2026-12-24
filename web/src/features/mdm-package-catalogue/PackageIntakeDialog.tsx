import { NativeSelect } from '@m7kni/ui'
import { useId, useState } from 'react'
import { CreateDialog, Field } from '../../components'
import {
  type CatalogueItem,
  type CuratedTitle,
  type PackageCatalogueAPI,
  type PackageInspection,
  type RefusalReason,
  type VersionField,
  versionFieldChoices,
} from './package-catalogue-api'
import { ReviewedTitleFacts } from './ReviewedTitleFacts'

export function PackageIntakeDialog({
  api,
  titles,
  teams,
  close,
  created,
  failure,
  refusal,
}: {
  readonly api: PackageCatalogueAPI
  readonly titles: readonly CuratedTitle[]
  readonly teams: readonly string[]
  readonly close: () => void
  readonly created: (item: CatalogueItem) => void
  readonly failure: (error: unknown) => string
  readonly refusal: Readonly<Record<RefusalReason, string>>
}) {
  const id = useId()
  const [titleId, setTitleId] = useState('')
  const [file, setFile] = useState<File | null>(null)
  const [preview, setPreview] = useState<PackageInspection | null>(null)
  const [bundle, setBundle] = useState('')
  const [field, setField] = useState<VersionField>('CFBundleShortVersionString')
  const [name, setName] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const title = titles.find((candidate) => candidate.id === titleId)
  const target = preview?.bundles.find(
    (entry) => entry.bundleIdentifier === bundle,
  )
  const ready =
    title !== undefined || (preview !== null && target !== undefined)
  const refused = (reason: RefusalReason) => {
    const why =
      reason === 'target'
        ? 'it does not have readable, unambiguous app inventory metadata'
        : refusal[reason]
    setError(`The server refused this package: ${why}. Nothing was stored.`)
  }
  const submit = async () => {
    if (busy) return
    setBusy(true)
    setError(null)
    try {
      if (title !== undefined) {
        created(
          await api.createItem({
            displayName: name.trim(),
            installerIdentifier: title.installerIdentifier,
            publisherTeamId: title.publisherTeamId,
            targetBundleIdentifier: title.targetBundleIdentifier,
            targetVersionField: title.targetVersionField,
          }),
        )
      } else if (file !== null && preview === null) {
        const result = await api.inspect(file)
        if ('kind' in result) {
          refused(result.reason)
          return
        }
        const first = result.bundles[0]
        setBundle(first.bundleIdentifier)
        setField(versionFieldChoices(first)[0])
        setName(first.bundleIdentifier)
        setPreview(result)
      } else if (file !== null && preview !== null && target !== undefined) {
        const result = await api.createFromPackage(file, preview, {
          displayName: name.trim(),
          targetBundleIdentifier: bundle,
          targetVersionField: field,
        })
        if ('kind' in result) refused(result.reason)
        else created(result)
      }
    } catch (cause) {
      setError(failure(cause))
    } finally {
      setBusy(false)
    }
  }
  return (
    <CreateDialog
      open
      title="Add a catalogue item"
      submitLabel={ready ? 'Add item' : 'Verify package'}
      busy={busy}
      submitDisabled={ready ? name.trim() === '' : file === null}
      error={error}
      onClose={close}
      onSubmit={() => void submit()}
    >
      <fieldset disabled={busy}>
        {titles.length > 0 && (
          <Field
            id={`${id}-title`}
            label="Reviewed title"
            hint="Upload a signed package or use a reviewed title."
          >
            <NativeSelect
              value={titleId}
              onChange={(event) => {
                const choice = titles.find(
                  (entry) => entry.id === event.target.value,
                )
                setTitleId(event.target.value)
                setName(choice?.displayName ?? '')
                setFile(null)
                setPreview(null)
                setError(null)
              }}
            >
              <option value="">Upload a signed package</option>
              {titles.map((entry) => (
                <option
                  key={entry.id}
                  value={entry.id}
                  disabled={!teams.includes(entry.publisherTeamId)}
                >
                  {entry.displayName}
                </option>
              ))}
            </NativeSelect>
          </Field>
        )}
        {title === undefined && (
          <Field
            id={`${id}-package`}
            label="Signed flat package (.pkg)"
            hint="Verify the package to read its identity and inventory options."
          >
            <input
              type="file"
              accept=".pkg,application/octet-stream"
              onChange={(event) => {
                setFile(event.target.files?.[0] ?? null)
                setPreview(null)
                setError(null)
              }}
            />
          </Field>
        )}
        {ready && (
          <>
            <Field id={`${id}-name`} label="Name">
              <input
                value={name}
                onChange={(event) => setName(event.target.value)}
              />
            </Field>
            <dl>
              <dt>Installer identifier</dt>
              <dd>
                {preview?.installerIdentifier ?? title?.installerIdentifier}
              </dd>
              <dt>Publisher team</dt>
              <dd>{preview?.publisherTeamId ?? title?.publisherTeamId}</dd>
            </dl>
          </>
        )}
        {title === undefined ? null : <ReviewedTitleFacts title={title} />}
        {preview !== null && target !== undefined && (
          <>
            <Field
              id={`${id}-bundle`}
              label="App bundle identifier"
              hint="Choose the signed bundle to match in inventory."
            >
              <NativeSelect
                value={bundle}
                onChange={(event) => {
                  const next = preview.bundles.find(
                    (entry) => entry.bundleIdentifier === event.target.value,
                  )
                  if (next === undefined) return
                  setBundle(next.bundleIdentifier)
                  setField(versionFieldChoices(next)[0])
                }}
              >
                {preview.bundles.map((entry) => (
                  <option key={entry.bundleIdentifier}>
                    {entry.bundleIdentifier}
                  </option>
                ))}
              </NativeSelect>
            </Field>
            <Field id={`${id}-version`} label="Version inventory reports">
              <NativeSelect
                value={field}
                onChange={(event) =>
                  setField(
                    event.target.value === 'CFBundleVersion'
                      ? 'CFBundleVersion'
                      : 'CFBundleShortVersionString',
                  )
                }
              >
                {versionFieldChoices(target).map((choice) =>
                  choice === 'CFBundleVersion' ? (
                    <option key={choice} value={choice}>
                      Build version: {target.buildVersion}
                    </option>
                  ) : (
                    <option key={choice} value={choice}>
                      Short version: {target.shortVersion}
                    </option>
                  ),
                )}
              </NativeSelect>
            </Field>
            <p>
              Adding this item stores the verified revision. It does not approve
              or install it.
            </p>
          </>
        )}
      </fieldset>
    </CreateDialog>
  )
}
