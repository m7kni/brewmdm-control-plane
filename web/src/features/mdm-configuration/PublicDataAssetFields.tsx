import { Input } from '@m7kni/ui'
export const dataAssetType = 'com.apple.asset.data'

function record(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
}

export function isPublicDataAsset(payload: Record<string, unknown>): boolean {
  return record(payload.Authentication).Type === 'None'
}

export function publicDataAssetDraft(
  reference: Record<string, unknown> = { ContentType: 'text/plain' },
): Record<string, unknown> {
  return { Authentication: { Type: 'None' }, Reference: reference }
}

export function publicDataAssetReady(
  payload: Record<string, unknown>,
): boolean {
  const reference = record(payload.Reference)
  const url = reference.DataURL
  const size = reference.Size
  return (
    typeof url === 'string' &&
    url.startsWith('https://') &&
    !/[?#]/u.test(url) &&
    typeof reference.ContentType === 'string' &&
    reference.ContentType !== '' &&
    typeof size === 'number' &&
    Number.isSafeInteger(size) &&
    size > 0 &&
    typeof reference['Hash-SHA-256'] === 'string' &&
    /^[0-9a-f]{64}$/u.test(reference['Hash-SHA-256'])
  )
}

export function PublicDataAssetFields({
  payload,
  onChange,
}: {
  readonly payload: Record<string, unknown>
  readonly onChange: (value: Record<string, unknown>) => void
}) {
  const reference = record(payload.Reference)
  const text = (key: string) => {
    const value = reference[key]
    return typeof value === 'string' ? value : ''
  }
  const size = reference.Size
  const set = (key: string, value: string | number) =>
    onChange(publicDataAssetDraft({ ...reference, [key]: value }))
  return (
    <fieldset className="flex flex-col gap-2 py-3">
      <legend className="text-sm font-semibold">Public data reference</legend>
      <p className="m-0 text-sm text-ink-muted">
        Use only files that are already public and contain no secrets. Devices
        download directly without their MDM identity. Use a versioned URL on a
        separate HTTPS host. Do not use credentials or signed links.
      </p>
      <label className="text-sm" htmlFor="field-Reference-DataURL">
        Public HTTPS URL
      </label>
      <Input
        id="field-Reference-DataURL"
        className="font-mono"
        type="url"
        value={text('DataURL')}
        onChange={(event) => set('DataURL', event.target.value)}
      />
      <label className="text-sm" htmlFor="field-Reference-ContentType">
        Content type
      </label>
      <Input
        id="field-Reference-ContentType"
        className="font-mono"
        value={text('ContentType')}
        onChange={(event) => set('ContentType', event.target.value)}
      />
      <label className="text-sm" htmlFor="field-Reference-Size">
        Exact size in bytes
      </label>
      <Input
        id="field-Reference-Size"
        className="font-mono"
        type="number"
        min="1"
        value={typeof size === 'number' && size > 0 ? size : ''}
        onChange={(event) => set('Size', Number(event.target.value))}
      />
      <label className="text-sm" htmlFor="field-Reference-Hash-SHA-256">
        SHA-256 (hex)
      </label>
      <Input
        id="field-Reference-Hash-SHA-256"
        className="font-mono"
        value={text('Hash-SHA-256')}
        onChange={(event) =>
          set('Hash-SHA-256', event.target.value.toLowerCase())
        }
      />
    </fieldset>
  )
}
