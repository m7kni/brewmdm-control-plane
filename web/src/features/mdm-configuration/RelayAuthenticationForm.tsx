import { NativeSelect, Input } from '@m7kni/ui'
import adminLimits from '../../../../api/admin-api-limits.v1.json' with { type: 'json' }
import { Button } from '../../components'
import type { ProtectedRelayHeader } from './builder-save'

export interface RelayHeaderDraft extends ProtectedRelayHeader {
  readonly id: string
  readonly endpoint: string
}

export function relayEndpoints(payload: Record<string, unknown>): string[] {
  if (!Array.isArray(payload.Relays)) return []
  return payload.Relays.map((relay: unknown) => {
    if (relay === null || typeof relay !== 'object') return ''
    const { HTTP2RelayURL, HTTP3RelayURL } = relay as Record<string, unknown>
    // Check the scheme without parsing or normalising Apple's URI templates.
    // The writer validates the full URL. Keep the exact strings for binding.
    const urls = [HTTP2RelayURL, HTTP3RelayURL]
    const present = urls.filter((url) => url !== undefined)
    return present.length > 0 &&
      present.every(
        (url) =>
          typeof url === 'string' && url.toLowerCase().startsWith('https://'),
      )
      ? JSON.stringify(urls)
      : ''
  })
}

export function relayHeaderProblem(
  drafts: readonly RelayHeaderDraft[],
  endpoints: readonly string[],
): string | null {
  const seen = new Set<string>()
  for (const { relayIndex, header, value, endpoint } of drafts) {
    if (!endpoint || endpoints[relayIndex] !== endpoint)
      return 'A relay address changed. Select the relay again and re-enter its header value.'
    if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/u.test(header))
      return 'Enter a valid HTTP header name.'
    if (!/^[ -~]+$/u.test(value) || value.trim() !== value)
      return 'Enter a header value using printable ASCII without leading or trailing spaces.'
    const key = `${relayIndex}:${header.toLowerCase()}`
    if (seen.has(key)) return 'Use each header name only once per relay.'
    seen.add(key)
  }
  return null
}

export function RelayAuthenticationForm({
  endpoints,
  drafts,
  allowAdd,
  onChange,
}: {
  readonly endpoints: readonly string[]
  readonly drafts: readonly RelayHeaderDraft[]
  readonly allowAdd: boolean
  readonly onChange: (drafts: readonly RelayHeaderDraft[]) => void
}) {
  const update = (id: string, patch: Partial<RelayHeaderDraft>) =>
    onChange(
      drafts.map((draft) => (draft.id === id ? { ...draft, ...patch } : draft)),
    )
  return (
    <fieldset className="m-0 flex flex-col gap-2 border-0 py-3">
      <legend className="font-medium">Protected relay authentication</legend>
      <p className="m-0 text-sm text-ink-muted">
        Put credentials such as Authorization here, not in Additional HTTP
        header fields. For certificate authentication, use Identity asset
        reference. Every URL on a relay with a protected header must use HTTPS.
        Protected values are not shown in the preview or returned after saving.
      </p>
      {drafts.map(({ id, relayIndex, endpoint, header, value }) => {
        const current = endpoint !== '' && endpoints[relayIndex] === endpoint
        return (
          <div key={id} className="flex flex-wrap items-end gap-2">
            <label className="flex flex-col gap-1">
              Relay
              <NativeSelect
                value={current ? String(relayIndex) : ''}
                onChange={(event) => {
                  const index = Number(event.target.value)
                  update(id, {
                    relayIndex: index,
                    endpoint: endpoints[index] ?? '',
                    value: '',
                  })
                }}
              >
                <option value="" disabled>
                  Select a relay
                </option>
                {endpoints.map((address, index) => (
                  <option key={index} value={index} disabled={!address}>
                    Relay {index + 1}
                  </option>
                ))}
              </NativeSelect>
            </label>
            <label className="flex flex-col gap-1">
              Header name
              <Input
                className="font-mono"
                value={header}
                maxLength={adminLimits.declarationProtectedHeaderUtf8Bytes}
                onChange={(event) => update(id, { header: event.target.value })}
              />
            </label>
            <label className="flex flex-col gap-1">
              Header value
              <Input
                type="password"
                autoComplete="new-password"
                className="font-mono"
                value={current ? value : ''}
                disabled={!current}
                maxLength={adminLimits.declarationProtectedValueUtf8Bytes}
                onChange={(event) => update(id, { value: event.target.value })}
              />
            </label>
            <Button
              variant="ghost"
              onClick={() =>
                onChange(drafts.filter((draft) => draft.id !== id))
              }
            >
              Remove header
            </Button>
          </div>
        )
      })}
      <div>
        <Button
          variant="secondary"
          disabled={
            !allowAdd ||
            !endpoints.some(Boolean) ||
            drafts.length >= adminLimits.declarationProtectedValueItems
          }
          onClick={() => {
            const relayIndex = endpoints.findIndex(Boolean)
            onChange([
              ...drafts,
              {
                id: crypto.randomUUID(),
                relayIndex,
                endpoint: endpoints[relayIndex] ?? '',
                header: 'Authorization',
                value: '',
              },
            ])
          }}
        >
          Add protected header
        </Button>
      </div>
    </fieldset>
  )
}
