/**
 * The BrewMDM HTTP API's integer timestamp fields (operation `createdAt`,
 * receipt `acceptedAt`, and similar) are Unix time expressed in whole
 * SECONDS — see `internal/httpapi`'s `unix(value time.Time) int64` helper
 * and the `.Unix()` calls throughout that package. `Date` and `Date.now()`
 * work in epoch MILLISECONDS, so a raw seconds value must never be passed
 * straight to `new Date(...)`.
 *
 * This is the one place that conversion happens. Every render of one of
 * these integer timestamp fields must go through this helper (or a
 * formatter built on it).
 *
 * Fields the API instead emits as RFC 3339 strings (`"type": "string",
 * "format": "date-time"` in the OpenAPI schema — e.g. device `createdAt`,
 * credential `createdAt`, session `idleExpiresAt`) are NOT epoch seconds
 * and must keep going straight into `new Date(isoString)`; passing them
 * through this helper would be wrong.
 */
export function epochSecondsToDate(epochSeconds: number): Date {
  return new Date(epochSeconds * 1000)
}

export function relativeTimestamp(value: Date, now = new Date()): string {
  const elapsedMilliseconds = value.getTime() - now.getTime()
  const future = elapsedMilliseconds > 0
  const elapsedSeconds = Math.round(Math.abs(elapsedMilliseconds) / 1000)
  if (elapsedSeconds < 45) return 'just now'

  const units: readonly (readonly [string, number])[] = [
    ['year', 365 * 24 * 60 * 60],
    ['month', 30 * 24 * 60 * 60],
    ['week', 7 * 24 * 60 * 60],
    ['day', 24 * 60 * 60],
    ['hour', 60 * 60],
    ['minute', 60],
  ]
  const unit = units.find(([, seconds]) => elapsedSeconds >= seconds)
  const [name, seconds] = unit ?? ['second', 1]
  const count = Math.round(elapsedSeconds / seconds)
  const phrase = `${count} ${name}${count === 1 ? '' : 's'}`
  return future ? `in ${phrase}` : `${phrase} ago`
}

export function humanDuration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return 'Duration unavailable'
  const units: readonly (readonly [string, number])[] = [
    ['day', 24 * 60 * 60],
    ['hour', 60 * 60],
    ['minute', 60],
    ['second', 1],
  ]
  const [name, value] = units.find(([, value]) => seconds >= value) ?? units[3]!
  const count = Math.round(seconds / value)
  return `${count} ${name}${count === 1 ? '' : 's'}`
}
