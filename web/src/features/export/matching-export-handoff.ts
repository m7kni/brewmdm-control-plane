import type { MatchingExportInput } from './export-api'

// History can survive sign-out or a reload. It holds only an opaque id;
// filter values (including names) belong to the current in-memory session.
const handoffs = new WeakMap<
  object,
  { readonly id: string; readonly input: MatchingExportInput }
>()

export function setMatchingExportHandoff(
  session: object,
  input: MatchingExportInput,
): string {
  const id = crypto.randomUUID()
  handoffs.set(session, { id, input })
  return id
}

export function getMatchingExportHandoff(
  session: object,
  id: string,
): MatchingExportInput | undefined {
  const handoff = handoffs.get(session)
  return handoff?.id === id ? handoff.input : undefined
}
