// Queues one profile for each MDM channel, keeping a request key per channel.
// The keys stay until every channel has succeeded: a retry after a partial
// failure then replays the receipts of the channels that already took the
// profile, instead of sending it to them a second time under a new key.
export async function queueProfileUploads(
  ids: readonly string[],
  keys: Map<string, string>,
  upload: (id: string, key: string) => Promise<unknown>,
): Promise<{ readonly queued: number; readonly failure: unknown }> {
  let queued = 0
  let failure: unknown = null
  for (const id of ids) {
    const key = keys.get(id) ?? crypto.randomUUID()
    keys.set(id, key)
    try {
      await upload(id, key)
      queued += 1
    } catch (caught) {
      failure ??= caught
    }
  }
  if (failure === null) keys.clear()
  return { queued, failure }
}
