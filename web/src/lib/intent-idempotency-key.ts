export function createIntentKeyHolder(mint = () => crypto.randomUUID()) {
  let retained: { fingerprint: string; key: string } | undefined
  return {
    keyFor(fingerprint: string): string {
      if (retained?.fingerprint !== fingerprint) {
        retained = { fingerprint, key: mint() }
      }
      return retained.key
    },
    settle(): void {
      retained = undefined
    },
  }
}

// What a form keeps after one send. By default a failure keeps the key, so the
// retry repeats the same intent, and a result settles it. A route whose
// server answers a failure with a committed outcome that a same-key retry
// cannot improve supplies its own rule.
export type IntentKeyRetention<T> = {
  // Return false to settle the key after this failure.
  readonly afterFailure?: (error: unknown) => boolean
  // Return true to keep the key after this result.
  readonly afterResult?: (result: T) => boolean
}

export async function submitWithIntentKey<T>(
  holder: ReturnType<typeof createIntentKeyHolder>,
  fingerprint: string,
  send: (key: string) => Promise<T>,
  retention: IntentKeyRetention<T> = {},
): Promise<T> {
  let result: T
  try {
    result = await send(holder.keyFor(fingerprint))
  } catch (error) {
    if (retention.afterFailure?.(error) === false) holder.settle()
    throw error
  }
  if (retention.afterResult?.(result) !== true) holder.settle()
  return result
}
