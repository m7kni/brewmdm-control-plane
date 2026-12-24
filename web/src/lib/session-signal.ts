// One signal for "an owner read was refused as unauthenticated". An API client
// reports it; the session owner (PrimaryAuthFlows) subscribes and re-reads the
// session once to learn whether the session really ended. The signal carries no
// state of its own: a single 401 is not proof, because several routes answer
// 401 for a bad CSRF pair.

const listeners = new Set<() => void>()

export function reportUnauthenticated(): void {
  for (const listener of Array.from(listeners)) listener()
}

export function subscribeUnauthenticated(listener: () => void): () => void {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}
