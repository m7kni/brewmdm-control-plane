import { useEffect, useRef, useState } from 'react'

const concurrentReads = 4
const readLimit = 100

/**
 * Reads one record for each identifier, once, and returns what was found. A
 * name is presentation only: an identifier whose read failed, or that is over
 * the limit for one set, is absent and the caller shows the identifier.
 */
export function useReadById<T>(
  identifiers: readonly string[],
  read: (identifier: string) => Promise<T>,
): ReadonlyMap<string, T> {
  const [found, setFound] = useState<ReadonlyMap<string, T>>(new Map())
  const asked = useRef(new Set<string>())
  const mounted = useRef(false)
  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])
  const key = [...new Set(identifiers)].join('\n')
  useEffect(() => {
    const queue = key
      .split('\n')
      .filter(
        (identifier) => identifier !== '' && !asked.current.has(identifier),
      )
      .slice(0, readLimit)
    for (const identifier of queue) asked.current.add(identifier)
    const work = async () => {
      for (
        let identifier = queue.shift();
        identifier !== undefined && mounted.current;
        identifier = queue.shift()
      ) {
        const wanted = identifier
        try {
          const value = await read(wanted)
          if (mounted.current)
            setFound((current) => new Map(current).set(wanted, value))
        } catch {
          // The caller keeps showing the identifier.
        }
      }
    }
    for (let worker = 0; worker < concurrentReads; worker++) void work()
  }, [key, read])
  return found
}
