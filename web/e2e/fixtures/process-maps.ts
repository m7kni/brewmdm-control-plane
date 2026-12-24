import { readFileSync } from 'node:fs'

/**
 * The memory map of a process, or undefined when the process is gone. A process can end
 * between being listed and being read (with several Playwright workers, one worker closing a
 * page ends a renderer another is inspecting), and one that is exiting can show an empty map,
 * so neither is a fault and neither says anything about the library. Any other read error is
 * raised.
 */
export function mapsOf(pid: number, procRoot = '/proc'): string | undefined {
  let text: string
  try {
    text = readFileSync(`${procRoot}/${pid}/maps`, 'utf8')
  } catch (error) {
    const code = (error as { code?: string }).code
    if (code === 'ENOENT' || code === 'ESRCH') return undefined
    throw error
  }
  return text === '' ? undefined : text
}
