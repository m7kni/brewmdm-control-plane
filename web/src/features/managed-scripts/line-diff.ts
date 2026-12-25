import {
  executionContextLabel,
  formatDurationMilliseconds,
  parameterSourceLabel,
  type ManagedScriptParameter,
  type ManagedScriptRevision,
} from './managed-scripts-api'

export type DiffLineKind = 'context' | 'removed' | 'added'

export interface DiffLine {
  readonly kind: DiffLineKind
  readonly oldLine: number | null
  readonly newLine: number | null
  readonly text: string
}

export interface DiffHunk {
  readonly oldStart: number
  readonly oldCount: number
  readonly newStart: number
  readonly newCount: number
  readonly lines: readonly DiffLine[]
}

export interface RevisionSettingChange {
  readonly field: string
  readonly before: string
  readonly after: string
}

const maxLcsCells = 2_000_000

/**
 * Computes unified diff hunks between two script bodies without external
 * dependencies. Large rewrites beyond the LCS cell cap fall back to showing
 * removed then added lines for the middle changed slice.
 */
export function diffScriptLines(
  oldBody: string,
  newBody: string,
  contextLines = 3,
): readonly DiffHunk[] {
  if (oldBody === newBody) return []
  const oldLines = oldBody.split(/\r?\n/u)
  const newLines = newBody.split(/\r?\n/u)

  let prefix = 0
  while (
    prefix < oldLines.length &&
    prefix < newLines.length &&
    oldLines[prefix] === newLines[prefix]
  ) {
    prefix += 1
  }

  let suffix = 0
  while (
    suffix < oldLines.length - prefix &&
    suffix < newLines.length - prefix &&
    oldLines[oldLines.length - 1 - suffix] ===
      newLines[newLines.length - 1 - suffix]
  ) {
    suffix += 1
  }

  const oldMid = oldLines.slice(prefix, oldLines.length - suffix)
  const newMid = newLines.slice(prefix, newLines.length - suffix)
  if (oldMid.length === 0 && newMid.length === 0) return []

  const all: DiffLine[] = []
  for (let i = 0; i < prefix; i += 1) {
    all.push({
      kind: 'context',
      oldLine: i + 1,
      newLine: i + 1,
      text: oldLines[i] ?? '',
    })
  }

  for (const entry of diffMiddle(oldMid, newMid, prefix)) {
    all.push(entry)
  }

  const oldSuffixStart = oldLines.length - suffix
  const newSuffixStart = newLines.length - suffix
  for (let i = 0; i < suffix; i += 1) {
    all.push({
      kind: 'context',
      oldLine: oldSuffixStart + i + 1,
      newLine: newSuffixStart + i + 1,
      text: oldLines[oldSuffixStart + i] ?? '',
    })
  }

  return groupHunks(all, Math.max(0, contextLines))
}

function diffMiddle(
  oldMid: readonly string[],
  newMid: readonly string[],
  offset: number,
): DiffLine[] {
  const m = oldMid.length
  const n = newMid.length
  if (m === 0 && n === 0) return []
  if (m * n > maxLcsCells) {
    return [
      ...oldMid.map((text, index): DiffLine => ({
        kind: 'removed',
        oldLine: offset + index + 1,
        newLine: null,
        text,
      })),
      ...newMid.map((text, index): DiffLine => ({
        kind: 'added',
        oldLine: null,
        newLine: offset + index + 1,
        text,
      })),
    ]
  }

  const width = n + 1
  const dp = new Int32Array((m + 1) * width)
  for (let i = m - 1; i >= 0; i -= 1) {
    for (let j = n - 1; j >= 0; j -= 1) {
      if (oldMid[i] === newMid[j]) {
        dp[i * width + j] = dp[(i + 1) * width + (j + 1)] + 1
      } else {
        const down = dp[(i + 1) * width + j]
        const right = dp[i * width + (j + 1)]
        dp[i * width + j] = down >= right ? down : right
      }
    }
  }

  const lines: DiffLine[] = []
  let i = 0
  let j = 0
  while (i < m && j < n) {
    if (oldMid[i] === newMid[j]) {
      lines.push({
        kind: 'context',
        oldLine: offset + i + 1,
        newLine: offset + j + 1,
        text: oldMid[i] ?? '',
      })
      i += 1
      j += 1
    } else if (dp[(i + 1) * width + j] >= dp[i * width + (j + 1)]) {
      lines.push({
        kind: 'removed',
        oldLine: offset + i + 1,
        newLine: null,
        text: oldMid[i] ?? '',
      })
      i += 1
    } else {
      lines.push({
        kind: 'added',
        oldLine: null,
        newLine: offset + j + 1,
        text: newMid[j] ?? '',
      })
      j += 1
    }
  }
  while (i < m) {
    lines.push({
      kind: 'removed',
      oldLine: offset + i + 1,
      newLine: null,
      text: oldMid[i] ?? '',
    })
    i += 1
  }
  while (j < n) {
    lines.push({
      kind: 'added',
      oldLine: null,
      newLine: offset + j + 1,
      text: newMid[j] ?? '',
    })
    j += 1
  }
  return lines
}

function groupHunks(
  lines: readonly DiffLine[],
  contextLines: number,
): DiffHunk[] {
  const ranges: { start: number; end: number }[] = []
  for (let index = 0; index < lines.length; index += 1) {
    if (lines[index]?.kind === 'context') continue
    const start = Math.max(0, index - contextLines)
    const end = Math.min(lines.length - 1, index + contextLines)
    const last = ranges.at(-1)
    if (last !== undefined && start <= last.end + 1) {
      last.end = Math.max(last.end, end)
    } else {
      ranges.push({ start, end })
    }
  }

  return ranges.map(({ start, end }) => {
    const slice = lines.slice(start, end + 1)
    const firstOld = slice.find((item) => item.oldLine !== null)?.oldLine
    const firstNew = slice.find((item) => item.newLine !== null)?.newLine
    const oldCount = slice.filter((item) => item.oldLine !== null).length
    const newCount = slice.filter((item) => item.newLine !== null).length
    return {
      oldStart: firstOld ?? 0,
      oldCount,
      newStart: firstNew ?? 0,
      newCount,
      lines: slice,
    }
  })
}

function formatParameter(parameter: ManagedScriptParameter): string {
  return parameter.source === undefined
    ? parameter.value === ''
      ? '(empty)'
      : parameter.value
    : `${parameterSourceLabel(parameter.source)}, filled in for each Mac`
}

function parametersEqual(
  left: ManagedScriptParameter,
  right: ManagedScriptParameter,
): boolean {
  if ((left.source ?? '') !== (right.source ?? '')) return false
  return left.source !== undefined || left.value === right.value
}

/** Reports the setting and parameter differences from previous to current. */
export function diffRevisionSettings(
  previous: ManagedScriptRevision,
  current: ManagedScriptRevision,
): readonly RevisionSettingChange[] {
  const changes: RevisionSettingChange[] = []
  if (previous.interpreter !== current.interpreter) {
    changes.push({
      field: 'Interpreter',
      before: previous.interpreter,
      after: current.interpreter,
    })
  }
  if (previous.executionContext !== current.executionContext) {
    changes.push({
      field: 'Runs as',
      before: executionContextLabel(previous.executionContext),
      after: executionContextLabel(current.executionContext),
    })
  }
  if (previous.timeoutMilliseconds !== current.timeoutMilliseconds) {
    changes.push({
      field: 'Time-out',
      before: formatDurationMilliseconds(previous.timeoutMilliseconds),
      after: formatDurationMilliseconds(current.timeoutMilliseconds),
    })
  }
  if (previous.outputBytesPerStream !== current.outputBytesPerStream) {
    changes.push({
      field: 'Output cap per stream',
      before: `${previous.outputBytesPerStream} B`,
      after: `${current.outputBytesPerStream} B`,
    })
  }

  const prevParams = new Map(
    previous.parameters.map((item) => [item.name, item] as const),
  )
  const currParams = new Map(
    current.parameters.map((item) => [item.name, item] as const),
  )
  const seen = new Set<string>()
  const names: string[] = []
  for (const item of current.parameters) {
    if (!seen.has(item.name)) {
      seen.add(item.name)
      names.push(item.name)
    }
  }
  for (const item of previous.parameters) {
    if (!seen.has(item.name)) {
      seen.add(item.name)
      names.push(item.name)
    }
  }
  for (const name of names) {
    const before = prevParams.get(name)
    const after = currParams.get(name)
    if (before === undefined && after !== undefined) {
      changes.push({
        field: `Parameter ${name}`,
        before: 'Not set',
        after: formatParameter(after),
      })
    } else if (before !== undefined && after === undefined) {
      changes.push({
        field: `Parameter ${name}`,
        before: formatParameter(before),
        after: 'Removed',
      })
    } else if (
      before !== undefined &&
      after !== undefined &&
      !parametersEqual(before, after)
    ) {
      changes.push({
        field: `Parameter ${name}`,
        before: formatParameter(before),
        after: formatParameter(after),
      })
    }
  }

  return changes
}
