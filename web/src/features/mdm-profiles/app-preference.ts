export const firefoxHomepageSchema = 'org.mozilla.firefox'

interface ManifestField {
  readonly title: string
  readonly help: string | undefined
}

interface Choice {
  readonly value: string
  readonly title: string
}

export interface FirefoxHomepage {
  readonly domain: string
  readonly group: ManifestField
  readonly url: ManifestField
  readonly additional: ManifestField
  readonly start: ManifestField & { readonly choices: readonly Choice[] }
  readonly locked: ManifestField & {
    readonly defaultValue: boolean | undefined
  }
}

export interface HomepageValues {
  readonly url: string
  readonly additional: readonly {
    readonly id: string
    readonly value: string
  }[]
  readonly start: string
  readonly locked: '' | 'true' | 'false'
}

function get(
  dictionary: Element | undefined,
  name: string,
): Element | undefined {
  if (dictionary?.tagName !== 'dict') return undefined
  const keys = Array.from(dictionary.children).filter(
    (child) => child.tagName === 'key' && child.textContent === name,
  )
  return keys.length === 1
    ? (keys[0]?.nextElementSibling ?? undefined)
    : undefined
}

function string(node: Element | undefined): string | undefined {
  return node?.tagName === 'string'
    ? (node.textContent ?? undefined)
    : undefined
}

function array(node: Element | undefined): Element[] {
  return node?.tagName === 'array' ? Array.from(node.children) : []
}

function subkey(
  parent: Element | undefined,
  name: string,
  kind: string,
): Element | undefined {
  const members = array(get(parent, 'pfm_subkeys')).filter(
    (child) => string(get(child, 'pfm_name')) === name,
  )
  const node = members.length === 1 ? members[0] : undefined
  return string(get(node, 'pfm_type')) === kind ? node : undefined
}

function field(node: Element, name: string): ManifestField {
  return {
    title: string(get(node, 'pfm_title')) || name,
    help: string(get(node, 'pfm_description')),
  }
}

// Consume only the reviewed Homepage dictionary. Unsupported fields elsewhere
// in the manifest remain in the read-only catalogue and manual JSON editor.
export async function loadFirefoxHomepage(): Promise<FirefoxHomepage> {
  const { default: source } =
    await import('../../../../tools/profilemanifests/manifests/org.mozilla.firefox.plist?raw')
  // The pinned plist is local. Its declaration is not needed to read metadata.
  const plist = new DOMParser().parseFromString(
    source.replace(/^<!DOCTYPE plist PUBLIC [^\r\n]*>$/mu, ''),
    'application/xml',
  ).documentElement
  const root =
    plist.tagName === 'plist'
      ? (plist.firstElementChild ?? undefined)
      : undefined
  const domain = string(get(root, 'pfm_domain'))
  const homepage = subkey(root, 'Homepage', 'dictionary')
  const url = subkey(homepage, 'URL', 'string')
  const additional = subkey(homepage, 'Additional', 'array')
  const start = subkey(homepage, 'StartPage', 'string')
  const locked = subkey(homepage, 'Locked', 'boolean')
  const elements = array(get(additional, 'pfm_subkeys'))
  const values = array(get(start, 'pfm_range_list')).map(string)
  const titles = array(get(start, 'pfm_range_list_titles')).map(string)
  const choices = values.flatMap((value, index) => {
    const title = titles[index]
    return value && title ? [{ value, title }] : []
  })
  if (
    domain !== firefoxHomepageSchema ||
    !array(get(root, 'pfm_platforms')).some(
      (node) => string(node) === 'macOS',
    ) ||
    !homepage ||
    !url ||
    !additional ||
    !start ||
    !locked ||
    elements.length !== 1 ||
    string(get(elements[0], 'pfm_type')) !== 'string' ||
    choices.length === 0 ||
    choices.length !== values.length ||
    choices.length !== titles.length ||
    new Set(values).size !== choices.length
  )
    throw new Error('Unsupported Firefox homepage manifest')
  const defaultTag = get(locked, 'pfm_default')?.tagName
  return {
    domain,
    group: field(homepage, 'Homepage'),
    url: field(url, 'URL'),
    additional: field(additional, 'Additional'),
    start: {
      ...field(start, 'StartPage'),
      choices,
    },
    locked: {
      ...field(locked, 'Locked'),
      defaultValue:
        defaultTag === 'true'
          ? true
          : defaultTag === 'false'
            ? false
            : undefined,
    },
  }
}

// Keep omission distinct from false. Blank rows are unfinished edits, not
// empty preference strings; the caller must not save until they are filled.
export function homepageValues(
  manifest: FirefoxHomepage,
  draft: HomepageValues,
): string {
  if (draft.additional.some((entry) => entry.value.trim() === '')) return ''
  if (
    draft.start &&
    !manifest.start.choices.some(({ value }) => value === draft.start)
  )
    return ''
  const homepage = {
    ...(draft.url.trim() ? { URL: draft.url.trim() } : {}),
    ...(draft.additional.length
      ? { Additional: draft.additional.map(({ value }) => value.trim()) }
      : {}),
    ...(draft.start ? { StartPage: draft.start } : {}),
    ...(draft.locked ? { Locked: draft.locked === 'true' } : {}),
  }
  return Object.keys(homepage).length === 0
    ? ''
    : JSON.stringify({ Homepage: homepage })
}
