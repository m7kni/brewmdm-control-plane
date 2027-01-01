import type { ReplayInstrumentationOptions } from '@grafana/faro-instrumentation-replay'
import { operatorSections, tasks } from '../app/operator-navigation.ts'
import { consoleRoutes, consoleSections } from '../app/route-manifest.ts'

type ReplayEvent = Parameters<
  NonNullable<ReplayInstrumentationOptions['beforeSend']>
>[0]
type ReplayNode = Extract<ReplayEvent, { type: 2 }>['data']['node']

// Use only the subset of rrweb's wire format needed to follow a journey.
// Construct new records throughout: even masked snapshots can contain URLs,
// CSS, arbitrary attributes, and updates to previously harmless nodes.
const tags = new Set(
  'html head body header footer main aside nav section article div span a button label details summary dialog h1 h2 h3 h4 h5 h6 p br hr strong em small time ul ol li dl dt dd table caption thead tbody tfoot tr th td'.split(
    ' ',
  ),
)
const classes = new Set(
  'console-v2-shell console-v2-shell__content console-navigation console-navigation__section console-navigation__tabs console-navigation__tab-list console-navigation__tab-link console-navigation__tab-link--active console-breadcrumbs console-breadcrumbs__list console-list-page__toolbar console-page-header__actions fleet-page__header-actions ui-table-wrap app-shell__skip-link sr-only dark flex flex-col flex-wrap items-center grid hidden overflow-y-auto flex-1'.split(
    ' ',
  ),
)
const blocked =
  'form,fieldset,input,select,textarea,option,[contenteditable],code,pre,iframe,script,style,canvas,svg,img,video,audio,[data-sensitive],.grafana-block'
const mask = '••••'

// The console stylesheets are private and can include asset URLs. Build one
// local wireframe stylesheet per checkpoint instead. Reserve the last two
// safe integers outside the accepted range of every recorded ID and update.
const styleId = Number.MAX_SAFE_INTEGER - 1
const sheet: ReplayNode = {
  type: 2,
  id: styleId,
  tagName: 'style',
  attributes: {},
  childNodes: [
    {
      type: 3,
      id: styleId + 1,
      isStyle: true,
      textContent: `
*{box-sizing:border-box}
html{--surface:white;--panel:#e5efed;--canvas:#f4f7f7;--ink:#456263;--edge:#dae5e4}
html.dark{--surface:#142d30;--panel:#1d393c;--canvas:#0b2022;--ink:#c3dddd;--edge:#345256}
body{margin:0;background:var(--canvas);color:var(--ink);font:14px/1.4 system-ui}
.flex{display:flex;gap:8px}.flex-col{flex-direction:column}.flex-wrap{flex-wrap:wrap}
.flex-1{flex:1;min-height:0}.items-center{align-items:center}.grid{display:grid;gap:12px}
.overflow-y-auto{overflow-y:auto}.hidden,.sr-only,.app-shell__skip-link{display:none}
.console-v2-shell>div{display:grid;height:100vh;gap:0;grid-template-columns:15.25rem minmax(0,1fr);grid-template-rows:auto minmax(0,1fr)}
.console-v2-shell>div>aside{display:flex;flex-direction:column;grid-area:1/1/3/2;background:#073d40;color:white;overflow:auto;padding:0 16px}
.console-v2-shell>div>aside>nav{display:none}
.console-v2-shell>div>header{min-height:52px;grid-column:2;display:flex;align-items:center;padding:4px 3vw;border-bottom:1px solid var(--edge);background:var(--surface)}
.console-v2-shell>div>main{grid-area:2/2;min-height:0;overflow:auto;padding:12px 3vw}
@media(max-width:55.99rem){.console-v2-shell>div{grid-template-columns:0 minmax(0,1fr)}.console-v2-shell>div>aside{display:none}}
.console-navigation a{display:flex;align-items:center;min-height:var(--row,28px);padding:4px 12px;border-radius:6px}
.console-navigation__section{font-weight:600;margin:4px 0}
.console-navigation__tab-list,.console-breadcrumbs__list{margin:0;list-style:none;padding:0}
aside .console-navigation__tab-list{padding-left:16px;font-size:13px}
.console-navigation__tab-link--active{background:#baeee2;color:#073d40}
main .console-navigation__tab-list,.console-breadcrumbs__list,.console-list-page__toolbar,.console-page-header__actions,.fleet-page__header-actions{display:flex;align-items:center;gap:12px;margin-bottom:12px}
h1,h2,h3,p{margin:4px 0 8px}h1{font-size:24px}h2{font-size:20px}
button,summary{padding:6px 12px;border:1px solid var(--edge);border-radius:6px;background:var(--surface);color:var(--ink)}
.ui-table-wrap{overflow:auto}table{width:100%;border-collapse:collapse;background:var(--surface)}
th,td{text-align:left;padding:2px 10px;border-bottom:1px solid var(--edge);white-space:nowrap}
th{height:36px;background:var(--panel)}td{height:2.25rem}html[data-replay-density=dense] td{height:1.75rem}html[data-replay-density=comfortable] td{height:2.75rem}
dialog[open],.replay-dialog{position:fixed;inset:10vh 0 auto;margin:auto;z-index:20;width:min(560px,92vw);max-height:80vh;overflow:auto;background:var(--surface);padding:20px;border-radius:12px;box-shadow:0 0 0 100vmax #08262866}
`,
    },
  ],
}

function numeric(value: number) {
  if (!Number.isFinite(value) || Math.abs(value) >= styleId)
    throw new Error('Invalid replay coordinate or identifier')
  return value
}

function attributes(raw: Record<string, unknown>) {
  const result: Record<string, string | null> = {}
  // Translate known states into constants. Never forward style or data attributes.
  if ('data-density' in raw)
    result['data-replay-density'] =
      raw['data-density'] === 'comfortable'
        ? 'comfortable'
        : raw['data-density'] === 'dense'
          ? 'dense'
          : 'compact'
  if ('open' in raw) result.open = raw.open === null ? null : ''
  if (raw.class === null) result.class = null
  if (typeof raw.class === 'string')
    result.class = raw.class
      .split(/\s+/)
      .filter((name) => classes.has(name))
      .join(' ')
  if (
    raw.role === 'dialog' ||
    raw.role === 'alertdialog' ||
    raw['data-slot'] === 'dialog-content'
  )
    result.class = 'replay-dialog'
  for (const key of ['rr_width', 'rr_height']) {
    const size = raw[key]
    if (typeof size === 'string' && /^\d{1,5}(?:\.\d+)?px$/.test(size))
      result[key] = size
  }
  return result
}

const navigationLabels = new Set<string>([
  ...consoleSections,
  ...operatorSections,
  ...Object.values(tasks).flatMap((groups) =>
    groups.map((group) => group.title),
  ),
  ...consoleRoutes
    .filter((route) => route.navigation && route.tab !== null)
    .map((route) => route.label),
])

function navigationLabel(text: string) {
  return navigationLabels.has(text) ? text : mask
}

function snapshot(node: ReplayNode, navLabel = false): ReplayNode {
  const id = numeric(node.id)
  switch (node.type) {
    case 0:
      return {
        type: 0,
        id,
        childNodes: node.childNodes.map((child) => snapshot(child)),
      }
    case 1:
      return { type: 1, id, name: 'html', publicId: '', systemId: '' }
    case 2: {
      const safe =
        tags.has(node.tagName) &&
        !('contenteditable' in node.attributes) &&
        !('data-sensitive' in node.attributes) &&
        !(
          typeof node.attributes.class === 'string' &&
          node.attributes.class.split(/\s+/).includes('grafana-block')
        )
      const attrs = attributes(node.attributes)
      const nav =
        node.tagName === 'a' &&
        attrs.class
          ?.split(' ')
          .some(
            (name) =>
              name === 'console-navigation__section' ||
              name === 'console-navigation__tab-link',
          )
      return {
        type: 2,
        id,
        tagName: safe ? node.tagName : 'div',
        attributes: attrs,
        childNodes: safe
          ? node.childNodes.map((child) => snapshot(child, nav))
          : [],
      }
    }
    case 3:
      return {
        type: 3,
        id,
        textContent: navLabel ? navigationLabel(node.textContent) : mask,
      }
    default:
      return { type: 5, id, textContent: '' }
  }
}

type Change = Extract<ReplayEvent, { type: 3 }>['data']

function change(data: Change): Change | null {
  const { source } = data
  switch (source) {
    case 0: // DOM mutation
      if (data.isAttachIframe) return null
      return {
        source,
        texts: data.texts.map(({ id }) => ({
          id: numeric(id),
          value: mask,
        })),
        attributes: data.attributes.map(({ id, attributes: raw }) => ({
          id: numeric(id),
          attributes: attributes(raw),
        })),
        removes: data.removes.map(({ parentId, id }) => ({
          parentId: numeric(parentId),
          id: numeric(id),
        })),
        adds: data.adds.map(({ parentId, nextId, node }) => ({
          parentId: numeric(parentId),
          nextId: nextId === null ? null : numeric(nextId),
          node: snapshot(node),
        })),
      }
    case 1: // Mouse move
    case 6: // Touch move
    case 12: // Drag
      return {
        source,
        positions: data.positions.map(({ x, y, id, timeOffset }) => ({
          x: numeric(x),
          y: numeric(y),
          id: numeric(id),
          timeOffset: numeric(timeOffset),
        })),
      }
    case 2: // Mouse interaction
      if (!Number.isInteger(data.type) || data.type < 0 || data.type > 10)
        return null
      return {
        source,
        id: numeric(data.id),
        type: data.type,
        x: data.x === undefined ? undefined : numeric(data.x),
        y: data.y === undefined ? undefined : numeric(data.y),
      }
    case 3: // Scroll
      return {
        source,
        id: numeric(data.id),
        x: numeric(data.x),
        y: numeric(data.y),
      }
    case 4: // Resize
      return {
        source,
        width: numeric(data.width),
        height: numeric(data.height),
      }
    default:
      return null
  }
}

function checkpoint(node: ReplayNode) {
  const root = snapshot(node)
  if (root.type === 0) {
    const html = root.childNodes.find(
      (n) => n.type === 2 && n.tagName === 'html',
    )
    if (html?.type === 2) {
      const head = html.childNodes.find(
        (n) => n.type === 2 && n.tagName === 'head',
      )
      if (head?.type === 2) head.childNodes = [sheet]
    }
  }
  return root
}

function project(event: ReplayEvent, view: () => string): ReplayEvent | null {
  const timestamp = numeric(event.timestamp)
  const { type, data } = event
  switch (type) {
    case 4: {
      // Meta. Never read the current URL, even without its query.
      const name = view()
      const route = consoleRoutes.find((route) => route.id === name)
      return {
        type,
        timestamp,
        data: {
          href: 'https://console.invalid/' + (route?.id ?? 'unknown'),
          width: numeric(data.width),
          height: numeric(data.height),
        },
      }
    }
    case 2: {
      const { top, left } = data.initialOffset
      return {
        type,
        timestamp,
        data: {
          node: checkpoint(data.node),
          initialOffset: { top: numeric(top), left: numeric(left) },
        },
      }
    }
    case 3: {
      // Incremental snapshot
      const projected = change(data)
      return projected && { type, timestamp, data: projected }
    }
    default:
      return null
  }
}

export function replayOptions(
  view: () => string,
): ReplayInstrumentationOptions {
  return {
    samplingRate: 1,
    maskAllInputs: true,
    maskInputFn: () => mask,
    maskTextSelector: '*',
    maskTextFn: (text, element) =>
      element?.matches(
        'a.console-navigation__section,a.console-navigation__tab-link',
      )
        ? navigationLabel(text)
        : mask,
    blockSelector: blocked,
    ignoreSelector: blocked,
    collectFonts: false,
    inlineImages: false,
    inlineStylesheet: false,
    recordCrossOriginIframes: false,
    sanitizeMetaHref: true,
    beforeSend(event) {
      try {
        return project(event, view)
      } catch {
        // Discard malformed events without logging their contents.
        return null
      }
    },
  }
}
