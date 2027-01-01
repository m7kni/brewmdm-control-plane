import assert from 'node:assert/strict'
import test from 'node:test'
import { replayOptions } from './console-replay.ts'

const sentinel = 'private-device-canary'
const url = 'https://example.invalid/devices/' + sentinel
// rrweb serialises the measured width of a blocked element in CSS pixels.
const measuredWidth = 12 + 'px'
const attributes = {
  id: sentinel,
  class: 'flex ' + sentinel,
  'aria-label': sentinel,
  'data-device': sentinel,
  style: 'background:url(' + url + ')',
  _cssText: sentinel,
  title: sentinel,
  href: url,
  src: url,
  srcset: url,
  value: sentinel,
  rr_dataURL: sentinel,
  rr_width: measuredWidth,
  rr_height: sentinel,
}
const text = { type: 3, id: 7, textContent: sentinel }
function element(id, tagName, childNodes = [], attrs = attributes) {
  return { type: 2, id, tagName, childNodes, attributes: attrs }
}

function decoded(type, data, view = 'fleet-device') {
  const { beforeSend } = replayOptions(() => view)
  const json = JSON.stringify(
    beforeSend({
      type,
      timestamp: 42,
      extra: sentinel,
      data: { ...data, extra: sentinel },
    }),
  )
  assert.ok(!json.includes(sentinel))
  const result = JSON.parse(json)
  if (result !== null) {
    assert.equal(result.timestamp, 42)
    assert.equal(result.type, type)
  }
  return result?.data ?? null
}

test('replay substitutes a manifest route for the entire URL and fails closed on unrecognised views', () => {
  const meta = { href: url, width: 1280, height: 720 }
  assert.deepEqual(decoded(4, meta), {
    width: 1280,
    height: 720,
    href: 'https://console.invalid/fleet-device',
  })
  assert.equal(
    decoded(4, meta, sentinel).href,
    'https://console.invalid/unknown',
  )
})

test('replay keeps structure, blocked dimensions and fixed section labels without copying page content', () => {
  const blocked = [
    'form',
    'code',
    'script',
    'style',
    'img',
    'iframe',
    'svg',
    'input',
    sentinel,
  ].map((tag, i) => element(i + 10, tag, [text]))
  const nav = element(
    3,
    'a',
    [
      { ...text, id: 4, textContent: 'Devices' },
      { ...text, id: 5 },
    ],
    { ...attributes, class: 'console-navigation__section' },
  )
  const node = {
    type: 0,
    id: 1,
    childNodes: [
      element(2, 'main', [nav, element(6, 'td', [text]), ...blocked]),
    ],
  }
  const result = decoded(2, {
    node,
    initialOffset: { left: 0, top: 25, extra: sentinel },
  })
  assert.deepEqual(result.initialOffset, { left: 0, top: 25 })
  const [main] = result.node.childNodes
  assert.equal(main.tagName, 'main')
  assert.deepEqual(main.attributes, { class: 'flex', rr_width: measuredWidth })
  const [link, cell, ...placeholders] = main.childNodes
  assert.deepEqual(
    link.childNodes.map((n) => n.textContent),
    ['Devices', '••••'],
  )
  assert.equal(cell.childNodes[0].textContent, '••••')
  assert.equal(placeholders.length, blocked.length)
  for (const placeholder of placeholders) {
    assert.equal(placeholder.tagName, 'div')
    assert.deepEqual(placeholder.childNodes, [])
  }
})

test('incremental replay rebuilds every change including added subtrees and attribute updates', () => {
  const result = decoded(3, {
    source: 0,
    adds: [
      {
        parentId: 1,
        nextId: 2,
        node: element(6, 'button', [text]),
        extra: sentinel,
      },
    ],
    texts: [{ id: 3, value: sentinel }],
    attributes: [
      { id: 4, attributes: { ...attributes, style: { background: sentinel } } },
    ],
    removes: [{ parentId: 1, id: 5, extra: sentinel }],
  })
  assert.deepEqual(result.texts, [{ id: 3, value: '••••' }])
  assert.deepEqual(result.attributes, [
    { id: 4, attributes: { class: 'flex', rr_width: measuredWidth } },
  ])
  assert.deepEqual(result.removes, [{ parentId: 1, id: 5 }])
  assert.equal(result.adds[0].node.tagName, 'button')
  assert.equal(result.adds[0].node.childNodes[0].id, 7)
  assert.equal(result.adds[0].nextId, 2)
})

test('clicks, movement, scroll and resize retain numeric coordinates only', () => {
  const point = { id: 3, x: 4, y: 5 }
  assert.deepEqual(
    decoded(3, {
      source: 1,
      positions: [{ ...point, timeOffset: -2, extra: sentinel }],
    }),
    { source: 1, positions: [{ ...point, timeOffset: -2 }] },
  )
  for (const event of [
    { source: 2, type: 2, ...point },
    { source: 2, type: 5, id: 3 },
    { source: 3, ...point },
    { source: 4, width: 1000, height: 800 },
  ])
    assert.deepEqual(decoded(3, event), event)
})

test('replay rejects input, media, stylesheet, selection, iframe, custom, malformed and unknown data', () => {
  for (const source of [5, 7, 8, 9, 10, 11, 13, 14, 15, 16, 99])
    assert.equal(decoded(3, { source, text: sentinel }), null)
  for (const type of [5, 6, 7, 99])
    assert.equal(decoded(type, { payload: sentinel }), null)
  assert.equal(
    decoded(3, {
      source: 0,
      isAttachIframe: true,
      adds: [],
      texts: [],
      attributes: [],
      removes: [],
    }),
    null,
  )
  assert.equal(decoded(3, { source: 3, id: 4, x: sentinel, y: 0 }), null)
})

test('checkpoints use one fixed local stylesheet and only manifest tab names survive masking', () => {
  const link = element(8, 'a', [{ ...text, textContent: 'All devices' }], {
    ...attributes,
    class: 'console-navigation__tab-link ' + sentinel,
  })
  const node = {
    type: 0,
    id: 1,
    childNodes: [
      element(
        2,
        'html',
        [
          element(3, 'head', [element(4, 'style', [{ ...text, id: 5 }])]),
          element(6, 'body', [
            link,
            element(9, 'td', [{ ...text, id: 10, textContent: 'All devices' }]),
            element(11, 'div', [element(12, 'h2', [{ ...text, id: 13 }])], {
              ...attributes,
              role: 'dialog',
            }),
          ]),
        ],
        {
          ...attributes,
          class: 'dark ' + sentinel,
          'data-density': 'comfortable',
        },
      ),
    ],
  }
  const { node: root } = decoded(2, {
    node,
    initialOffset: { top: 0, left: 0 },
  })
  const [html] = root.childNodes
  assert.equal(html.attributes.class, 'dark')
  assert.equal(html.attributes['data-replay-density'], 'comfortable')
  assert.equal(html.attributes.style, undefined)
  const [head, body] = html.childNodes
  assert.equal(head.childNodes.length, 1)
  const [sheet] = head.childNodes
  assert.equal(sheet.tagName, 'style')
  const [css] = sheet.childNodes
  assert.doesNotMatch(css.textContent, /url\s*\(|@import|@font-face/i)
  for (const selector of ['aside', 'main', 'td', '.replay-dialog', '@media'])
    assert.ok(css.textContent.includes(selector))
  const [tab, cell, modal] = body.childNodes
  assert.equal(tab.childNodes[0].textContent, 'All devices')
  assert.equal(cell.childNodes[0].textContent, '••••')
  assert.equal(modal.attributes.class, 'replay-dialog')
  assert.notEqual(sheet.id, css.id)
  for (const id of [sheet.id, css.id]) {
    assert.equal(
      decoded(3, {
        source: 0,
        texts: [{ id, value: sentinel }],
        adds: [],
        attributes: [],
        removes: [],
      }),
      null,
    )
  }
})

test('live layout changes keep only fixed density, open state and approved tab classes', () => {
  const result = decoded(3, {
    source: 0,
    adds: [],
    removes: [],
    texts: [],
    attributes: [
      {
        id: 2,
        attributes: {
          'data-density': 'compact',
          style: 'background:url(' + url + ')',
        },
      },
      { id: 5, attributes: { open: sentinel } },
      {
        id: 8,
        attributes: {
          class: 'console-navigation__tab-link--active ' + sentinel,
        },
      },
    ],
  })
  assert.deepEqual(result.attributes, [
    { id: 2, attributes: { 'data-replay-density': 'compact' } },
    { id: 5, attributes: { open: '' } },
    { id: 8, attributes: { class: 'console-navigation__tab-link--active' } },
  ])
})
