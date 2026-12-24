import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())
const { readEnrolmentLinkVisit, rememberEnrolmentLink } =
  await server.ssrLoadModule('/src/features/enrol/enrolment-link.ts')
const { EnrolmentLinkPage } = await server.ssrLoadModule(
  '/src/features/enrol/EnrolmentLinkPage.tsx',
)
const token = 'A'.repeat(43)
const href = (hash, search = '') => ({ hash, search })

function tabStorage() {
  const entries = new Map()
  return {
    getItem: (key) => entries.get(key) ?? null,
    setItem: (key, value) => entries.set(key, value),
    removeItem: (key) => entries.delete(key),
  }
}

const render = (visit) =>
  renderToStaticMarkup(createElement(EnrolmentLinkPage, { visit }))

test('the browser hands the share bearer to a native Safari form only on submit', () => {
  const visit = readEnrolmentLinkVisit(href(`#link=${token}`))
  const page = render(visit)
  const form = page.match(/<form\b[^>]*>[\s\S]*?<\/form>/u)?.[0]
  assert.ok(form, 'the native download form is present')
  const openingTag = form.slice(0, form.indexOf('>') + 1)
  assert.match(openingTag, /\bmethod="post"/u)
  assert.match(
    openingTag,
    /\baction="\/api\/v1\/user-enrolment\/link-profile"/u,
  )
  assert.match(
    form,
    new RegExp(`<input[^>]*type="hidden"[^>]*value="${token}"`),
  )
  assert.doesNotMatch(page, new RegExp(`(?:href|action)="[^"]*${token}`))
  assert.equal(readEnrolmentLinkVisit(href('', `?link=${token}`)), null)
  assert.equal(readEnrolmentLinkVisit(href('', `?token=${token}`)), null)
})

test('only the matching form or sign-in return can resume the invitation in its tab', () => {
  const storage = tabStorage()
  rememberEnrolmentLink(storage, token, 'download')
  assert.equal(
    readEnrolmentLinkVisit(href('', '?result=signed-in'), storage),
    null,
  )
  const visit = readEnrolmentLinkVisit(href('', '?invitation=sign-in'), storage)
  assert.deepEqual(visit, { token, outcome: 'sign-in' })
  const page = render(visit)
  assert.match(page, /href="\/api\/v1\/user-enrolment\/sign-in"/)
  assert.doesNotMatch(page, new RegExp(token))
  rememberEnrolmentLink(storage, token, 'sign-in')
  assert.deepEqual(
    readEnrolmentLinkVisit(href('', '?result=signed-in'), storage),
    { token, outcome: 'ready' },
  )
  assert.equal(
    readEnrolmentLinkVisit(href('', '?result=signed-in'), tabStorage()),
    null,
  )
  const closed = readEnrolmentLinkVisit(href('', '?invitation=closed'), storage)
  assert.doesNotMatch(render(closed), /<form/)
  rememberEnrolmentLink(storage, null)
  assert.equal(
    readEnrolmentLinkVisit(href('', '?result=signed-in'), storage),
    null,
  )
})
