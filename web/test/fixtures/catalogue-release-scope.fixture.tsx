import { useState } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router'
import { OwnerApiError } from '../../src/admin-api'
import { CapabilityProvider } from '../../src/auth/CapabilityContext'
import { PackageCataloguePage } from '../../src/features/mdm-package-catalogue/PackageCataloguePage'
import {
  createPackageCatalogueAPI,
  type Catalogue,
  type CatalogueItem,
  type CuratedTitle,
  type PackageCatalogueAPI,
  type ReleaseCheck,
} from '../../src/features/mdm-package-catalogue/package-catalogue-api'

const checkedAt = '2026-01-02T03:04:05Z'
const items = ['First fixture item', 'Second fixture item'].map(
  (displayName, index): CatalogueItem => ({
    id: `00000000-0000-4000-8000-00000000000${index + 1}`,
    displayName,
    installerIdentifier: `test.fixture.pkg${index}`,
    targetBundleIdentifier: `test.fixture.app${index}`,
    targetVersionField: 'CFBundleShortVersionString',
    publisherTeamId: 'EXAMPLE001',
    activeRevision: null,
    createdAt: checkedAt,
    retiredAt: null,
    deliveryRoute: 'command',
    patcherLabel: null,
  }),
)
const curatedTitles = items.map((item, index): CuratedTitle => ({
  ...item,
  id: `fixture-title-${index}`,
  platform: 'macOS',
  eligibilitySource: 'verified-installer',
  releaseSource: {
    discoveryUrl: 'https://metadata.example.test/fixture.json',
    installerUrl: 'https://metadata.example.test/fixture.pkg',
    token: 'fixture-title',
    channel: 'stable',
    architectures: ['arm64'],
    updateOwner: 'vendor',
  },
}))
const catalogue: Catalogue = {
  admission: {
    state: 'available',
    publisherTeams: ['EXAMPLE001'],
    maxPackageBytes: 1024,
  },
  items,
  curatedTitles,
  truncated: false,
}
const unavailable = async (): Promise<never> => {
  throw new Error('No transport in the release scope fixture')
}
const parameters = new URLSearchParams(window.location.search)
const stagingStatus = Number(parameters.get('staging') ?? '403')
const refreshTarget = parameters.get('refresh')
const cataloguePath = '/api/v1/mdm/package-catalogue/items'
const stagingPath = `${cataloguePath}/${items[0].id}/revisions`
const intakeDigest = 'a'.repeat(64)
const vendorURL = 'https://metadata.example.test/vendor.pkg'
let nextRefresh: (() => Promise<void>) | null = null
function refresh(target: 'catalogue' | 'item') {
  if (target !== refreshTarget || nextRefresh === null) return
  const wait = nextRefresh
  nextRefresh = null
  return wait()
}
let pending: ReturnType<typeof Promise.withResolvers<ReleaseCheck>> | null =
  null
let resultNumber = 0
const api: PackageCatalogueAPI = {
  ...createPackageCatalogueAPI({
    read: async (path) => {
      if (
        items.some(
          (item) => path === `${cataloguePath}/${item.id}/curated-policy`,
        )
      )
        return { policy: 'manual', curatedTitleId: null, policyChangeId: null }
      return unavailable()
    },
    readBlob: unavailable,
    multipart: async (path, body) => {
      const file = body.get('package')
      const metadata = body.get('metadata')
      if (
        path !== `${cataloguePath}/from-package` ||
        !(file instanceof File) ||
        (await file.text()) !== 'synthetic package' ||
        typeof metadata !== 'string'
      )
        throw new Error('Unexpected intake request')
      const choice = JSON.parse(metadata)
      if (
        choice.packageSha256 !== intakeDigest ||
        choice.targetBundleIdentifier !== 'test.fixture.second-bundle' ||
        choice.targetVersionField !== 'CFBundleVersion'
      )
        throw new Error('The inventory choice or package digest was lost')
      const created: CatalogueItem = {
        ...items[0],
        id: '00000000-0000-4000-8000-000000000003',
        installerIdentifier: 'test.fixture.intake',
        displayName: choice.displayName,
        targetBundleIdentifier: choice.targetBundleIdentifier,
        targetVersionField: choice.targetVersionField,
      }
      items.push(created)
      return created
    },
    submit: async (path, body, statuses) => {
      if (path === cataloguePath) throw new OwnerApiError(409)
      if (path === `${cataloguePath}/${items[0].id}/rename`) {
        if (
          !statuses.includes(200) ||
          JSON.stringify(body) !==
            JSON.stringify({ displayName: 'Renamed fixture item' })
        )
          throw new Error('Expected a display-name-only rename request')
        items[0] = { ...items[0], displayName: 'Renamed fixture item' }
        return items[0]
      }
      const reviewed =
        JSON.stringify(body) ===
        JSON.stringify({ curatedTitleId: curatedTitles[0].id })
      const vendor =
        JSON.stringify(body) === JSON.stringify({ sourceUrl: vendorURL })
      if (path !== stagingPath || !(reviewed || vendor))
        throw new Error('Unexpected fixture staging request')
      if (stagingStatus === 422 && statuses.includes(stagingStatus))
        return reviewed
          ? { error: 'source-unavailable' }
          : { error: 'package-refused', reason: 'format' }
      throw new OwnerApiError(stagingStatus)
    },
    upload: async (path, body, statuses) => {
      if (path === `${cataloguePath}/inspection`) {
        if ((await body.text()) !== 'synthetic package')
          return { error: 'package-refused', reason: 'target' }
        return {
          installerIdentifier: 'test.fixture.intake',
          publisherTeamId: 'EXAMPLE001',
          packageSha256: intakeDigest,
          bundles: [
            {
              bundleIdentifier: 'test.fixture.inventory',
              shortVersion: '1.2.3',
              buildVersion: '123',
            },
            {
              bundleIdentifier: 'test.fixture.second-bundle',
              shortVersion: '2.3.4',
              buildVersion: '234',
            },
          ],
        }
      }
      if (path !== stagingPath || (await body.text()) !== 'synthetic package')
        throw new Error('Unexpected fixture binary upload')
      if (stagingStatus === 422 && statuses.includes(stagingStatus))
        return { error: 'package-refused', reason: 'format' }
      throw new OwnerApiError(stagingStatus)
    },
  }),
  async read() {
    await refresh('catalogue')
    return catalogue
  },
  async readItem(id) {
    await refresh('item')
    const item = items.find((entry) => entry.id === id)
    if (item === undefined) throw new Error('Unknown fixture item')
    return {
      item,
      revisions: [],
      promotions: [],
      nextRevisionsBefore: null,
      promotionsTruncated: false,
    }
  },
  readAssignments: async () => ({ items: [], truncated: false }),
  readStatus: async (itemId) => ({
    itemId,
    delivery: 'unavailable',
    targets: [],
    nextAfter: null,
  }),
  checkCuratedRelease() {
    pending = Promise.withResolvers<ReleaseCheck>()
    return pending.promise
  },
}

function Fixture() {
  const [sessionIdentity, setSession] = useState({})
  const [canCheck, setCanCheck] = useState(true)
  const [released, setReleased] = useState(0)
  const [refreshState, setRefreshState] = useState('idle')
  const [refusal] = useState(() => Promise.withResolvers<void>())
  const armRefresh = () => {
    nextRefresh = () => {
      setRefreshState('waiting')
      return refusal.promise
    }
    setRefreshState('armed')
  }
  const refuseRefresh = async () => {
    refusal.reject(new OwnerApiError(403))
    await refusal.promise.catch(() => undefined)
    setRefreshState('refused')
  }
  const release = async () => {
    if (pending === null) throw new Error('No pending fixture response')
    const response = pending
    pending = null
    const number = ++resultNumber
    response.resolve({
      status: 'observed',
      version: `${number}.23.45`,
      checkedAt,
      reason: null,
    })
    // The production await was attached first, so its continuation has run
    // by the time this marker is rendered.
    await response.promise
    setReleased(number)
  }
  return (
    <CapabilityProvider
      role="owner"
      ownerAuthority={true}
      sessionIdentity={sessionIdentity}
      capabilities={
        canCheck
          ? ['fleet.read', 'operations.create', 'software.manage']
          : ['fleet.read']
      }
    >
      <button type="button" onClick={() => setCanCheck(!canCheck)}>
        {canCheck ? 'Withdraw check capability' : 'Restore check capability'}
      </button>
      <button type="button" onClick={() => setSession({})}>
        Replace fixture session
      </button>
      <button type="button" onClick={() => void release()}>
        Release fixture response
      </button>
      <p>Fixture responses released: {released}</p>
      <button
        type="button"
        disabled={refreshState !== 'idle'}
        onClick={armRefresh}
      >
        Delay next fixture refresh
      </button>
      <button
        type="button"
        disabled={refreshState !== 'waiting'}
        onClick={() => void refuseRefresh()}
      >
        Refuse fixture refresh
      </button>
      <p>Fixture refresh: {refreshState}</p>
      <PackageCataloguePage api={api} />
    </CapabilityProvider>
  )
}

createRoot(document.getElementById('root')!).render(
  <MemoryRouter initialEntries={[`/?item=${items[0].id}`]}>
    <Fixture />
  </MemoryRouter>,
)
