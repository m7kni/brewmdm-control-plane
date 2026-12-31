import assert from 'node:assert/strict'
import test, { after, before } from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

let server
let createOperationsApiClient
let buildCampaignCreationRequest
let singleOperationDeviceLimit
let tooManyDevicesRefusal
let CampaignProgress
let ConsoleAPIError

before(async () => {
  server = await createServer({
    appType: 'custom',
    server: { middlewareMode: true },
  })
  const load = (name) =>
    server.ssrLoadModule(`/src/features/operations/${name}`)
  ;({ createOperationsApiClient } = await load('operations-api.ts'))
  ;({
    buildCampaignCreationRequest,
    singleOperationDeviceLimit,
    tooManyDevicesRefusal,
  } = await load('operation-presentation.ts'))
  ;({ CampaignProgress } = await load('CampaignDetailPage.tsx'))
  ;({ ConsoleAPIError } = await server.ssrLoadModule(
    '/src/lib/console-api-error.ts',
  ))
})

after(async () => {
  await server.close()
})

const campaignId = '33333333-3333-4333-8333-333333333333'
const batchId = '44444444-4444-4444-8444-444444444444'

function campaignResponse(devices, overrides = {}) {
  return {
    campaign: {
      schemaVersion: 1,
      campaignId,
      state: 'active',
      operation: {
        kind: 'homebrew-install',
        target: { kind: 'formula', identity: 'jq' },
      },
      currentStage: 1,
      stages: [],
      targets: Array.from({ length: devices }, (_, ordinal) => ({
        endpointId: `00000000-0000-4000-8000-${String(ordinal).padStart(12, '0')}`,
        ordinal,
        stageNumber: 1,
      })),
      children: [
        {
          stageNumber: 1,
          batchNumber: 1,
          operationId: batchId,
          state: 'active',
          targetCounts: {
            queued: devices - 2,
            offered: 0,
            acknowledged: 0,
            running: 0,
            succeeded: 2,
            failed: 0,
            cancelled: 0,
            expired: 0,
            targetAuthorityRevoked: 0,
          },
        },
      ],
      targetCounts: {
        pending: 0,
        queued: devices - 2,
        offered: 0,
        acknowledged: 0,
        running: 0,
        succeeded: 2,
        failed: 0,
        cancelled: 0,
        expired: 0,
        targetAuthorityRevoked: 0,
      },
      createdAt: 1,
      updatedAt: 2,
      ...overrides,
    },
  }
}

test('many devices are sent as one campaign with a single full stage', async () => {
  assert.equal(singleOperationDeviceLimit, 256)
  const targetEndpointIds = Array.from({ length: 5000 }, (_, index) =>
    String(index),
  )
  const request = buildCampaignCreationRequest({
    schemaVersion: 1,
    operation: {
      kind: 'homebrew-install',
      target: { kind: 'formula', identity: 'jq' },
    },
    targetEndpointIds,
  })
  assert.deepEqual(request.cumulativeStageBasisPoints, [10000])

  const sent = []
  const client = createOperationsApiClient({
    cookies: () => '__Host-brewmdm-csrf=fixture',
    fetch: async (path, init) => {
      sent.push([init.method, path, init.body])
      return Response.json(campaignResponse(5000), {
        status: path.endsWith('campaigns') ? 201 : 200,
      })
    },
  })
  const created = await client.createCampaign(request, 'campaign-key-0001')
  assert.equal(created.targetTotal, 5000)
  assert.deepEqual(
    created.children.map((child) => child.operationId),
    [batchId],
  )
  assert.deepEqual(created.children, campaignResponse(5000).campaign.children)
  await client.getCampaign(campaignId)
  await client.stopRemainingCampaignBatches(campaignId)
  await client.cancelCampaign(campaignId)
  assert.deepEqual(
    sent.map(([method, path]) => [method, path]),
    [
      ['POST', '/api/v1/operation-campaigns'],
      ['GET', `/api/v1/operation-campaigns/${campaignId}`],
      ['POST', `/api/v1/operation-campaigns/${campaignId}/stop-remaining`],
      ['POST', `/api/v1/operation-campaigns/${campaignId}/cancel`],
    ],
  )
  assert.equal(JSON.parse(sent[0][2]).targetEndpointIds.length, 5000)
})

test('the campaign page shows progress, eligible devices, cask mode, stopping state, and each batch', async () => {
  const client = createOperationsApiClient({
    cookies: () => '__Host-brewmdm-csrf=fixture',
    fetch: async () =>
      Response.json(
        campaignResponse(300, {
          state: 'stopping',
          operation: {
            kind: 'homebrew-upgrade',
            target: { kind: 'cask', identity: 'homebrew/cask/example' },
            caskUpgradePolicy: 'include-self-updating',
          },
        }),
      ),
  })
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(CampaignProgress, {
        campaign: await client.getCampaign(campaignId),
        canOpenDevices: true,
      }),
    ),
  )
  assert.match(markup, /on 300 devices/)
  assert.match(markup, /Cask upgrade mode: Include self-updating applications/)
  assert.match(markup, /State: Stopping remaining batches/)
  assert.match(markup, /Eligible devices \(300 devices\)/)
  assert.ok(
    markup.includes('href="/devices/00000000-0000-4000-8000-000000000000"'),
  )
  assert.match(markup, /2 succeeded/)
  assert.match(markup, /298 waiting/)
  assert.ok(
    markup.includes(`href="/activity/operations/${batchId}?campaignView=all"`),
  )
})

test('a refused large action says how many devices were meant', () => {
  assert.match(
    tooManyDevicesRefusal(ConsoleAPIError.fromHTTPStatus(400), 5000),
    /Nothing was started.*5,000 devices/,
  )
  assert.equal(
    tooManyDevicesRefusal(ConsoleAPIError.fromHTTPStatus(409), 5000),
    null,
  )
})

test('Activity opens the campaign list and each listed run links to its own detail', async () => {
  const { OperationsPage } = await server.ssrLoadModule(
    '/src/features/operations/OperationsPage.tsx',
  )
  const { CapabilityProvider } = await server.ssrLoadModule(
    '/src/auth/CapabilityContext.tsx',
  )
  const render = (path) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        { initialEntries: [path] },
        createElement(
          CapabilityProvider,
          {
            role: 'auditor',
            ownerAuthority: false,
            sessionIdentity: {},
            capabilities: ['operations.read'],
          },
          createElement(OperationsPage),
        ),
      ),
    )
  assert.match(render('/activity'), /href="\/activity\?list=campaigns"/)
  assert.match(render('/activity?list=campaigns'), /Loading campaigns/)
  const { campaign } = campaignResponse(3)
  const item = {
    campaignId,
    operation: campaign.operation,
    state: 'active',
    createdAt: campaign.createdAt,
    currentStage: 1,
    stageCount: 2,
  }
  const client = createOperationsApiClient({
    cookies: () => '__Host-brewmdm-csrf=fixture',
    fetch: async (path) => {
      assert.equal(path, '/api/v1/operation-campaigns?cursor=' + batchId)
      return Response.json({ items: [item], nextCursor: null })
    },
  })
  const { CampaignRows } = await server.ssrLoadModule(
    '/src/features/operations/CampaignsPage.tsx',
  )
  const { items } = await client.listCampaigns(batchId)
  const html = renderToStaticMarkup(
    createElement(MemoryRouter, null, createElement(CampaignRows, { items })),
  )
  assert.ok(html.includes('href="/activity/campaigns/' + campaignId + '"'))
  assert.match(html, /1 of 2/)
  item.currentStage = 3
  await assert.rejects(client.listCampaigns(batchId))
})

test('a malformed batch is never displayed as a healthy batch', async () => {
  for (const update of [
    { stageNumber: 0 },
    { batchNumber: -1 },
    { state: 'completed' },
    { targetCounts: { failed: 0 } },
  ]) {
    const answer = campaignResponse(3)
    Object.assign(answer.campaign.children[0], update)
    const client = createOperationsApiClient({
      cookies: () => '__Host-brewmdm-csrf=fixture',
      fetch: async () => Response.json(answer),
    })
    await assert.rejects(client.getCampaign(campaignId), ConsoleAPIError)
  }
})
