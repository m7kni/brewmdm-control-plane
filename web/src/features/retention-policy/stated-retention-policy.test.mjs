import assert from 'node:assert/strict'
import test from 'node:test'
import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

const server = await createServer({
  server: { middlewareMode: true },
  appType: 'custom',
})
const { StatedRetentionPolicy, changedPolicyValues, formatRetentionDays } =
  await server.ssrLoadModule(
    '/src/features/retention-policy/StatedRetentionPolicy.tsx',
  )

test.after(async () => server.close())

test('stated retention renders every effective class, bounds, and audit floor', () => {
  const policy = {
    revision: 2,
    updatedAt: '2026-08-28T00:00:00Z',
    items: [
      {
        class: 'audit-events',
        displayName: 'Audit events',
        retentionDays: 730,
        minimumDays: 365,
        maximumDays: 36500,
        auditFloorDays: 365,
        unboundedAllowed: true,
      },
      {
        class: 'normalized-inventory-history',
        displayName: 'Normalized inventory history',
        retentionDays: null,
        minimumDays: 1,
        maximumDays: 36500,
        auditFloorDays: 0,
        unboundedAllowed: true,
      },
    ],
  }
  const html = renderToStaticMarkup(
    React.createElement(StatedRetentionPolicy, { policy, canMutate: false }),
  )
  assert.match(
    html,
    /role="region" aria-label="Retention periods by data class" tabindex="0"/u,
  )
  assert.match(html, /Audit events/)
  assert.match(html, /730 days/)
  assert.match(html, /365 days/)
  assert.match(html, /Normalized inventory history/)
  assert.match(html, /Unbounded/)
  assert.match(html, /<time[^>]*>[^<]+<\/time>/)
  assert.doesNotMatch(html, />2026-08-28T00:00:00Z</)
  assert.equal(formatRetentionDays(null), 'Unbounded')
})

test('shared duration picker presents human time while retaining exact numeric seconds', async () => {
  const { DurationPicker } = await server.ssrLoadModule(
    '/src/components/duration-picker.tsx',
  )
  const html = renderToStaticMarkup(
    React.createElement(DurationPicker, {
      id: 'duration-proof',
      label: 'Expiry',
      value: '3600',
      min: 1,
      max: 86400,
      onChange: () => {},
    }),
  )
  assert.match(html, /1 hour \(3600 seconds\)/)
  assert.match(html, /min="1"/)
  assert.match(html, /max="86400"/)
  assert.match(html, /value="3600"/)
})

test('maintenance cadence is human-readable in read-only mode and preserves absent editor bounds', () => {
  const props = {
    policy: null,
    runtimePolicy: {
      rawEvidenceRetentionDays: 7,
      historyRetentionDays: 30,
      maintenanceCadenceSeconds: 3600,
      maintenanceBatchSize: 100,
      revision: 1,
    },
    canMutate: false,
  }
  const readonlyHtml = renderToStaticMarkup(
    React.createElement(StatedRetentionPolicy, props),
  )
  assert.match(readonlyHtml, /Maintenance cadence/)
  assert.match(readonlyHtml, /1 hour \(3600 seconds\)/)
  const editableHtml = renderToStaticMarkup(
    React.createElement(StatedRetentionPolicy, {
      ...props,
      canMutateRuntime: true,
    }),
  )
  const cadenceInput = editableHtml.match(
    /<input[^>]*id="retention-maintenance-cadence"[^>]*>/,
  )?.[0]
  assert.ok(cadenceInput)
  assert.match(cadenceInput, /value="3600"/)
  assert.match(cadenceInput, /required/)
  assert.doesNotMatch(cadenceInput, /\b(?:min|max)="/)
})

test('stated retention submits only values that differ from the effective revision', () => {
  const policy = {
    revision: 2,
    updatedAt: '2026-08-28T00:00:00Z',
    items: [
      {
        class: 'audit-events',
        displayName: 'Audit events',
        retentionDays: 730,
        minimumDays: 365,
        maximumDays: 36500,
        auditFloorDays: 365,
        unboundedAllowed: true,
      },
      {
        class: 'normalized-inventory-history',
        displayName: 'Normalized inventory history',
        retentionDays: null,
        minimumDays: 1,
        maximumDays: 36500,
        auditFloorDays: 0,
        unboundedAllowed: true,
      },
    ],
  }
  assert.deepEqual(
    changedPolicyValues(policy, {
      'audit-events': 730,
      'normalized-inventory-history': 90,
    }),
    { 'normalized-inventory-history': 90 },
  )
})

test('one retention form contains both stated and runtime controls with one save action', () => {
  const policy = {
    revision: 2,
    updatedAt: '2026-08-28T00:00:00Z',
    items: [
      {
        class: 'audit-events',
        displayName: 'Audit events',
        retentionDays: 730,
        minimumDays: 365,
        maximumDays: 36500,
        auditFloorDays: 365,
        unboundedAllowed: true,
      },
    ],
  }
  const runtimePolicy = {
    rawEvidenceRetentionDays: 7,
    historyRetentionDays: 30,
    maintenanceCadenceSeconds: 60,
    maintenanceBatchSize: 100,
    revision: 1,
  }
  const html = renderToStaticMarkup(
    React.createElement(StatedRetentionPolicy, {
      policy,
      runtimePolicy,
      canMutate: true,
      canMutateRuntime: true,
    }),
  )
  assert.equal((html.match(/<form\b/g) ?? []).length, 1)
  assert.equal((html.match(/type="submit"/g) ?? []).length, 1)
  assert.match(html, /Raw evidence days/)
  assert.match(html, /<legend>Maintenance cadence<\/legend>/)
  assert.match(html, /Audit events retention days/)
  assert.match(
    html,
    /Configured deletion windows below control production pruning only/,
  )
  assert.match(
    html,
    /Legacy raw evidence and history windows do not control configured-policy deletion/,
  )
  assert.match(
    html,
    /stored batch size does not bound configured-policy deletion/,
  )
  assert.doesNotMatch(
    html,
    /These raw evidence and history windows drive current pruning/,
  )
  assert.match(html, /Raw evidence days<\/span><span>7<\/span>/)
  assert.match(html, /Maintenance batch size<\/span><span>100<\/span>/)
  assert.match(html, /id="retention-maintenance-cadence"[^>]*type="number"/)
  assert.equal((html.match(/type="number"/g) ?? []).length, 2)
})

test('contradictory configured and legacy windows expose the configured deletion cutoff, not legacy values', () => {
  const policy = {
    revision: 4,
    updatedAt: '2026-08-28T00:00:00Z',
    items: [
      {
        class: 'raw-inventory-evidence',
        displayName: 'Raw inventory evidence',
        retentionDays: 1,
        minimumDays: 1,
        maximumDays: 36500,
        auditFloorDays: 0,
        unboundedAllowed: true,
      },
    ],
  }
  const runtimePolicy = {
    rawEvidenceRetentionDays: 36500,
    historyRetentionDays: 36500,
    maintenanceCadenceSeconds: 60,
    maintenanceBatchSize: 1,
    revision: 2,
  }
  const html = renderToStaticMarkup(
    React.createElement(StatedRetentionPolicy, {
      policy,
      runtimePolicy,
      canMutate: true,
      canMutateRuntime: true,
    }),
  )
  assert.match(
    html,
    /Raw inventory evidence retention days[^>]*type="number"[^>]*value="1"/,
  )
  assert.match(html, /Raw evidence days<\/span><span>36500<\/span>/)
  assert.match(html, /Maintenance batch size<\/span><span>1<\/span>/)
  assert.match(
    html,
    /Configured deletion windows below control production pruning only/,
  )
  assert.doesNotMatch(html, /Raw evidence days<\/label>/)
  assert.doesNotMatch(html, /Maintenance batch size<\/label>/)
})

test('separately governed class selections cannot promise configured deletion protection', () => {
  const policy = {
    revision: 4,
    updatedAt: '2026-08-28T00:00:00Z',
    items: [
      {
        class: 'transient-auth-device-state',
        displayName: 'Transient authentication and device state',
        retentionDays: 30,
        minimumDays: 1,
        maximumDays: 30,
        auditFloorDays: 0,
        unboundedAllowed: false,
      },
      {
        class: 'command-analytics',
        displayName: 'Command analytics',
        retentionDays: 30,
        minimumDays: 1,
        maximumDays: 36500,
        auditFloorDays: 0,
        unboundedAllowed: true,
      },
    ],
  }
  const html = renderToStaticMarkup(
    React.createElement(StatedRetentionPolicy, { policy, canMutate: true }),
  )
  assert.doesNotMatch(
    html,
    /Transient authentication and device state retention days/,
  )
  assert.doesNotMatch(html, /Command analytics retention days/)
  assert.match(html, /separate fixed 1-day policy/)
  assert.match(html, /not consumed by configured-policy deletion/)
  assert.deepEqual(
    changedPolicyValues(policy, {
      'transient-auth-device-state': 1,
      'command-analytics': 1,
    }),
    {},
  )
})

test('runtime controls remain in the editor when stated policy is unavailable', () => {
  const runtimePolicy = {
    rawEvidenceRetentionDays: 7,
    historyRetentionDays: 30,
    maintenanceCadenceSeconds: 60,
    maintenanceBatchSize: 100,
    revision: 1,
  }
  const html = renderToStaticMarkup(
    React.createElement(StatedRetentionPolicy, {
      policy: null,
      runtimePolicy,
      canMutate: true,
      canMutateRuntime: true,
    }),
  )
  assert.equal((html.match(/<form\b/g) ?? []).length, 1)
  assert.match(html, /Raw evidence days/)
  assert.match(html, /Maintenance batch size/)
  assert.doesNotMatch(html, /Audit floor/)
})
