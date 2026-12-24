import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const { blockedEnrollmentRemedy, enrollmentClaimsHaveFilters } =
  await server.ssrLoadModule('/src/features/fleet/EnrollmentClaimQueue.tsx')

test.after(async () => {
  await server.close()
})

test('blocked enrollment names the retirement remedy', () => {
  assert.equal(
    blockedEnrollmentRemedy,
    'Retire the existing managed device with this name, then wait for this Mac to retry enrolment.',
  )
})

test('enrollment distinguishes a first claim from a filtered empty result', () => {
  assert.equal(
    enrollmentClaimsHaveFilters({ sort: 'createdAt', direction: 'desc' }),
    false,
  )
  assert.equal(
    enrollmentClaimsHaveFilters({
      placement: 'Lab',
      sort: 'createdAt',
      direction: 'desc',
    }),
    true,
  )
})
