-- name: GetBrowserSession :one
SELECT session.id,
       session.user_id,
       session.scope,
       session.fresh_at,
       session.idle_expires_at,
       session.absolute_expires_at,
       session.created_at,
       session.last_seen_at,
       assignment.role
FROM sessions AS session
JOIN users AS user_record ON user_record.id = session.user_id
LEFT JOIN access_assignments assignment ON assignment.user_id = user_record.id
WHERE session.token_digest = sqlc.arg(token_digest)
  AND session.csrf_digest = sqlc.arg(csrf_digest)
  AND session.scope = 'general'
  AND session.revoked_at IS NULL
  AND session.idle_expires_at > sqlc.arg(now)
  AND session.absolute_expires_at > sqlc.arg(now)
  AND user_record.state = 'active'
  AND user_record.removed_at IS NULL
  AND assignment.role IS NOT NULL;

-- name: GetEndedBrowserSession :one
-- The expiry of a general session the browser still presents exact
-- credentials for, but which has ended by its own idle or absolute expiry. A
-- revoked session, or one whose user is no longer active, has no row.
SELECT session.idle_expires_at, session.absolute_expires_at
FROM sessions AS session
JOIN users AS user_record ON user_record.id = session.user_id
WHERE session.token_digest = sqlc.arg(token_digest)
  AND session.csrf_digest = sqlc.arg(csrf_digest)
  AND session.scope = 'general'
  AND session.revoked_at IS NULL
  AND (session.idle_expires_at <= sqlc.arg(now) OR session.absolute_expires_at <= sqlc.arg(now))
  AND user_record.state = 'active'
  AND user_record.removed_at IS NULL
  AND EXISTS (SELECT FROM access_assignments WHERE user_id = user_record.id);

-- name: RefreshBrowserSession :one
WITH refreshed AS (
UPDATE sessions AS session
SET last_seen_at = sqlc.arg(now)::timestamptz,
    absolute_expires_at = LEAST(session.absolute_expires_at, sqlc.arg(absolute_expires_at)::timestamptz),
    idle_expires_at = LEAST(session.absolute_expires_at, sqlc.arg(absolute_expires_at)::timestamptz, sqlc.arg(idle_expires_at)::timestamptz)
FROM users AS user_record
WHERE session.user_id = user_record.id
  AND session.token_digest = sqlc.arg(token_digest)
  AND session.csrf_digest = sqlc.arg(csrf_digest)
  AND session.scope = 'general'
  AND session.revoked_at IS NULL
  AND session.idle_expires_at > sqlc.arg(now)
  AND session.absolute_expires_at > sqlc.arg(now)
  AND user_record.state = 'active'
  AND user_record.removed_at IS NULL
  AND EXISTS (SELECT FROM access_assignments WHERE user_id = user_record.id)
RETURNING session.id, session.user_id, session.scope, session.fresh_at,
          session.idle_expires_at, session.absolute_expires_at
)
SELECT refreshed.*, assignment.role
FROM refreshed LEFT JOIN access_assignments assignment ON assignment.user_id = refreshed.user_id
WHERE assignment.role IS NOT NULL;

-- name: RevokeBrowserSession :exec
UPDATE sessions
SET revoked_at = sqlc.arg(revoked_at)
WHERE token_digest = sqlc.arg(token_digest)
  AND csrf_digest = sqlc.arg(csrf_digest)
  AND scope = 'general'
  AND revoked_at IS NULL;

-- name: GetAccessReadRoleForBrowserSession :one
SELECT assignment.role
FROM sessions AS session
JOIN users AS user_record ON user_record.id = session.user_id
LEFT JOIN access_assignments assignment ON assignment.user_id = user_record.id
WHERE session.id = sqlc.arg(session_id)
  AND session.user_id = sqlc.arg(user_id)
  AND session.scope = 'general'
  AND session.revoked_at IS NULL
  AND session.idle_expires_at > clock_timestamp()
  AND session.absolute_expires_at > clock_timestamp()
  AND user_record.state = 'active'
  AND user_record.removed_at IS NULL
  AND assignment.role IS NOT NULL;

-- name: ListAccessUsers :many
SELECT users.id, assignment.role, state, created_at, disabled_at
FROM users LEFT JOIN access_assignments assignment ON assignment.user_id = users.id
ORDER BY created_at DESC, users.id DESC
LIMIT sqlc.arg(page_size)::bigint;

-- name: ListAccessUsersBefore :many
SELECT users.id, assignment.role, state, created_at, disabled_at
FROM users LEFT JOIN access_assignments assignment ON assignment.user_id = users.id
WHERE (created_at, users.id) < (sqlc.arg(before_created_at), sqlc.arg(before_user_id)::uuid)
ORDER BY created_at DESC, users.id DESC
LIMIT sqlc.arg(page_size)::bigint;

-- name: ListAccessUsersForConsole :many
SELECT users.id, assignment.role, state, created_at, disabled_at
FROM users LEFT JOIN access_assignments assignment ON assignment.user_id = users.id
WHERE (sqlc.narg(role)::text IS NULL OR role = sqlc.narg(role)::text)
  AND (sqlc.narg(state)::text IS NULL OR state = sqlc.narg(state)::text)
  AND (sqlc.narg(search)::text IS NULL OR users.id::text ILIKE '%' || sqlc.narg(search)::text || '%' ESCAPE '\'
       OR role ILIKE '%' || sqlc.narg(search)::text || '%' ESCAPE '\'
       OR state ILIKE '%' || sqlc.narg(search)::text || '%' ESCAPE '\')
  AND (
      sqlc.narg(after_id)::uuid IS NULL
      OR (sqlc.arg(sort_key)::text = 'createdAt' AND sqlc.arg(sort_direction)::text = 'asc'
          AND (created_at, users.id) > (sqlc.arg(after_created_at), sqlc.narg(after_id)::uuid))
      OR (sqlc.arg(sort_key)::text = 'createdAt' AND sqlc.arg(sort_direction)::text = 'desc'
          AND (created_at, users.id) < (sqlc.arg(after_created_at), sqlc.narg(after_id)::uuid))
      OR (sqlc.arg(sort_key)::text = 'role' AND sqlc.arg(sort_direction)::text = 'asc'
          AND (COALESCE(role, ''), users.id) > (sqlc.arg(after_role)::text, sqlc.narg(after_id)::uuid))
      OR (sqlc.arg(sort_key)::text = 'role' AND sqlc.arg(sort_direction)::text = 'desc'
          AND (COALESCE(role, ''), users.id) < (sqlc.arg(after_role)::text, sqlc.narg(after_id)::uuid))
      OR (sqlc.arg(sort_key)::text = 'state' AND sqlc.arg(sort_direction)::text = 'asc'
          AND (state, users.id) > (sqlc.arg(after_state)::text, sqlc.narg(after_id)::uuid))
      OR (sqlc.arg(sort_key)::text = 'state' AND sqlc.arg(sort_direction)::text = 'desc'
          AND (state, users.id) < (sqlc.arg(after_state)::text, sqlc.narg(after_id)::uuid))
  )
ORDER BY
  CASE WHEN sqlc.arg(sort_key)::text = 'createdAt' AND sqlc.arg(sort_direction)::text = 'asc' THEN created_at END ASC,
  CASE WHEN sqlc.arg(sort_key)::text = 'createdAt' AND sqlc.arg(sort_direction)::text = 'desc' THEN created_at END DESC,
  CASE WHEN sqlc.arg(sort_key)::text = 'role' AND sqlc.arg(sort_direction)::text = 'asc' THEN COALESCE(role, '') END ASC,
  CASE WHEN sqlc.arg(sort_key)::text = 'role' AND sqlc.arg(sort_direction)::text = 'desc' THEN COALESCE(role, '') END DESC,
  CASE WHEN sqlc.arg(sort_key)::text = 'state' AND sqlc.arg(sort_direction)::text = 'asc' THEN state END ASC,
  CASE WHEN sqlc.arg(sort_key)::text = 'state' AND sqlc.arg(sort_direction)::text = 'desc' THEN state END DESC,
  CASE WHEN sqlc.arg(sort_direction)::text = 'asc' THEN users.id END ASC,
  CASE WHEN sqlc.arg(sort_direction)::text = 'desc' THEN users.id END DESC
LIMIT sqlc.arg(page_size)::bigint;
