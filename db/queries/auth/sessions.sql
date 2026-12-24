-- name: InsertSession :one
INSERT INTO sessions (
    user_id, scope, token_digest, csrf_digest, fresh_at, created_at,
    last_seen_at, idle_expires_at, absolute_expires_at
) VALUES (
    sqlc.arg(user_id), sqlc.arg(scope), sqlc.arg(token_digest), sqlc.arg(csrf_digest),
    sqlc.arg(fresh_at), sqlc.arg(created_at), sqlc.arg(last_seen_at),
    sqlc.arg(idle_expires_at), sqlc.arg(absolute_expires_at)
)
RETURNING id;

-- name: TouchSession :execrows
-- The absolute expiry only ever lowers: a shorter lifetime set in Settings lands on
-- the row at the next request, a longer one never extends an issued session.
UPDATE sessions
SET last_seen_at = sqlc.arg(last_seen_at),
    absolute_expires_at = LEAST(absolute_expires_at, sqlc.arg(absolute_expires_at)),
    idle_expires_at = LEAST(absolute_expires_at, sqlc.arg(absolute_expires_at), sqlc.arg(idle_expires_at))
WHERE id = sqlc.arg(id);

-- name: EndGeneralSession :execrows
-- Records the bounds under which a general session ended by the lifetimes in
-- force; it only ever lowers them, so an ended session stays ended.
UPDATE sessions
SET idle_expires_at = sqlc.arg(idle_expires_at),
    absolute_expires_at = sqlc.arg(absolute_expires_at)
WHERE id = sqlc.arg(id)
  AND scope = 'general'
  AND revoked_at IS NULL
  AND idle_expires_at >= sqlc.arg(idle_expires_at)
  AND absolute_expires_at >= sqlc.arg(absolute_expires_at);

-- name: GetSessionForAuthorization :one
SELECT session.id, session.user_id, session.scope, session.fresh_at, session.idle_expires_at, session.absolute_expires_at,
       session.created_at, session.last_seen_at
FROM sessions AS session
JOIN users AS user_record ON user_record.id = session.user_id
WHERE session.token_digest = sqlc.arg(token_digest)
  AND session.csrf_digest = sqlc.arg(csrf_digest)
  AND session.scope = sqlc.arg(scope)
  AND session.revoked_at IS NULL
  AND session.idle_expires_at > sqlc.arg(now)
  AND session.absolute_expires_at > sqlc.arg(now)
  AND user_record.state = 'active'
FOR UPDATE OF session;
