package auth

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// LockMode selects the authority lock strength. Enrollment uses shared locks;
// ordinary mutations use update locks; read-only snapshots take none.
type LockMode uint8

const (
	LockNone LockMode = iota
	LockUpdate
	LockShare
)

// roleFromText reads a nullable users.role. A user with no console role reads
// as the empty role, which is never valid and never an Owner, so every caller
// that checks the role fails closed on it.
func roleFromText(role pgtype.Text) authz.Role {
	if !role.Valid {
		return ""
	}
	return authz.Role(role.String)
}

// ResolveSessionPrincipal resolves a live general session and active user in
// the caller's transaction. Locked reads retain the helpers' session/user row
// locks and check expiry with the database clock after all waits. A lock-free read uses
// one statement so the authority facts share the caller's snapshot.
//
// The session is also held to the general-session lifetimes in force (#1567),
// read through tx after any lock and before the clock: a session the settings
// have ended is unavailable here whatever its stored expiry, and lifetimes that
// cannot be read are an error.
//
// A custom role adds one locked read and one later read (lockCustomRole): the
// lock order is user, session, custom role. A lock-free custom read repeats the
// whole authority read as one statement that also reads the role and its
// capabilities, so no fact comes from a second snapshot.
//
// It also requires the session's live OIDC provenance, so no other session
// resolves a principal. It does not manufacture freshness or Owner status.
func ResolveSessionPrincipal(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time, mode LockMode) (Principal, error) {
	if tx == nil || userID == uuid.Nil || sessionID == uuid.Nil || now.IsZero() {
		return Principal{}, ErrSessionUnavailable
	}
	lock, ok := principalLockClause(mode)
	if !ok {
		return Principal{}, ErrSessionUnavailable
	}
	if mode != LockNone {
		if err := lockPrincipalUser(ctx, tx, userID, mode); err != nil {
			return Principal{}, err
		}
	}
	var role authz.Role
	var limited bool
	var expiry GeneralSessionExpiry
	err := tx.QueryRow(ctx, `SELECT user_record.role,
  EXISTS (SELECT 1 FROM user_device_group_scopes AS scope WHERE scope.user_id = user_record.id),
  session.idle_expires_at, session.absolute_expires_at, session.created_at, session.last_seen_at
FROM sessions AS session
JOIN users AS user_record ON user_record.id = session.user_id
WHERE session.id=$1 AND session.user_id=$2 AND session.scope='general'
  AND session.revoked_at IS NULL AND user_record.state='active' AND user_record.role IS NOT NULL`+lock, sessionID, userID).Scan(&role, &limited, &expiry.Idle, &expiry.Absolute, &expiry.CreatedAt, &expiry.LastSeenAt)
	var custom customRole
	if err == nil && role == authz.Custom {
		if mode == LockNone {
			custom, limited, expiry, err = readCustomSessionSnapshot(ctx, tx, userID, sessionID)
		} else {
			custom, err = lockCustomRole(ctx, tx, userID)
		}
	}
	if err == nil {
		expiry, err = BoundGeneralSessionExpiry(ctx, tx, expiry)
	}
	if err == nil && mode != LockNone {
		var observedAt time.Time
		err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&observedAt)
		if observedAt.After(now) {
			now = observedAt
		}
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return Principal{}, ErrSessionUnavailable
	}
	if err != nil {
		return Principal{}, err
	}
	if !principalExpiryAfter(expiry.Idle, now) || !principalExpiryAfter(expiry.Absolute, now) {
		return Principal{}, ErrSessionUnavailable
	}
	principal, err := resolvedPrincipal(userID, role, custom, limited)
	if err == nil {
		principal.oidc, err = readOIDCProvenance(ctx, tx, userID, sessionID)
		if err != nil {
			return Principal{}, err
		}
	}
	principal.observedAt = now.UTC()
	return principal, err
}

// principalExpiryAfter preserves PostgreSQL's strict expiry comparison,
// including schema-valid infinity values, after the authority lock waits.
func principalExpiryAfter(expiry pgtype.Timestamptz, now time.Time) bool {
	if !expiry.Valid {
		return false
	}
	switch expiry.InfinityModifier {
	case pgtype.Infinity:
		return true
	case pgtype.Finite:
		return expiry.Time.After(now)
	default:
		return false // Negative infinity (or an unknown modifier) never lives.
	}
}

// lockPrincipalUser takes the user before any session lock. Lifecycle writes
// disable the user and then revoke its sessions; a joined FOR UPDATE alone
// does not guarantee this order (Postgres can lock the session first).
func lockPrincipalUser(ctx context.Context, tx pgx.Tx, userID uuid.UUID, mode LockMode) error {
	lock := " FOR UPDATE"
	if mode == LockShare {
		lock = " FOR SHARE"
	}
	var id uuid.UUID
	err := tx.QueryRow(ctx, `SELECT id FROM users WHERE id=$1`+lock, userID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrSessionUnavailable
	}
	return err
}

func principalLockClause(mode LockMode) (string, bool) {
	switch mode {
	case LockNone:
		return "", true
	case LockUpdate:
		return " FOR UPDATE OF session, user_record", true
	case LockShare:
		return " FOR SHARE OF session, user_record", true
	default:
		return "", false
	}
}

// ResolveActiveUserPrincipal resolves sessionless minter authority in the
// caller's transaction. Only unlocked reads and shared minter locks are exposed;
// this does not manufacture a browser session or change background UPDATE locks.
func ResolveActiveUserPrincipal(ctx context.Context, tx pgx.Tx, userID uuid.UUID, mode LockMode) (Principal, error) {
	if ctx == nil || tx == nil || userID == uuid.Nil || (mode != LockNone && mode != LockShare) {
		return Principal{}, ErrSessionUnavailable
	}
	statement := `SELECT role, EXISTS (SELECT 1 FROM user_device_group_scopes AS scope WHERE scope.user_id = users.id)
FROM users WHERE id=$1 AND state='active' AND role IS NOT NULL`
	if mode == LockShare {
		statement += ` FOR SHARE`
	}
	var role authz.Role
	var limited bool
	err := tx.QueryRow(ctx, statement, userID).Scan(&role, &limited)
	var custom customRole
	if err == nil && role == authz.Custom {
		if mode == LockNone {
			custom, limited, err = readCustomActiveUserSnapshot(ctx, tx, userID)
		} else {
			custom, err = lockCustomRole(ctx, tx, userID)
		}
	}
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Principal{}, ErrSessionUnavailable
		}
		return Principal{}, err
	}
	if err := requireOIDCActor(ctx, tx, userID); err != nil {
		return Principal{}, err
	}
	return resolvedPrincipal(userID, role, custom, limited)
}

// Background intents deliberately have no session. They share the same preset
// resolver, but retain the locked active-user predicate rather than fabricating
// a browser principal.
func resolveActiveUserPrincipal(ctx context.Context, tx pgx.Tx, userID uuid.UUID) (Principal, error) {
	var role authz.Role
	var limited bool
	if err := tx.QueryRow(ctx, `SELECT role, EXISTS (SELECT 1 FROM user_device_group_scopes AS scope WHERE scope.user_id = users.id)
FROM users WHERE id=$1 AND state='active' AND role IS NOT NULL FOR UPDATE`, userID).Scan(&role, &limited); err != nil {
		return Principal{}, err
	}
	var custom customRole
	if role == authz.Custom {
		var err error
		if custom, err = lockCustomRole(ctx, tx, userID); err != nil {
			return Principal{}, err
		}
	}
	if err := requireOIDCActor(ctx, tx, userID); err != nil {
		return Principal{}, err
	}
	return resolvedPrincipal(userID, role, custom, limited)
}

// customRole is one custom role as the resolver read it.
type customRole struct {
	id       uuid.UUID
	revision int64
	retired  bool
	stored   []string
}

// lockCustomRole reads the custom role of a user whose row the caller already
// holds locked, so users.custom_role_id cannot change underneath. It takes FOR
// SHARE on the custom_roles row and only then reads custom_role_capabilities in
// a later statement: a role edit holds FOR NO KEY UPDATE on the row while it
// bumps the revision and rewrites the set, so under Read Committed the set read
// here is the one committed with the revision just locked. Under Repeatable
// Read or Serializable a concurrent edit makes the lock fail with a
// serialisation error instead, which the caller's transaction fails closed on.
//
// The preset path never reaches this read, so preset resolution (and every
// narrow test schema without the custom-role fragment) is unchanged.
func lockCustomRole(ctx context.Context, tx pgx.Tx, userID uuid.UUID) (customRole, error) {
	var role customRole
	var roleID uuid.NullUUID
	if err := tx.QueryRow(ctx, `SELECT custom_role_id FROM users WHERE id=$1 AND role='custom'`, userID).Scan(&roleID); err != nil {
		return customRole{}, err
	}
	if !roleID.Valid {
		return customRole{}, ErrSessionUnavailable
	}
	role.id = roleID.UUID
	if err := tx.QueryRow(ctx, `SELECT revision, retired_at IS NOT NULL FROM custom_roles WHERE id=$1 FOR SHARE`, role.id).Scan(&role.revision, &role.retired); err != nil {
		return customRole{}, err
	}
	if role.retired {
		return role, nil
	}
	rows, err := tx.Query(ctx, `SELECT capability FROM custom_role_capabilities WHERE role_id=$1`, role.id)
	if err != nil {
		return customRole{}, err
	}
	if role.stored, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return customRole{}, err
	}
	return role, nil
}

// readCustomSessionSnapshot is the lock-free custom read: session, user, role
// and capabilities in one statement, so they share one snapshot even under
// Read Committed. Its expiries replace those of the first read.
func readCustomSessionSnapshot(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID) (customRole, bool, GeneralSessionExpiry, error) {
	var role customRole
	var limited bool
	var expiry GeneralSessionExpiry
	err := tx.QueryRow(ctx, `SELECT custom_role.id, custom_role.revision, custom_role.retired_at IS NOT NULL,
  ARRAY(SELECT granted.capability FROM custom_role_capabilities AS granted WHERE granted.role_id = custom_role.id),
  EXISTS (SELECT 1 FROM user_device_group_scopes AS scope WHERE scope.user_id = user_record.id),
  session.idle_expires_at, session.absolute_expires_at, session.created_at, session.last_seen_at
FROM sessions AS session
JOIN users AS user_record ON user_record.id = session.user_id
JOIN custom_roles AS custom_role ON custom_role.id = user_record.custom_role_id
WHERE session.id=$1 AND session.user_id=$2 AND session.scope='general'
  AND session.revoked_at IS NULL AND user_record.state='active' AND user_record.role='custom'`, sessionID, userID).Scan(
		&role.id, &role.revision, &role.retired, &role.stored, &limited, &expiry.Idle, &expiry.Absolute, &expiry.CreatedAt, &expiry.LastSeenAt)
	return role, limited, expiry, err
}

// readCustomActiveUserSnapshot is the sessionless lock-free custom read.
func readCustomActiveUserSnapshot(ctx context.Context, tx pgx.Tx, userID uuid.UUID) (customRole, bool, error) {
	var role customRole
	var limited bool
	err := tx.QueryRow(ctx, `SELECT custom_role.id, custom_role.revision, custom_role.retired_at IS NOT NULL,
  ARRAY(SELECT granted.capability FROM custom_role_capabilities AS granted WHERE granted.role_id = custom_role.id),
  EXISTS (SELECT 1 FROM user_device_group_scopes AS scope WHERE scope.user_id = user_record.id)
FROM users AS user_record
JOIN custom_roles AS custom_role ON custom_role.id = user_record.custom_role_id
WHERE user_record.id=$1 AND user_record.state='active' AND user_record.role='custom'`, userID).Scan(
		&role.id, &role.revision, &role.retired, &role.stored, &limited)
	return role, limited, err
}

func resolvedPrincipal(userID uuid.UUID, role authz.Role, custom customRole, limited bool) (Principal, error) {
	if role != authz.Custom {
		return presetPrincipal(userID, role, limited)
	}
	return customPrincipal(userID, custom, limited)
}

// customPrincipal reads authority from the role's current row only. A retired
// role grants nothing whatever capability rows it still has. The schema refuses
// un-retiring a role and lowering its revision, and advances the revision with
// every capability change; the resolver has no history to check either, so it
// reports the revision it observed.
func customPrincipal(userID uuid.UUID, role customRole, limited bool) (Principal, error) {
	if role.id == uuid.Nil || role.revision < 1 {
		return Principal{}, ErrSessionUnavailable
	}
	capabilities := authz.CapabilitySet{}
	if !role.retired {
		capabilities = authz.CustomRoleSet(role.stored)
	}
	return Principal{
		UserID: userID,
		Assignments: []Assignment{{
			ID:           userID,
			Role:         authz.Custom,
			CustomRoleID: uuid.NullUUID{UUID: role.id, Valid: true},
			RoleRevision: role.revision,
			Capabilities: capabilities,
			Limited:      limited,
		}},
	}, nil
}

func presetPrincipal(userID uuid.UUID, role authz.Role, limited bool) (Principal, error) {
	if !authz.ValidRole(role) {
		return Principal{}, ErrSessionUnavailable
	}
	return Principal{
		UserID: userID,
		Assignments: []Assignment{{
			ID:           userID,
			Role:         role,
			Capabilities: authz.Preset(role),
			Limited:      limited && !authz.IsStructuralOwner(role),
		}},
	}, nil
}
