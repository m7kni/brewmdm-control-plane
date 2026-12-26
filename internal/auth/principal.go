package auth

import (
	"context"
	"errors"
	"slices"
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

// A person without an assignment, or with a role set this server cannot
// interpret, has no authority. Never let QueryRow choose an arbitrary winner.
const soleAssignmentJoin = `
JOIN access_assignments a ON a.user_id=user_record.id
 AND NOT EXISTS (SELECT FROM access_assignments other WHERE other.user_id=a.user_id AND other.id<>a.id)
LEFT JOIN custom_roles cr ON cr.id=a.custom_role_id
`

const assignmentFields = `a.id, a.role, a.limited, a.custom_role_id,
 COALESCE(cr.revision,0), cr.retired_at IS NOT NULL,
 ARRAY(SELECT capability FROM custom_role_capabilities WHERE role_id=cr.id)`

type assignmentRecord struct {
	assignment Assignment
	custom     customRole
}

func (r *assignmentRecord) fields() []any {
	return []any{&r.assignment.ID, &r.assignment.Role, &r.assignment.Limited, &r.assignment.CustomRoleID,
		&r.custom.revision, &r.custom.retired, &r.custom.stored}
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
// lock order is user, session, custom role. A lock-free read includes the
// role and its capabilities in the same snapshot.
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
	var record assignmentRecord
	var expiry GeneralSessionExpiry
	fields := append(record.fields(), &expiry.Idle, &expiry.Absolute, &expiry.CreatedAt, &expiry.LastSeenAt)
	err := tx.QueryRow(ctx, `SELECT `+assignmentFields+`, session.idle_expires_at, session.absolute_expires_at, session.created_at, session.last_seen_at
FROM sessions AS session
JOIN users AS user_record ON user_record.id = session.user_id`+soleAssignmentJoin+`
WHERE session.id=$1 AND session.user_id=$2 AND session.scope='general'
  AND session.revoked_at IS NULL AND user_record.state='active' AND user_record.removed_at IS NULL`+lock, sessionID, userID).Scan(fields...)
	if err == nil && mode != LockNone && record.assignment.Role == authz.Custom {
		record.custom, err = lockCustomRole(ctx, tx, record.assignment.CustomRoleID)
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
	principal, err := record.principal(userID)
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
		return " FOR UPDATE OF session, user_record, a", true
	case LockShare:
		return " FOR SHARE OF session, user_record, a", true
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
	return activePrincipal(ctx, tx, userID, mode)
}

func activePrincipal(ctx context.Context, tx pgx.Tx, userID uuid.UUID, mode LockMode) (Principal, error) {
	// Read assignments after waiting on the writer's user lock, in a fresh snapshot.
	if mode != LockNone {
		if err := lockPrincipalUser(ctx, tx, userID, mode); err != nil {
			return Principal{}, err
		}
	}
	var record assignmentRecord
	lock := ""
	if mode != LockNone {
		lock = " FOR SHARE OF a"
	}
	err := tx.QueryRow(ctx, `SELECT `+assignmentFields+` FROM users user_record`+soleAssignmentJoin+`
WHERE user_record.id=$1 AND user_record.state='active' AND user_record.removed_at IS NULL`+lock, userID).Scan(record.fields()...)
	if err == nil && mode != LockNone && record.assignment.Role == authz.Custom {
		record.custom, err = lockCustomRole(ctx, tx, record.assignment.CustomRoleID)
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
	return record.principal(userID)
}

// Background intents deliberately have no session and retain the user update lock.
func resolveActiveUserPrincipal(ctx context.Context, tx pgx.Tx, userID uuid.UUID) (Principal, error) {
	return activePrincipal(ctx, tx, userID, LockUpdate)
}

// customRole is one custom role as the resolver read it.
type customRole struct {
	revision int64
	retired  bool
	stored   []string
}

// lockCustomRole reads the custom role of a user whose row the caller already
// holds locked, so the assignment cannot change underneath. It takes FOR
// SHARE on the custom_roles row and only then reads custom_role_capabilities in
// a later statement: a role edit holds FOR NO KEY UPDATE on the row while it
// bumps the revision and rewrites the set, so under Read Committed the set read
// here is the one committed with the revision just locked. Under Repeatable
// Read or Serializable a concurrent edit makes the lock fail with a
// serialisation error instead, which the caller's transaction fails closed on.
func lockCustomRole(ctx context.Context, tx pgx.Tx, roleID uuid.NullUUID) (customRole, error) {
	var role customRole
	if !roleID.Valid {
		return customRole{}, ErrSessionUnavailable
	}
	if err := tx.QueryRow(ctx, `SELECT revision, retired_at IS NOT NULL FROM custom_roles WHERE id=$1 FOR SHARE`, roleID.UUID).Scan(&role.revision, &role.retired); err != nil {
		return customRole{}, err
	}
	if role.retired {
		return role, nil
	}
	rows, err := tx.Query(ctx, `SELECT capability FROM custom_role_capabilities WHERE role_id=$1`, roleID.UUID)
	if err != nil {
		return customRole{}, err
	}
	if role.stored, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return customRole{}, err
	}
	return role, nil
}

func (r assignmentRecord) principal(userID uuid.UUID) (Principal, error) {
	a := r.assignment
	if userID == uuid.Nil || a.ID == uuid.Nil {
		return Principal{}, ErrSessionUnavailable
	}
	if a.Role != authz.Custom {
		return presetPrincipal(userID, a)
	}
	return customPrincipal(userID, a, r.custom)
}

// customPrincipal reads authority from the role's current row only. A retired
// role grants nothing whatever capability rows it still has. The schema refuses
// un-retiring a role and lowering its revision, and advances the revision with
// every capability change; the resolver has no history to check either, so it
// reports the revision it observed.
func customPrincipal(userID uuid.UUID, a Assignment, role customRole) (Principal, error) {
	if !a.CustomRoleID.Valid || a.CustomRoleID.UUID == uuid.Nil || role.revision < 1 {
		return Principal{}, ErrSessionUnavailable
	}
	capabilities := authz.CapabilitySet{}
	if !role.retired {
		capabilities = authz.EffectiveCustomRoleSet(role.stored)
	}
	a.RoleRevision, a.Capabilities = role.revision, capabilities
	return Principal{UserID: userID, Assignments: []Assignment{a}}, nil
}

func presetPrincipal(userID uuid.UUID, a Assignment) (Principal, error) {
	if !authz.ValidRole(a.Role) || a.CustomRoleID.Valid || (a.Limited && slices.Contains(authz.AdministrativePresets(), a.Role)) {
		return Principal{}, ErrSessionUnavailable
	}
	a.Capabilities = authz.Preset(a.Role)
	return Principal{UserID: userID, Assignments: []Assignment{a}}, nil
}
