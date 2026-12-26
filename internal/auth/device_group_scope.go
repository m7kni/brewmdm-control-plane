package auth

import (
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
)

// ErrDeviceGroupScopeUnavailable means the scope of a session could not be read.
var ErrDeviceGroupScopeUnavailable = errors.New("device group scope is unavailable")

// DeviceGroupScope reads, for the person behind a general browser session
// token, whether the role assignments qualifying for op are scoped to device
// groups and whether every named target is covered by a complete qualifying
// assignment. It is a lock-free read-only check keyed by the token digest and
// never renews the session or checks its CSRF token: the route handler still
// authorises the session in full. Unknown, revoked, expired, disabled or
// roleless sessions read as unrestricted so the route handler returns its
// canonical 401 authentication refusal.
//
// Passing no targets (or one TargetNone) checks only whether the qualifying
// assignments for op are restricted. Passing one or more targets requires
// every target to be covered by a complete qualifying assignment for Admitted
// to be true.
func (store *Store) DeviceGroupScope(ctx context.Context, sessionToken []byte, op Operation, targets ...devicescope.Target) (devicescope.Verdict, error) {
	if store == nil || store.pool == nil {
		return devicescope.Verdict{}, ErrDeviceGroupScopeUnavailable
	}
	tokenBytes, _, _ := sessionCredentialLengths(GeneralSession)
	if len(sessionToken) != tokenBytes {
		return devicescope.Verdict{}, nil
	}
	digest := secretDigest("brewmdm.session-token/v1", sessionToken)
	tx, err := store.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return devicescope.Verdict{}, ErrDeviceGroupScopeUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var userID uuid.UUID
	var role authz.Role
	var customID uuid.NullUUID
	var custom customRole
	err = tx.QueryRow(ctx, `SELECT u.id, u.role, u.custom_role_id,
	COALESCE(cr.revision, 0), COALESCE(cr.retired_at IS NOT NULL, false),
	CASE WHEN u.role = 'custom' THEN
		ARRAY(SELECT g.capability FROM custom_role_capabilities AS g WHERE g.role_id = cr.id)
	ELSE ARRAY[]::text[] END
FROM sessions AS session
JOIN users AS u ON u.id = session.user_id
LEFT JOIN custom_roles AS cr ON cr.id = u.custom_role_id
WHERE session.token_digest = $1 AND session.scope = 'general'
  AND session.revoked_at IS NULL
  AND session.idle_expires_at > clock_timestamp()
  AND session.absolute_expires_at > clock_timestamp()
  AND u.state = 'active' AND u.removed_at IS NULL AND u.role IS NOT NULL`, digest[:]).Scan(
		&userID, &role, &customID, &custom.revision, &custom.retired, &custom.stored)
	if errors.Is(err, pgx.ErrNoRows) {
		return devicescope.Verdict{}, nil
	}
	if err != nil {
		return devicescope.Verdict{}, ErrDeviceGroupScopeUnavailable
	}
	if customID.Valid {
		custom.id = customID.UUID
	}
	principal, err := resolvedPrincipal(userID, role, custom)
	if err != nil {
		return devicescope.Verdict{}, nil
	}
	verdict, err := deviceGroupScopeForPrincipal(ctx, tx, principal, op, targets...)
	if err != nil {
		return devicescope.Verdict{}, ErrDeviceGroupScopeUnavailable
	}
	return verdict, nil
}

// deviceGroupScopeForPrincipal evaluates op and targets against principal in tx
// using the SQL access_* functions. Shared by Store.DeviceGroupScope and
// multi-assignment tests.
func deviceGroupScopeForPrincipal(ctx context.Context, tx pgx.Tx, principal Principal, op Operation, targets ...devicescope.Target) (devicescope.Verdict, error) {
	if op.Key == "" || len(op.AnyOf) == 0 || principal.UserID == uuid.Nil || len(principal.Assignments) == 0 {
		return devicescope.Verdict{Restricted: true, Admitted: false}, nil
	}
	actor := Actor{Principal: principal}
	// Step-up freshness is enforced inside the route's service transaction so
	// the console receives its in-place step-up prompt.
	qualified := qualifyAssignments(ctx, actor, op, false)
	if len(qualified) == 0 {
		if len(targets) == 0 || (len(targets) == 1 && targets[0].Kind == devicescope.TargetNone) {
			return devicescope.Verdict{Restricted: true, Admitted: false, Forbidden: true}, nil
		}
		readable, err := ReadableTargets(ctx, tx, actor, targets...)
		if err != nil {
			return devicescope.Verdict{}, err
		}
		var failed []devicescope.Target
		if readable {
			failed = slices.Clone(targets)
		}
		return devicescope.Verdict{Restricted: true, Admitted: false, Forbidden: readable, FailedTargets: failed}, nil
	}
	restricted, err := AccessRestricted(ctx, tx, actor, qualified)
	if err != nil {
		return devicescope.Verdict{}, err
	}
	if !restricted {
		return devicescope.Verdict{Restricted: false, Admitted: true}, nil
	}
	if len(targets) == 0 || (len(targets) == 1 && targets[0].Kind == devicescope.TargetNone) {
		return devicescope.Verdict{Restricted: true, Admitted: false}, nil
	}
	kinds := make([]string, len(targets))
	ids := make([]uuid.UUID, len(targets))
	revisions := make([]int64, len(targets))
	for i, target := range targets {
		rev, ok := validTarget(target)
		if !ok {
			return devicescope.Verdict{Restricted: true, Admitted: false}, nil
		}
		kinds[i] = string(target.Kind)
		ids[i] = target.ID
		revisions[i] = rev
	}
	rows, err := tx.Query(ctx, `SELECT
	CASE req.kind
		WHEN 'endpoint' THEN public.access_endpoint($1::uuid, $2::uuid[], false, NULL::uuid[], req.target_id)
		WHEN 'enrolment' THEN public.access_enrolment($1::uuid, $2::uuid[], false, NULL::uuid[], req.target_id)
		WHEN 'device' THEN public.access_endpoint($1::uuid, $2::uuid[], false, NULL::uuid[], req.target_id)
			OR public.access_enrolment($1::uuid, $2::uuid[], false, NULL::uuid[], req.target_id)
		WHEN 'group' THEN public.access_group($1::uuid, $2::uuid[], false, NULL::uuid[], req.target_id, NULL::bigint)
		WHEN 'group-revision' THEN req.target_revision > 0 AND public.access_group($1::uuid, $2::uuid[], false, NULL::uuid[], req.target_id, req.target_revision)
		ELSE false
	END AS admitted
FROM unnest($3::text[], $4::uuid[], $5::bigint[]) WITH ORDINALITY AS req(kind, target_id, target_revision, ord)
ORDER BY req.ord`,
		principal.UserID, qualified, kinds, ids, revisions)
	if err != nil {
		return devicescope.Verdict{}, err
	}
	defer rows.Close()
	var failed []devicescope.Target
	idx := 0
	for rows.Next() {
		if idx >= len(targets) {
			return devicescope.Verdict{}, errors.New("device group scope returned unexpected rows")
		}
		var admitted bool
		if err := rows.Scan(&admitted); err != nil {
			return devicescope.Verdict{}, err
		}
		if !admitted {
			failed = append(failed, targets[idx])
		}
		idx++
	}
	if err := rows.Err(); err != nil {
		return devicescope.Verdict{}, err
	}
	if idx != len(targets) {
		return devicescope.Verdict{}, errors.New("device group scope returned incomplete rows")
	}
	if len(failed) == 0 {
		return devicescope.Verdict{Restricted: true, Admitted: true}, nil
	}
	readable, err := ReadableTargets(ctx, tx, actor, targets...)
	if err != nil {
		return devicescope.Verdict{}, err
	}
	if !readable {
		return devicescope.Verdict{Restricted: true, Admitted: false, Forbidden: false}, nil
	}
	return devicescope.Verdict{Restricted: true, Admitted: false, Forbidden: true, FailedTargets: failed}, nil
}
