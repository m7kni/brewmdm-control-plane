package auth

import (
	"context"
	"errors"
	"math"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
)

// ErrDeviceGroupScopeUnavailable means the scope of a session could not be read.
var ErrDeviceGroupScopeUnavailable = errors.New("device group scope is unavailable")

// DeviceGroupScope reads, for the person behind a general browser session
// token, whether their role assignment is scoped to device groups (#2927) and
// whether every named target is in that scope. It is one lock-free read keyed
// by the token digest and never renews the session or checks its CSRF token:
// the route handler still authorises the session in full. The read ignores the
// session's expiry and state on purpose, so a session the handler would refuse
// can only read as more restricted here, never less; an unknown token reads as
// unrestricted because the handler refuses it.
//
// Passing no targets (or one TargetNone) checks only whether the session is
// restricted. Passing one or more targets requires every target to be in scope
// for Admitted to be true.
func (store *Store) DeviceGroupScope(ctx context.Context, sessionToken []byte, targets ...devicescope.Target) (devicescope.Verdict, error) {
	if store == nil || store.pool == nil {
		return devicescope.Verdict{}, ErrDeviceGroupScopeUnavailable
	}
	tokenBytes, _, _ := sessionCredentialLengths(GeneralSession)
	if len(sessionToken) != tokenBytes {
		return devicescope.Verdict{}, nil
	}
	digest := secretDigest("brewmdm.session-token/v1", sessionToken)
	var verdict devicescope.Verdict
	if len(targets) == 0 || (len(targets) == 1 && targets[0].Kind == devicescope.TargetNone) {
		err := store.pool.QueryRow(ctx, `SELECT device_scope_restricts(session.user_id)
FROM sessions AS session
WHERE session.token_digest = $1 AND session.scope = 'general'`, digest[:]).Scan(&verdict.Restricted)
		if errors.Is(err, pgx.ErrNoRows) {
			return devicescope.Verdict{}, nil
		}
		if err != nil {
			return devicescope.Verdict{}, ErrDeviceGroupScopeUnavailable
		}
		return verdict, nil
	}
	kinds := make([]string, len(targets))
	ids := make([]uuid.UUID, len(targets))
	revisions := make([]int64, len(targets))
	for i, target := range targets {
		kinds[i] = string(target.Kind)
		ids[i] = target.ID
		if target.Kind == devicescope.TargetGroupRevision && target.Revision > 0 && target.Revision <= math.MaxInt64 {
			revisions[i] = int64(target.Revision)
		}
	}
	err := store.pool.QueryRow(ctx, `SELECT device_scope_restricts(session.user_id),
       COALESCE((
           SELECT bool_and(
               CASE req.kind
                   WHEN 'endpoint' THEN device_scope_admits_endpoint(session.user_id, req.target_id)
                   WHEN 'enrolment' THEN device_scope_admits_enrolment(session.user_id, req.target_id)
                   WHEN 'device' THEN device_scope_admits_endpoint(session.user_id, req.target_id)
                       OR device_scope_admits_enrolment(session.user_id, req.target_id)
                   WHEN 'group' THEN NOT device_scope_restricts(session.user_id) OR EXISTS (
                       SELECT 1
                       FROM user_device_group_scope_groups AS scoped
                       WHERE scoped.user_id = session.user_id AND scoped.group_id = req.target_id)
                   WHEN 'group-revision' THEN NOT device_scope_restricts(session.user_id) OR (
                       req.target_revision > 0
                       AND EXISTS (
                           SELECT 1
                           FROM user_device_group_scope_groups AS scoped
                           JOIN device_group_revisions AS rev
                             ON rev.group_id = scoped.group_id AND rev.revision = req.target_revision
                           WHERE scoped.user_id = session.user_id AND scoped.group_id = req.target_id)
                       AND NOT EXISTS (
                           SELECT 1
                           FROM device_group_memberships AS member
                           WHERE member.group_id = req.target_id
                             AND member.revision = req.target_revision
                             AND NOT device_scope_admits_endpoint(session.user_id, member.endpoint_id))
                       AND NOT EXISTS (
                           SELECT 1
                           FROM device_group_enrolment_memberships AS member
                           WHERE member.group_id = req.target_id
                             AND member.revision = req.target_revision
                             AND NOT device_scope_admits_enrolment(session.user_id, member.enrolment_id)))
                   ELSE false
               END)
           FROM unnest($2::text[], $3::uuid[], $4::bigint[]) AS req(kind, target_id, target_revision)
       ), false)
FROM sessions AS session
WHERE session.token_digest = $1 AND session.scope = 'general'`, digest[:], kinds, ids, revisions).Scan(&verdict.Restricted, &verdict.Admitted)
	if errors.Is(err, pgx.ErrNoRows) {
		return devicescope.Verdict{}, nil
	}
	if err != nil {
		return devicescope.Verdict{}, ErrDeviceGroupScopeUnavailable
	}
	return verdict, nil
}
