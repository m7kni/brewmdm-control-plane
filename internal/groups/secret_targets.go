package groups

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Endpoint secrets are delivered to the current members of the groups they
// target (internal/endpointsecret). Choosing those groups needs a fresh
// endpoint-secrets.manage session (endpointsecret's writes). Once chosen, the
// group follows ordinary browser group management, fleet configuration apply,
// scheduled evaluation and reusable enrolment token placement (#1547).
// Single-use pre-authorised enrolment retains the untargeted-group refusal
// (#2297) because it carries no fresh browser authority.
//
// A group that a live self-service offer without approval targets (#1573) also
// follows ordinary group management. An agent grant has its Owner's authority
// over both kinds of group: device-groups.manage is the control, and each change
// is audited against the credential and its Owner.

// requireEligibleGrantTargets keeps already configured device-scope grants
// and unattended offers on an eligible roster. Their native and read-only
// paths do not share the endpoint-secret delivery transaction, so refuse
// publication instead. Their admissions take the same writer lease. Check
// only the exact group being published: its dependants can still read their
// old, eligible rosters until they try to publish a new one themselves.
func requireEligibleGrantTargets(ctx context.Context, tx pgx.Tx, groupID uuid.UUID) error {
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM access_assignment_groups WHERE group_id=$1)
		OR EXISTS (SELECT 1 FROM access_mapping_groups WHERE group_id=$1)
		OR EXISTS (SELECT 1 FROM mdm_self_service_offers WHERE group_id=$1 AND withdrawn_at IS NULL AND approval='not-required')`, groupID).Scan(&exists); err != nil {
		return ErrUnavailable
	}
	if exists {
		return ErrConflict
	}
	return nil
}

// groupHasLiveSecretTarget checks the group and all groups that depend on it.
// Call it with the group row locked FOR UPDATE. Adding a direct target takes
// a key-share lock on that row, so the target is visible or must wait. Indirect
// targets are checked in committed state, like indirect writes to a rule fact.
// Deleting a secret takes no group lock, but it can only narrow delivery.
func groupHasLiveSecretTarget(ctx context.Context, tx pgx.Tx, groupID uuid.UUID) (bool, error) {
	var targeted bool
	if err := tx.QueryRow(ctx, secrettarget.GroupDependentsCTE+`SELECT EXISTS(SELECT 1 FROM endpoint_secret_group_targets AS target
		JOIN endpoint_secrets AS secret ON secret.id=target.secret_id
		JOIN dependants ON dependants.id=target.group_id::text
		WHERE secret.deleted_at IS NULL)`, groupID).Scan(&targeted); err != nil {
		return false, ErrUnavailable
	}
	return targeted, nil
}

// RequireUntargetedPreauthorizedPlacement refuses single-use pre-authorised
// placement into a group that an undeleted endpoint secret targets (#2297).
// The caller must hold the group row FOR UPDATE in the same READ COMMITTED
// transaction and retain the lock through commit. Reusable enrolment tokens
// follow ordinary group placement instead (#1547).
func RequireUntargetedPreauthorizedPlacement(ctx context.Context, tx pgx.Tx, groupID uuid.UUID) error {
	targeted, err := groupHasLiveSecretTarget(ctx, tx, groupID)
	if err != nil {
		return err
	}
	if targeted {
		return ErrForbidden
	}
	return nil
}

// refuseRolloutUnderSecret refuses the stored rule of groupID when it takes in,
// directly or through other groups, a group an enabled agent rollout adds agents
// to while a secret is delivered to groupID or a group that depends on it.
// Setting the secret and saving the rollout refuse the same pair. Completion of
// an enrolment checks it too, so without this the edit would succeed and every
// later automatic enrolment would fail. Call it after storing the rule, holding
// the group writer lease, which those two writers also hold.
func refuseRolloutUnderSecret(ctx context.Context, tx pgx.Tx, groupID uuid.UUID) error {
	targeted, err := groupHasLiveSecretTarget(ctx, tx, groupID)
	if err != nil || !targeted {
		return err
	}
	rollout, err := secrettarget.AgentRolloutInto(ctx, tx, groupID)
	if err != nil {
		return ErrUnavailable
	}
	if rollout != "" {
		return ErrRuleTakesInAgentRollout
	}
	return nil
}

// requireGroupEdit checks both a directly assigned group and any group
// feeding it. The caller holds the group writer lease through commit.
func requireGroupEdit(ctx context.Context, tx pgx.Tx, groupID, actor uuid.UUID) error {
	if err := lockBrowserGroup(ctx, tx, groupID); err != nil {
		return err
	}
	return RequireGroupScopeEdit(ctx, tx, groupID, actor)
}

// RequireGroupScopeEdit protects the group and its dependants under the
// writer lease. Git-owned groups use their own ownership check.
func RequireGroupScopeEdit(ctx context.Context, tx pgx.Tx, groupID, actor uuid.UUID) error {
	principal, err := auth.ResolveActiveUserPrincipal(ctx, tx, actor, auth.LockNone)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	if err != nil {
		return ErrUnavailable
	}
	ids := make([]uuid.UUID, 0, len(principal.Assignments))
	for _, a := range principal.Assignments {
		if a.ID != uuid.Nil {
			ids = append(ids, a.ID)
		}
	}
	if len(ids) == 0 {
		return ErrForbidden
	}
	var restricted bool
	if err := tx.QueryRow(ctx, secrettarget.GroupDependentsCTE+`SELECT public.access_restricted($2::uuid, $3::uuid[], false, NULL::uuid[]) AND EXISTS(
 SELECT FROM dependants d WHERE EXISTS (SELECT FROM access_assignment_groups g WHERE d.id=g.group_id::text)
 OR EXISTS (SELECT FROM access_mapping_groups g WHERE d.id=g.group_id::text))`, groupID, actor, ids).Scan(&restricted); err != nil {
		return ErrUnavailable
	}
	if restricted {
		return ErrForbidden
	}
	return nil
}

// requireCheckPolicyAuthority refuses a change to the membership or rule of a
// group that a live compliance check policy targets, directly or through another
// group, without the authority that writing the policy needs. Other groups need
// only device-groups.manage, which requireMutation already required. Call it
// after lockBrowserGroup (or another FOR UPDATE of the group row) in the same
// transaction. It reads the database clock itself, after those lock waits, so a
// sign-in that goes stale while the caller waits for the group (or its
// idempotency receipt) is refused where freshness is needed. Callers call it
// again after their last write that can wait (an endpoint row lock, for one)
// and before commit, so the authority holds at commit.
func requireCheckPolicyAuthority(ctx context.Context, tx pgx.Tx, groupID, userID, sessionID uuid.UUID) error {
	policied, err := groupHasLiveCheckPolicy(ctx, tx, groupID)
	if err != nil || !policied {
		return err
	}
	refused := func(err error) error {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return ErrUnavailable
	}
	// The policy's membership chooses which devices a (possibly reduced) check set
	// applies to. An agent grant writes a policy with its Owner's identity.manage
	// and no step-up, and a browser with a fresh native Owner session holding it.
	if sessionID == uuid.Nil {
		if err := auth.RequireAgentOperation(ctx, tx, userID, authz.DeviceGroupsManage, false, authz.IdentityManage); err != nil {
			return refused(err)
		}
		return nil
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrUnavailable
	}
	if err := auth.RequireFreshSessionCapability(ctx, tx, userID, sessionID, now, authz.IdentityManage); err != nil {
		return refused(err)
	}
	if err := auth.RequireFreshNativeOwnerSession(ctx, tx, userID, sessionID, now); err != nil {
		return refused(err)
	}
	return nil
}

// groupHasLiveCheckPolicy checks the group and its dependants for live check
// policies. Direct assignment takes the group row FOR SHARE, which conflicts
// with this transaction's FOR UPDATE. Indirect assignment is read from
// committed state, as in groupHasLiveSecretTarget.
func groupHasLiveCheckPolicy(ctx context.Context, tx pgx.Tx, groupID uuid.UUID) (bool, error) {
	var targeted bool
	if err := tx.QueryRow(ctx, secrettarget.GroupDependentsCTE+`SELECT EXISTS(SELECT 1 FROM compliance_check_policy_groups AS assignment
		JOIN compliance_check_policies AS policy ON policy.id=assignment.policy_id
		JOIN dependants ON dependants.id=assignment.group_id::text
		WHERE policy.retired_at IS NULL)`, groupID).Scan(&targeted); err != nil {
		return false, ErrUnavailable
	}
	return targeted, nil
}
