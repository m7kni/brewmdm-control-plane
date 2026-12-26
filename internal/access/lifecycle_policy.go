package access

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

type LifecycleReason string

type LifecycleDecision struct {
	Allowed bool              `json:"allowed"`
	Reasons []LifecycleReason `json:"reasons"`
}

type LifecyclePolicy struct {
	ProtectedOwner         bool              `json:"protectedOwner"`
	OwnerProtectionReasons []LifecycleReason `json:"ownerProtectionReasons"`
	// DeviceGroupScopeEditable is true when the caller may set, edit or clear
	// this person's device-group scope (#2927): matching the role-change
	// ceiling on an active, non-administrative assignment, never oneself or an agent token.
	DeviceGroupScopeEditable bool `json:"deviceGroupScopeEditable,omitempty"`
	Lifecycle                struct {
		ChangeRoleOptions []authz.Role      `json:"changeRoleOptions"`
		Disable           LifecycleDecision `json:"disable"`
		Remove            LifecycleDecision `json:"remove"`
		Reinstate         LifecycleDecision `json:"reinstate"`
	} `json:"lifecycle"`
}

// Only these presets affect the structural ceiling. An Owner remains an
// Owner even if another assignment also grants administrative access.
func administrativePreset(roles []authz.Role) authz.Role {
	for _, role := range authz.AdministrativePresets() {
		if slices.Contains(roles, role) {
			return role
		}
	}
	return ""
}

// ReadLifecyclePolicy is presentation metadata in the caller's authorized
// snapshot. Mutation never trusts this policy as an authority token.
func ReadLifecyclePolicy(ctx context.Context, tx pgx.Tx, session auth.Session, subject string) (LifecyclePolicy, error) {
	policy := LifecyclePolicy{OwnerProtectionReasons: []LifecycleReason{}}
	policy.Lifecycle.ChangeRoleOptions = []authz.Role{}
	subjectID, err := canonicalUUID(subject)
	if err != nil {
		return policy, err
	}
	var actorRoles, subjectRoles []authz.Role
	var state string
	var retained, removed, emergencyOwner, managed bool
	const targetPolicy = `SELECT ARRAY(SELECT role FROM access_assignments WHERE user_id=actor.id AND NOT limited),
 ARRAY(SELECT role FROM access_assignments WHERE user_id=target.id),target.state,
 EXISTS(SELECT 1 FROM user_email_identities WHERE user_id=target.id AND state='active') OR EXISTS(SELECT 1 FROM oidc_identities WHERE user_id=target.id AND state='active'), target.removed_at IS NOT NULL,
 EXISTS(SELECT 1 FROM access_assignments WHERE user_id=target.id AND role_source='emergency') OR EXISTS(SELECT 1 FROM oidc_emergency_selectors WHERE protected_user_id=target.id),
 EXISTS(SELECT 1 FROM scim_identities s JOIN oidc_connections c ON c.id=s.connection_id AND c.state='active' WHERE s.user_id=target.id)
 OR (EXISTS(SELECT 1 FROM access_assignments WHERE user_id=target.id AND role_source='scim') AND NOT EXISTS(SELECT 1 FROM scim_identities WHERE user_id=target.id))
 FROM users actor JOIN users target ON target.id=$2`
	query := targetPolicy + ` WHERE actor.id=$1 AND actor.state='active'`
	args := []any{session.UserID, subjectID}
	if session.AgentGrant != nil {
		if err := auth.RequireAgentGrant(ctx, tx, session, authz.AccessRead, false); err != nil {
			return policy, err
		}
	} else if session.ReadGrant != nil {
		if err := auth.RequireReadGrant(ctx, tx, session, authz.AccessRead); err != nil {
			return policy, err
		}
	} else {
		query = targetPolicy + ` JOIN sessions s ON s.user_id=actor.id WHERE actor.id=$1 AND s.id=$3 AND s.scope='general' AND s.revoked_at IS NULL AND s.idle_expires_at>clock_timestamp() AND s.absolute_expires_at>clock_timestamp() AND actor.state='active'`
		args = append(args, session.ID)
	}
	err = tx.QueryRow(ctx, query, args...).Scan(&actorRoles, &subjectRoles, &state, &retained, &removed, &emergencyOwner, &managed)
	if err != nil {
		return policy, err
	}
	owners, err := auth.CountActiveOwners(ctx, tx)
	if err != nil {
		return policy, err
	}
	actorRole, subjectRole := administrativePreset(actorRoles), administrativePreset(subjectRoles)
	isOwner := subjectRole == authz.Owner
	if isOwner && state == "active" {
		if owners <= 1 {
			policy.OwnerProtectionReasons = append(policy.OwnerProtectionReasons, "last-active-owner")
		}
	}
	if emergencyOwner {
		// Only the deployment binding manages the reserved emergency Owner.
		policy.OwnerProtectionReasons = append(policy.OwnerProtectionReasons, "emergency-owner")
	}
	policy.ProtectedOwner = len(policy.OwnerProtectionReasons) > 0
	if session.AgentGrant != nil || session.ReadGrant != nil {
		denied := LifecycleDecision{Reasons: []LifecycleReason{"credential-read-only"}}
		policy.Lifecycle.Disable, policy.Lifecycle.Remove, policy.Lifecycle.Reinstate = denied, denied, denied
		return policy, nil
	}
	pending, err := hasPendingEmail(ctx, tx, subjectID)
	if err != nil {
		return policy, err
	}
	self := session.UserID == subject
	decision := func(action string) LifecycleDecision {
		reasons := []LifecycleReason{}
		if self {
			reasons = append(reasons, "self")
		}
		if !authorized(actorRole, subjectRole, false, action, "") {
			reasons = append(reasons, "protected-role")
		}
		if managed {
			reasons = append(reasons, "directory-managed")
		}
		if action != Reinstate || emergencyOwner {
			reasons = append(reasons, policy.OwnerProtectionReasons...)
		}
		if (action == Reinstate && state != "disabled") || (action != Reinstate && state != "active") {
			reasons = append(reasons, "invalid-state")
		}
		if action == Reinstate && !retained && !pending {
			reasons = append(reasons, "no-retained-authority")
		}
		if action == Reinstate && removed {
			reasons = append(reasons, "removed")
		}
		return LifecycleDecision{Allowed: len(reasons) == 0, Reasons: reasons}
	}
	policy.Lifecycle.Disable = decision(Disable)
	policy.Lifecycle.Remove = decision(Remove)
	policy.Lifecycle.Reinstate = decision(Reinstate)
	policy.DeviceGroupScopeEditable = slices.ContainsFunc(subjectRoles, allowsGroupScope) && policy.Lifecycle.Disable.Allowed
	if state == "active" && !policy.ProtectedOwner && !managed {
		for _, role := range []authz.Role{authz.Owner, authz.Admin, authz.Operator, authz.Auditor} {
			if (len(subjectRoles) != 1 || subjectRoles[0] != role) && (!pending || canChangeRoleWhileEmailPending(role)) && authorized(actorRole, subjectRole, self, replaceAssignments, role) {
				policy.Lifecycle.ChangeRoleOptions = append(policy.Lifecycle.ChangeRoleOptions, role)
			}
		}
	}
	return policy, nil
}
