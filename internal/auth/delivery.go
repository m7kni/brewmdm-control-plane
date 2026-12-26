package auth

import (
	"context"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// DeliveryUse links a personal command to its admitted credential, if any.
func DeliveryUse(agent *Session) uuid.NullUUID {
	if agent == nil {
		return uuid.NullUUID{}
	}
	return agent.AgentUseID()
}

// AdmittedUse is for operations that receive the actor through the request context.
func AdmittedUse(ctx context.Context) uuid.NullUUID {
	actor, _ := AdmittedAgent(ctx)
	return actor.AgentUseID()
}

// DeliveryPrincipalSQL is part of the locked selection, so checking a queue
// needs no query per person. Like ResolveActiveUserPrincipal with LockNone it
// reads one committed snapshot without reversing the user/device lock order.
// The caller supplies the user, optional admitted use and extra scope
// requirement, and applies the device scope function. Match RequireAgentGrant
// on the exact issuer, use event, live token and current scopes.
const DeliveryPrincipalSQL = `(SELECT jsonb_build_object(
 'user', person.id, 'delegated', requester.agent_use_id IS NOT NULL, 'role', person.role, 'custom', custom.id, 'revision', custom.revision,
 'retired', custom.retired_at IS NOT NULL,
 'grants', ARRAY(SELECT capability FROM custom_role_capabilities WHERE role_id=custom.id))
 FROM users person LEFT JOIN custom_roles custom ON custom.id=person.custom_role_id
 WHERE person.id=requester.user_id AND person.state='active' AND person.role IS NOT NULL
 AND (requester.agent_use_id IS NULL OR EXISTS (
   SELECT FROM api_token_audit_events e JOIN api_tokens t ON t.id=e.actor_token_id
   JOIN api_token_scopes s ON s.token_id=t.id AND s.scope='agent:operations'
   WHERE e.id=requester.agent_use_id AND e.operation='use' AND e.actor_user_id=person.id
   AND t.created_by_user_id=person.id AND t.revoked_at IS NULL AND t.expires_at>clock_timestamp()
   AND (NOT requester.secrets OR EXISTS (SELECT FROM api_token_scopes extra WHERE extra.token_id=t.id AND extra.scope='` + AgentDeviceSecretsScope + `'))))
 AND ` + activeOIDCActorSQL + `)`

// DeliveryPrincipal contains only the facts needed by the request route's
// principal resolver. A missing or retired role grants no capabilities.
type DeliveryPrincipal struct {
	Delegated bool
	User      uuid.UUID
	Role      authz.Role
	Custom    uuid.UUID
	Revision  int64
	Retired   bool
	Grants    []string
}

func (d *DeliveryPrincipal) Has(right authz.Capability) bool {
	if d == nil || d.User == uuid.Nil || (d.Delegated && !authz.CanIssueAgentGrant(d.Role)) {
		return false
	}
	p, err := resolvedPrincipal(d.User, d.Role, customRole{id: d.Custom, revision: d.Revision, retired: d.Retired, stored: d.Grants})
	return err == nil && p.HasCompleteCapability(right)
}

// HasFleetWide reports whether the delivery principal holds right on an
// unrestricted (fleet-wide) assignment. Callers supply restricted from the
// delivery query's scope check so delivery stays compatible with predecessor
// schemas while step 06 migrates delivery queries together. Owners stay
// fleet-wide; group-limited non-Owner assignments return false.
func (d *DeliveryPrincipal) HasFleetWide(right authz.Capability, restricted bool) bool {
	if d == nil || d.User == uuid.Nil || (d.Delegated && !authz.CanIssueAgentGrant(d.Role)) {
		return false
	}
	if restricted && !authz.IsStructuralOwner(d.Role) {
		return false
	}
	p, err := resolvedPrincipal(d.User, d.Role, customRole{id: d.Custom, revision: d.Revision, retired: d.Retired, stored: d.Grants})
	return err == nil && p.HasCompleteCapability(right)
}
