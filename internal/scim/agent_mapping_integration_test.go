package scim

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestAgentMappingLinksDirectoryAssignmentAndRechecksIssuer(t *testing.T) {
	t.Parallel()
	d := newDirectory(t)
	bindSCIMConnection(d.ctx, t, d.h)
	testdb.EnsureIdentity(d.ctx, t, d.h.ApplicationPool(), d.owner)
	person := d.mustUpsert("mapped-person")
	user := d.userOf(person.ID)
	const group = "mapped-team"
	d.members(group, person.ID)
	token := d.token(d.owner, "agent:operations")
	admit := func() (context.Context, auth.Session) {
		use := uuid.New()
		d.exec(`INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at)
 VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],'PUT /api/v1/scim/group-mappings/{externalGroupId}',clock_timestamp())`, use, d.owner, token)
		session := auth.Session{UserID: d.owner.String(), AgentGrant: &auth.AgentGrant{TokenID: token, UseID: use, Capability: authz.IdentityManage}}
		return audit.WithAgentUse(auth.WithAdmittedAgent(d.ctx, session), use), session
	}
	ctx, agent := admit()
	if err := setFleetMapping(ctx, d.svc, agent, group, RoleOperator); err != nil {
		t.Fatalf("eligible agent mapping: %v", err)
	}
	use := agent.AgentGrant.UseID
	// The directory grants the preset, but the use that caused the grant
	// must remain discoverable through the same link as the mapping edit.
	if d.count(`SELECT count(*) FROM access_assignments a
 JOIN audit_events e ON e.id=a.current_role_event_id AND e.subject_id=a.user_id
 JOIN api_agent_domain_events l ON l.event_id=e.id
 JOIN scim_identities s ON s.user_id=a.user_id AND s.connection_id=$3
 WHERE a.user_id=$1 AND a.role='operator' AND a.role_source='scim' AND NOT a.limited
 AND l.use_event_id=$2 AND e.event_type='user.role-assigned' AND e.actor_user_id IS NULL
 AND e.data=jsonb_build_object('source','directory','connectionId',s.connection_id,'identityId',s.oidc_identity_id,'preset','operator')`, user, use, d.connection) != 1 {
		t.Fatal("missing linked directory assignment or incorrect assignment evidence")
	}
	if d.count(`SELECT count(*) FROM audit_events e JOIN api_agent_domain_events l ON l.event_id=e.id
 WHERE l.use_event_id=$1 AND e.actor_user_id=$2 AND e.event_type='scim.group-mapping.set' AND e.data->>'role'='operator'`, use, d.owner) != 1 {
		t.Fatal("mapping edit lost its issuing Owner or agent use")
	}

	// The same credential follows the issuer to Admin without assuming Owner.
	d.exec(`UPDATE access_assignments SET role='admin' WHERE user_id=$1`, d.owner)
	ctx, agent = admit()
	if err := setFleetMapping(ctx, d.svc, agent, group, RoleAdmin); err != nil {
		t.Fatalf("Admin issuer mapping: %v", err)
	}
	d.wantRole(user, "admin")
	if d.count(`SELECT count(*) FROM audit_events e JOIN api_agent_domain_events l ON l.event_id=e.id
 WHERE l.use_event_id=$1 AND e.actor_user_id=$2 AND e.event_type='scim.group-mapping.set' AND e.data->>'role'='admin'`, agent.AgentGrant.UseID, d.owner) != 1 {
		t.Fatal("mapping edit lost its issuing Admin or agent use")
	}
	if _, err := d.svc.RotateBearer(ctx, agent); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("agent rotation: %v", err)
	}

	// Lose the administrative role after admission and preview. The token
	// is still live, so the service must check current issuer authority.
	ctx, agent = admit()
	choice := GroupMappingChoice{Role: RoleAuditor}
	preview, err := d.svc.PreviewGroupMapping(ctx, group, choice)
	if err != nil {
		t.Fatal(err)
	}
	d.exec(`UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, d.owner)
	if err := d.svc.SetGroupMapping(ctx, agent, group, choice, preview.Version); !errors.Is(err, ErrForbidden) {
		t.Fatalf("ineligible agent mapping: %v, want forbidden", err)
	}
	d.wantRole(user, "admin")
	if d.tokenRevoked(token) || d.count(`SELECT count(*) FROM scim_group_role_mappings WHERE connection_id=$1 AND external_group_id=$2 AND role='admin'`, d.connection, group) != 1 || d.count(`SELECT count(*) FROM api_agent_domain_events WHERE use_event_id=$1`, agent.AgentGrant.UseID) != 0 {
		t.Fatal("issuer loss did not refuse the live token without effects")
	}
}
