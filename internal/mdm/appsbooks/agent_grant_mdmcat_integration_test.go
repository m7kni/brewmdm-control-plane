package appsbooks

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// TestMdmcatAgentGrantReplacesAssignment covers the group assignment edit for
// an admitted agent grant: it matches the issuing Owner's browser edit, is
// attributed to its exact use, and is refused by the service's own recheck
// once the grant is revoked, its issuer demoted or its issuer disabled.
func TestMdmcatAgentGrantReplacesAssignment(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	f.freshen(t)
	if _, err := f.record(f.observe(t, false, time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC))); err != nil {
		t.Fatal(err)
	}
	tokens, err := apitoken.NewService(f.h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	unit := f.unit.ID
	admit := func(issuer auth.Session) (auth.Session, apitoken.Actor, apitoken.Minted) {
		t.Helper()
		minted, err := tokens.Mint(f.ctx, issuer, apitoken.MintInput{Name: "mdmcat " + uuid.NewString()[:8], Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		actor, err := tokens.AdmitAgent(f.ctx, minted.Secret, "PUT /api/v1/mdm/apps-catalogue/assignments")
		if err != nil {
			t.Fatal(err)
		}
		return auth.Session{UserID: actor.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(actor.TokenID), UseID: actor.UseID, Capability: authz.OperationsCreate}}, actor, minted
	}
	rows := func() string {
		var out string
		if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM mdm_apps_books_group_assignments)||'/'||(SELECT count(*) FROM mdm_apps_books_group_assignments WHERE removed_at IS NOT NULL)||'/'||(SELECT count(*) FROM api_agent_resource_effects)`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	browserGroup, agentGroup := f.seedGroup(t, "Browser group"), f.seedGroup(t, "Agent group")
	if err := f.service.ReplaceAssignment(f.ctx, f.session, unit, "opaque-id", "STDQ", []string{browserGroup.String()}); err != nil {
		t.Fatalf("browser Owner: %v", err)
	}
	session, actor, _ := admit(f.session)
	ctx := audit.WithAgentUse(auth.WithAdmittedAgent(f.ctx, session), actor.UseID)
	if err := f.service.ReplaceAssignment(ctx, session, unit, "opaque-id", "STDQ", []string{browserGroup.String(), agentGroup.String()}); err != nil {
		t.Fatalf("agent: %v", err)
	}
	var by string
	if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT assigned_by_user_id::text FROM mdm_apps_books_group_assignments WHERE group_id=$1 AND removed_at IS NULL`, agentGroup).Scan(&by); err != nil || by != f.session.UserID {
		t.Fatalf("agent assignment actor %q (%v), want the issuing Owner", by, err)
	}
	var resource string
	if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT resource_id::text FROM api_agent_resource_effects WHERE use_event_id=$1`, actor.UseID).Scan(&resource); err != nil || resource != unit {
		t.Fatalf("effect attributed to %q (%v), want unit %s", resource, err, unit)
	}

	// Revoked after admission: the same use is refused and nothing changes.
	revokedSession, revoked, _ := admit(f.session)
	revokedCtx := audit.WithAgentUse(auth.WithAdmittedAgent(f.ctx, revokedSession), revoked.UseID)
	if err := tokens.Revoke(f.ctx, f.session, revoked.TokenID); err != nil {
		t.Fatal(err)
	}
	before := rows()
	if err := f.service.ReplaceAssignment(revokedCtx, revokedSession, unit, "opaque-id", "STDQ", nil); !errors.Is(err, ErrAssignmentForbidden) {
		t.Fatalf("revoked grant: %v", err)
	}
	if after := rows(); after != before {
		t.Fatalf("revoked grant changed rows: %s -> %s", before, after)
	}

	// A demoted (below Admin) or disabled issuer ends the grant (issue #89).
	for _, loss := range []string{"UPDATE access_assignments SET role='operator' WHERE user_id=$1", "UPDATE users SET state='disabled' WHERE id=$1"} {
		other := newCatalogueStoreFixture(t)
		other.freshen(t)
		otherTokens, err := apitoken.NewService(other.h.ApplicationPool())
		if err != nil {
			t.Fatal(err)
		}
		minted, err := otherTokens.Mint(other.ctx, other.session, apitoken.MintInput{Name: "mdmcat loss", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		lost, err := otherTokens.AdmitAgent(other.ctx, minted.Secret, "PUT /api/v1/mdm/apps-catalogue/assignments")
		if err != nil {
			t.Fatal(err)
		}
		lostSession := auth.Session{UserID: lost.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(lost.TokenID), UseID: lost.UseID, Capability: authz.OperationsCreate}}
		if _, err := other.h.MigrationPool().Exec(other.ctx, loss, other.session.UserID); err != nil {
			t.Fatal(err)
		}
		if err := other.service.ReplaceAssignment(audit.WithAgentUse(auth.WithAdmittedAgent(other.ctx, lostSession), lost.UseID), lostSession, other.unit.ID, "opaque-id", "STDQ", nil); !errors.Is(err, ErrAssignmentForbidden) {
			t.Fatalf("%s: %v", loss, err)
		}
	}
}
