package cohort

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
)

// An agent that reconciles a publication links its use to that publication
// once. The pending profile work the reconcile materialises runs under the
// accepted Owner authority and must not add a second effect row for the same
// use, which would collide on the use's primary key and block the item.
func TestAgentReconcileWithPendingProfileWorkRecordsOneEffect(t *testing.T) {
	t.Parallel()
	s, h, o, _, _ := publicationFixture(t)
	ctx := t.Context()
	profile := regressionPPPC(t, s, "Allow")
	s.WithMaterializer(Materializer{Profiles: layercompose.NewAuthoring(h.ApplicationPool(), s.profileValidator, nil)})
	publication, item := acceptRegression(t, s, o, Request{[]Proposal{profile}}, "")

	tokens, err := apitoken.NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	minted, err := tokens.Mint(ctx, o, apitoken.MintInput{Name: "cohort reconcile", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	actor, err := tokens.AdmitAgent(ctx, minted.Secret, "POST /api/v1/mdm/cohorts/publications/{publicationId}/reconcile")
	if err != nil {
		t.Fatal(err)
	}
	session := auth.Session{UserID: actor.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(actor.TokenID), UseID: actor.UseID, Capability: authz.OperationsCreate}}
	useCtx := audit.WithAgentUse(auth.WithAdmittedAgent(ctx, session), actor.UseID)

	view, err := s.ReconcilePublication(useCtx, session, publication.ID)
	if err != nil || view.Materialised != 1 {
		t.Fatalf("agent reconcile = %+v, %v; want the pending profile materialised", view, err)
	}
	var state string
	if err := h.AdminPool().QueryRow(ctx, `SELECT state FROM mdm_cohort_outbox WHERE id=$1`, item).Scan(&state); err != nil || state != "materialised" {
		t.Fatalf("outbox item state %q (%v), want materialised", state, err)
	}
	var rows int
	var resource string
	if err := h.AdminPool().QueryRow(ctx, `SELECT count(*),COALESCE(min(resource_id::text),'') FROM api_agent_resource_effects WHERE use_event_id=$1`, actor.UseID).Scan(&rows, &resource); err != nil || rows != 1 || resource != publication.ID {
		t.Fatalf("effect rows=%d resource=%q (%v), want one row naming publication %s", rows, resource, err, publication.ID)
	}
}
