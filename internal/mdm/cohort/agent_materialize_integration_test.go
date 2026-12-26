package cohort

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
)

func TestAgentPublicationMaterialisesWithExactStoredAuthority(t *testing.T) {
	t.Parallel()
	s, h, owner, _, enrolment := publicationFixture(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	s.WithMaterializer(Materializer{Profiles: layercompose.NewAuthoring(pool, s.profileValidator, nil)})
	tokens, err := apitoken.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	mint := func(name string) apitoken.Minted {
		t.Helper()
		minted, err := tokens.Mint(ctx, owner, apitoken.MintInput{Name: name, Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return minted
	}
	admit := func(minted apitoken.Minted, route string) (context.Context, auth.Session) {
		t.Helper()
		use, err := tokens.AdmitAgent(ctx, minted.Secret, route)
		if err != nil {
			t.Fatal(err)
		}
		session := auth.Session{UserID: use.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(use.TokenID), UseID: use.UseID, Capability: authz.OperationsCreate}}
		return audit.WithAgentUse(auth.WithAdmittedAgent(ctx, session), use.UseID), session
	}
	grant := mint("cohort publication")
	publish := func(proposal Proposal) (Publication, string, uuid.UUID) {
		t.Helper()
		preview, err := s.Preview(ctx, owner, Request{Workloads: []Proposal{proposal}})
		if err != nil {
			t.Fatal(err)
		}
		useCtx, agent := admit(grant, "POST /api/v1/mdm/cohorts/previews/{previewId}/publish")
		pub, err := s.Publish(useCtx, agent, preview.ID, "")
		if err != nil || pub.Status != "accepted" || pub.Pending != 1 {
			t.Fatalf("delegated publication = %+v (%v), want one accepted pending target", pub, err)
		}
		var item string
		if err := pool.QueryRow(ctx, `SELECT o.id::text FROM mdm_cohort_outbox o
JOIN mdm_cohort_desired_revisions r ON r.id=o.revision_id
WHERE r.publication_id=$1 AND o.enrolment_id=$2 AND o.state='pending'`, pub.ID, enrolment).Scan(&item); err != nil {
			t.Fatal(err)
		}
		return pub, item, agent.AgentGrant.UseID
	}
	profile := regressionPPPC(t, s, "Allow")
	accepted, item, acceptedUse := publish(profile)
	if err := s.MaterialiseOne(ctx, item); err != nil {
		t.Fatal(err)
	}
	var state, reason string
	if err := pool.QueryRow(ctx, `SELECT state,reason FROM mdm_cohort_outbox WHERE id=$1`, item).Scan(&state, &reason); err != nil || state != "materialised" {
		t.Fatalf("accepted delegated profile item = %q (%q, %v), want materialised", state, reason, err)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_cohort_native_receipts n
JOIN mdm_cohort_target_heads head ON head.native_receipt_id=n.id AND head.authority_outbox_id=n.outbox_id
JOIN mdm_cohort_outbox o ON o.id=n.outbox_id AND o.native_id=n.assignment_id AND o.authentication_generation=n.authentication_generation
JOIN mdm_cohort_desired_revisions r ON r.id=o.revision_id AND r.workload_id=n.workload_id
JOIN mdm_cohort_publications p ON p.id=r.publication_id
JOIN api_agent_resource_effects f ON f.use_event_id=p.agent_use_id AND f.resource_id=p.id
JOIN mdm_layer_assignments a ON a.id=n.assignment_id AND a.cohort_workload_id=n.workload_id AND a.enrolment_id=n.enrolment_id
JOIN mdm_layer_assignment_revisions v ON v.assignment_id=a.id AND v.revision=n.assignment_revision AND v.revision=a.current_revision
JOIN mdm_profiles material ON material.id=v.profile_id
JOIN mdm_profiles source ON source.id=$6 AND source.raw_sha256=material.raw_sha256
WHERE n.outbox_id=$1 AND p.id=$2 AND n.enrolment_id=$3 AND n.workload_id=$4 AND p.agent_use_id=$5
AND num_nonnulls(p.session_id,p.credential_id,p.oidc_identity_id)=0 AND v.agent_use_id=p.agent_use_id AND v.actor_session_id IS NULL
AND v.actor_user_id=p.actor_user_id AND n.operation='include' AND v.state='claim'`, item, accepted.ID, enrolment, profile.ID, acceptedUse, profile.SourceID); got != 1 {
		t.Fatalf("found %d matching accepted profile effects, want one without browser attribution", got)
	}

	// A different grant issued by the same Owner can request reconcile, but
	// cannot replace the revoked grant that accepted the pending publication.
	otherGrant := mint("cohort reconcile")
	pendingProfile := regressionPPPCForApp(t, s, "com.example.other", "Allow")
	pending, blockedItem, _ := publish(pendingProfile)
	if err := tokens.Revoke(ctx, owner, grant.Token.ID); err != nil {
		t.Fatal(err)
	}
	useCtx, other := admit(otherGrant, "POST /api/v1/mdm/cohorts/publications/{publicationId}/reconcile")
	view, err := s.ReconcilePublication(useCtx, other, pending.ID)
	if err != nil || view.Blocked != 1 || view.Materialised != 0 {
		t.Fatalf("reconcile with another grant = %+v (%v), want the revoked publication blocked", view, err)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_cohort_outbox o
WHERE o.id=$1 AND o.state='blocked' AND o.native_id IS NULL
AND NOT EXISTS(SELECT 1 FROM mdm_cohort_native_receipts WHERE outbox_id=o.id)
AND NOT EXISTS(SELECT 1 FROM mdm_layer_assignments WHERE cohort_workload_id=$2)
AND EXISTS(SELECT 1 FROM api_agent_resource_effects WHERE use_event_id=$3 AND resource_id=$4)`, blockedItem, pendingProfile.ID, other.AgentGrant.UseID, pending.ID); got != 1 {
		t.Fatal("revoked publication did not stay blocked without a native effect, or reconcile lost its own attribution")
	}
}

// Publishing authorises an app assignment. The publication retains the actor.
func TestAgentCohortApplicationInstallsAsItsOwner(t *testing.T) {
	testPublishedApplication(t, "agent")
}

func TestPublishedApplicationKeepsWorkingAfterPublisherLeaves(t *testing.T) {
	for _, kind := range []string{"disabled agent owner", "disabled browser owner"} {
		t.Run(kind, func(t *testing.T) { testPublishedApplication(t, kind) })
	}
}

func TestPublishApplicationRequiresSoftwareManage(t *testing.T) {
	testPublishedApplication(t, "operator")
}

func testPublishedApplication(t *testing.T, kind string) {
	t.Parallel()
	s, h, owner, _, enrolment := publicationFixture(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	apps, err := appinstall.NewService(pool, "https://console.example.test")
	if err != nil {
		t.Fatal(err)
	}
	input := appinstall.Input{
		EnrolmentID: enrolment.String(), Package: appinstall.Package{
			URL: "https://packages.example.test/policy.pkg", SHA256: sha256.Sum256([]byte("synthetic package")), Size: 17,
		},
		BundleIdentifier: "com.example.policy", ExpectedVersion: "1.0",
	}
	source, err := apps.Create(ctx, owner, input)
	if err != nil {
		t.Fatal(err)
	}
	s.WithMaterializer(Materializer{Applications: apps})
	proposal := Proposal{Workload: Workload{ID: uuid.NewString(), Kind: AppWorkload, Roles: []string{"server"}}, SourceID: source.ID}
	preview, err := s.Preview(ctx, owner, Request{Workloads: []Proposal{proposal}})
	if err != nil {
		t.Fatal(err)
	}
	if kind == "operator" {
		if _, err = h.MigrationPool().Exec(ctx, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, owner.UserID); err != nil {
			t.Fatal(err)
		}
		if _, err = s.Publish(ctx, owner, preview.ID, ""); !errors.Is(err, ErrForbidden) {
			t.Fatalf("publish without software.manage: %v", err)
		}
		return
	}
	actor, useCtx := owner, ctx
	if kind != "disabled browser owner" {
		actor = seedIssuedGrant(t, h, owner.UserID)
		useCtx = audit.WithAgentUse(auth.WithAdmittedAgent(ctx, actor), actor.AgentGrant.UseID)
	}
	pub, err := s.Publish(useCtx, actor, preview.ID, "")
	if err != nil || pub.Status != "accepted" || pub.Pending != 1 {
		t.Fatalf("publication = %+v (%v), want one accepted pending target", pub, err)
	}
	var item string
	if err := pool.QueryRow(ctx, `SELECT o.id::text FROM mdm_cohort_outbox o
JOIN mdm_cohort_desired_revisions r ON r.id=o.revision_id
WHERE r.publication_id=$1 AND o.enrolment_id=$2 AND o.state='pending'`, pub.ID, enrolment).Scan(&item); err != nil {
		t.Fatal(err)
	}
	if kind == "disabled agent owner" || kind == "disabled browser owner" {
		if _, err = h.MigrationPool().Exec(ctx, `UPDATE users SET state='disabled',disabled_at=now() WHERE id=$1`, owner.UserID); err != nil {
			t.Fatal(err)
		}
	}
	var refusal error
	s.materialiseError = func(err error) { refusal = err }
	if err := s.MaterialiseOne(ctx, item); err != nil {
		t.Fatal(err)
	}
	if refusal != nil {
		t.Errorf("application materialisation refusal = %v", refusal)
	}
	var state string
	var deliveries, queued int
	if err := pool.QueryRow(ctx, `SELECT o.state,
(SELECT count(*) FROM mdm_enterprise_application_deliveries d WHERE d.enrolment_id=o.enrolment_id AND d.id<>$2),
(SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=o.enrolment_id AND q.state='queued' AND c.request_type='InstallEnterpriseApplication' AND c.command_uuid<>$3 AND c.agent_use_id IS NULL AND c.requested_by_user_id IS NULL)
FROM mdm_cohort_outbox o WHERE o.id=$1`, item, source.ID, source.CommandUUID).Scan(&state, &deliveries, &queued); err != nil {
		t.Fatal(err)
	}
	if state != "materialised" || deliveries != 1 || queued != 1 {
		t.Errorf("state = %q, new deliveries = %d, new queued installs = %d; want one materialised install", state, deliveries, queued)
	}
}
