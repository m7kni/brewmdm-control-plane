package cohort

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

func TestAgentWithdrawalRequiresAndAttributesExactDeadlineAcknowledgement(t *testing.T) {
	t.Parallel()
	f := newDirectDeadlineFixture(t)
	ctx := t.Context()
	actor := seedIssuedGrant(t, f.h, f.owner.UserID)
	useCtx := audit.WithAgentUse(auth.WithAdmittedAgent(ctx, actor), actor.AgentGrant.UseID)
	request := WithdrawalRequest{DeclarationID: f.earlier.String(), PreviewID: f.cohortPreview(t, f.owner, f.earlier)}
	view, err := f.withdrawer.PreviewWithdrawal(ctx, f.owner, request)
	if err != nil {
		t.Fatal(err)
	}
	request.SetToken = view.SetToken
	const key = "withdraw-agent-deadline-key"
	var conflict *updateenforcement.Conflict
	if _, err := f.withdrawer.WithdrawAll(useCtx, actor, request, key); !errors.As(err, &conflict) || len(conflict.Required) != 1 {
		t.Fatalf("unacknowledged agent withdrawal: %v, want exact deadline conflict", err)
	}
	assertNothingWithdrawn(ctx, t, f.h, f.earlier)
	request.DeadlineAcknowledgements = f.acknowledgements(conflict.Required, conflict.MutationFingerprint)
	result, err := f.withdrawer.WithdrawAll(useCtx, actor, request, key)
	if err != nil || result.Withdrawn != (WithdrawalCounts{Direct: 1}) {
		t.Fatalf("acknowledged agent withdrawal: %+v (%v)", result, err)
	}
	if n := withdrawalCount(ctx, t, f.h, `SELECT count(*) FROM mdm_update_deadline_acknowledgements WHERE agent_use_id=$1 AND session_id IS NULL AND actor_user_id=$2 AND mutation_fingerprint=$3 AND enrolment_id=$4 AND before_deadline=$5 AND after_deadline=$6`, actor.AgentGrant.UseID, actor.UserID, conflict.MutationFingerprint, f.device, conflict.Required[0].Before, conflict.Required[0].After); n != 1 {
		t.Fatalf("exact attributed acknowledgement rows: %d, want 1", n)
	}
}

func TestAgentWithdrawAllAttributesDirectAndCohortTargets(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		mixed       bool
		materialise bool
	}{
		{name: "direct"},
		{name: "direct-and-cohort", mixed: true},
		{name: "direct-and-materialised-cohort", mixed: true, materialise: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mixed := tc.mixed
			service, h, owner, proposal, cohortDevice := publicationFixture(t)
			ctx, pool := t.Context(), h.ApplicationPool()
			engine := declarative.NewPostgresEngine(pool, false)
			service.WithMaterializer(Materializer{Declarations: engine})
			w, err := newTestWithdrawer(service)
			if err != nil {
				t.Fatal(err)
			}
			declaration := uuid.MustParse(proposal.Workloads[0].SourceID)
			var initialItem string
			if mixed {
				_, initialItem = acceptRegression(t, service, owner, proposal, "")
			}
			if tc.materialise {
				if err := service.MaterialiseOne(ctx, initialItem); err != nil {
					t.Fatal(err)
				}
				if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2 AND cohort_workload_id=$3`, declaration, cohortDevice, proposal.Workloads[0].ID); got != 1 {
					t.Fatalf("initial cohort assignment count = %d, want one real assignment to withdraw", got)
				}
			}
			direct := withdrawalDevice(t, h, owner, "server")
			if err := engine.Assign(ctx, declaration, direct); err != nil {
				t.Fatal(err)
			}
			preview, err := service.Preview(ctx, owner, proposal)
			if err != nil {
				t.Fatal(err)
			}
			request := WithdrawalRequest{DeclarationID: declaration.String(), PreviewID: preview.ID}
			view, err := w.PreviewWithdrawal(ctx, owner, request)
			if err != nil {
				t.Fatal(err)
			}
			request.SetToken = view.SetToken
			serviceTokens, err := apitoken.NewServiceWithRateLimit(pool, apitoken.RateLimit{Requests: 1000, Window: time.Minute})
			if err != nil {
				t.Fatal(err)
			}
			mint := func() apitoken.Minted {
				t.Helper()
				grant, err := serviceTokens.Mint(ctx, owner, apitoken.MintInput{Name: "withdraw " + uuid.NewString()[:8], Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
				if err != nil {
					t.Fatal(err)
				}
				return grant
			}
			admit := func(grant apitoken.Minted) (context.Context, auth.Session) {
				t.Helper()
				use, err := serviceTokens.AdmitAgent(ctx, grant.Secret, "POST /api/v1/mdm/configuration-withdrawals")
				if err != nil {
					t.Fatal(err)
				}
				actor := auth.Session{UserID: owner.UserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(grant.Token.ID), UseID: use.UseID, Capability: authz.OperationsCreate}}
				return audit.WithAgentUse(auth.WithAdmittedAgent(ctx, actor), use.UseID), actor
			}
			grant, otherGrant := mint(), mint()
			useCtx, agent := admit(grant)
			const key = "delegate-withdraw-key-01"
			stale := request
			stale.SetToken = strings.Repeat("0", 64)
			if _, err := w.WithdrawAll(useCtx, agent, stale, key); !errors.Is(err, ErrConflict) {
				t.Fatalf("stale withdrawal: %v, want conflict", err)
			}
			if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2`, declaration, direct); got != 1 {
				t.Fatal("stale withdrawal changed the direct target")
			}

			// Force the actual effect link to fail, then use a new admission to
			// test that no target, receipt or preview was spent by that attempt.
			if _, err := pool.Exec(ctx, `INSERT INTO api_agent_resource_effects(use_event_id,resource_id) VALUES($1,$2)`, agent.AgentGrant.UseID, uuid.New()); err != nil {
				t.Fatal(err)
			}
			if _, err := w.WithdrawAll(useCtx, agent, request, key); err == nil {
				t.Fatal("withdrawal accepted when its effect link could not be stored")
			}
			useCtx, agent = admit(grant)
			result, err := w.WithdrawAll(useCtx, agent, request, key)
			if err != nil {
				t.Fatalf("delegated withdrawal: %v", err)
			}
			want := WithdrawalCounts{Direct: 1}
			if mixed {
				want.Cohort = 1
			}
			if result.Withdrawn != want || (result.PublicationID != nil) != mixed {
				t.Fatalf("withdrawn targets = %+v, publication = %v", result.Withdrawn, result.PublicationID)
			}
			if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_configuration_withdrawal_receipts r
JOIN api_agent_resource_effects f ON f.resource_id=r.id AND f.use_event_id=r.agent_use_id
JOIN api_token_audit_events u ON u.id=r.agent_use_id AND u.actor_user_id=r.actor_user_id
JOIN api_agent_domain_events d ON d.use_event_id=u.id
JOIN audit_events e ON e.id=d.event_id AND e.subject_id=r.id AND e.actor_user_id=u.actor_user_id
LEFT JOIN mdm_cohort_publications p ON p.id=r.publication_id
WHERE r.id=$1 AND u.id=$2 AND u.actor_token_id=$3 AND u.actor_user_id=$4 AND e.event_type='mdm.configuration.withdrawn'
AND (NOT $5 AND p.id IS NULL OR $5 AND p.agent_use_id=u.id AND p.actor_user_id=u.actor_user_id AND num_nonnulls(p.session_id,p.credential_id,p.oidc_identity_id)=0)`, result.ReceiptID, agent.AgentGrant.UseID, grant.Token.ID, owner.UserID, mixed); got != 1 {
				t.Fatalf("withdrawal joined to %d exact publication, receipt and audit chains", got)
			}
			if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2`, declaration, direct); got != 0 {
				t.Fatal("direct target remains after withdrawal")
			}
			if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_cohort_target_heads WHERE workload_id=$1 AND desired_present`, proposal.Workloads[0].ID); got != 0 {
				t.Fatal("cohort target remains desired after withdrawal")
			}
			if tc.materialise {
				var item, state, reason string
				if err := pool.QueryRow(ctx, `SELECT o.id::text FROM mdm_cohort_outbox o
JOIN mdm_cohort_desired_revisions r ON r.id=o.revision_id
WHERE r.publication_id=$1 AND o.enrolment_id=$2 AND NOT o.desired_present`, *result.PublicationID, cohortDevice).Scan(&item); err != nil {
					t.Fatal(err)
				}
				if err := service.MaterialiseOne(ctx, item); err != nil {
					t.Fatal(err)
				}
				if err := pool.QueryRow(ctx, `SELECT state,reason FROM mdm_cohort_outbox WHERE id=$1`, item).Scan(&state, &reason); err != nil || state != "materialised" {
					t.Fatalf("accepted delegated withdrawal item = %q (%q, %v), want materialised", state, reason, err)
				}
				if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_cohort_native_receipts n
JOIN mdm_cohort_native_receipts prior ON prior.id=n.predecessor_id AND prior.assignment_id=n.assignment_id
JOIN mdm_cohort_target_heads head ON head.native_receipt_id=n.id AND head.authority_outbox_id=n.outbox_id
WHERE n.outbox_id=$1 AND prior.outbox_id=$2 AND n.enrolment_id=$3 AND n.declaration_id=$4 AND n.workload_id=$5
AND n.operation='withdraw' AND NOT head.desired_present
AND NOT EXISTS(SELECT 1 FROM mdm_declaration_assignments WHERE declaration_id=$4 AND enrolment_id=$3)`, item, initialItem, cohortDevice, declaration, proposal.Workloads[0].ID); got != 1 {
					t.Fatalf("found %d matching withdrawal effects removing the original assignment, want one", got)
				}
			}
			replayCtx, replayActor := admit(grant)
			replay, err := w.WithdrawAll(replayCtx, replayActor, request, key)
			if err != nil || replay.ReceiptID != result.ReceiptID {
				t.Fatalf("withdrawal replay receipt = %s (%v), want %s", replay.ReceiptID, err, result.ReceiptID)
			}
			if _, err := w.WithdrawAll(ctx, owner, request, key); !errors.Is(err, ErrConflict) {
				t.Fatalf("browser key replayed the spent preview: %v", err)
			}
			otherCtx, otherActor := admit(otherGrant)
			if _, err := w.WithdrawAll(otherCtx, otherActor, request, key); !errors.Is(err, ErrConflict) {
				t.Fatalf("other credential's key replayed the spent preview: %v", err)
			}
			if err := serviceTokens.Revoke(ctx, owner, grant.Token.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := w.WithdrawAll(replayCtx, replayActor, request, key); !errors.Is(err, ErrForbidden) {
				t.Fatalf("revoked admitted use replay: %v", err)
			}
			cohortSession(t, h, "owner")
			if _, err := h.MigrationPool().Exec(ctx, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, owner.UserID); err != nil {
				t.Fatal(err)
			}
			if _, err := w.WithdrawAll(otherCtx, otherActor, request, key); !errors.Is(err, ErrForbidden) {
				t.Fatalf("demoted issuer's admitted use: %v", err)
			}
		})
	}
}
