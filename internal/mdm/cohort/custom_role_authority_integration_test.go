package cohort

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestCustomRoleCohortPublication(t *testing.T) {
	t.Parallel()
	s, h, owner, request, _ := publicationFixture(t)
	ctx := t.Context()
	reader := cohortSession(t, h, "operator")
	persistCohortCustomRole(t, h, owner, reader, authz.OperationsRead)
	preview, err := s.Preview(ctx, reader, request)
	if err != nil {
		t.Fatal(err)
	}
	if preview.SourceRevisionID != "" {
		t.Fatal("operations-only reader received a library revision")
	}
	choices, err := s.Choices(ctx, reader)
	if err != nil || len(choices.Sources) == 0 {
		t.Fatalf("read assignment sources: %v", err)
	}
	for _, source := range choices.Sources {
		if source.RevisionID != "" || source.UpdatedAt != nil {
			t.Fatal("operations-only reader received library revision details")
		}
	}
	if _, err = s.Publish(ctx, reader, preview.ID, ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("publish without operations.create = %v, want forbidden", err)
	}

	publisher := cohortSession(t, h, "operator")
	persistCohortCustomRole(t, h, owner, publisher, authz.OperationsRead, authz.OperationsCreate)
	issuance, _ := seedIssuance(t, h, owner, "cohort-custom-role-"+uuid.NewString())
	if err = AnnotateProfileRole(ctx, s.pool, publisher, issuance, "server"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("custom publisher profile role annotation = %v, want forbidden", err)
	}
	preview, err = s.Preview(ctx, publisher, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Publish(ctx, publisher, preview.ID, "Synthetic override reason"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("custom publisher override = %v, want forbidden", err)
	}
	publication, err := s.Publish(ctx, publisher, preview.ID, "")
	if err != nil || publication.Pending != 1 {
		t.Fatalf("publish with operations.create = %+v, %v, want one pending item", publication, err)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_cohort_publications WHERE id=$1 AND actor_user_id=$2 AND override_reason IS NULL`, publication.ID, publisher.UserID); got != 1 {
		t.Fatalf("publication with custom actor and no override = %d, want 1", got)
	}
}

func TestCustomRoleCohortWithdrawal(t *testing.T) {
	t.Parallel()
	s, h, owner, request, enrolment := publicationFixture(t)
	ctx := t.Context()
	s.WithMaterializer(Materializer{Declarations: declarative.NewPostgresEngine(s.pool, false)})
	_, item := acceptRegression(t, s, owner, request, "")
	if err := s.MaterialiseOne(ctx, item); err != nil {
		t.Fatal(err)
	}
	w, err := newTestWithdrawer(s)
	if err != nil {
		t.Fatal(err)
	}
	withdrawalFor := func(actor auth.Session) WithdrawalRequest {
		t.Helper()
		preview, err := s.Preview(ctx, actor, request)
		if err != nil {
			t.Fatal(err)
		}
		input := WithdrawalRequest{DeclarationID: request.Workloads[0].SourceID, PreviewID: preview.ID}
		view, err := w.PreviewWithdrawal(ctx, actor, input)
		if err != nil || view.Targets != (WithdrawalCounts{Cohort: 1}) {
			t.Fatalf("withdrawal preview = %+v, %v, want one cohort target", view, err)
		}
		input.SetToken = view.SetToken
		return input
	}

	reader := cohortSession(t, h, "operator")
	persistCohortCustomRole(t, h, owner, reader, authz.OperationsRead)
	if _, err = w.WithdrawAll(ctx, reader, withdrawalFor(reader), "custom-reader-withdrawal"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("withdrawal without operations.create = %v, want forbidden", err)
	}
	operator := cohortSession(t, h, "operator")
	persistCohortCustomRole(t, h, owner, operator, authz.OperationsRead, authz.OperationsCreate)
	result, err := w.WithdrawAll(ctx, operator, withdrawalFor(operator), "custom-operator-withdrawal")
	if err != nil || result.PublicationID == nil || result.Withdrawn != (WithdrawalCounts{Cohort: 1}) {
		t.Fatalf("withdrawal with operations.create = %+v, %v, want one withdrawn cohort target", result, err)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_configuration_withdrawal_receipts WHERE id=$1 AND actor_user_id=$2 AND publication_id=$3`, result.ReceiptID, operator.UserID, *result.PublicationID); got != 1 {
		t.Fatalf("withdrawal receipt with custom actor = %d, want 1", got)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_cohort_target_heads WHERE enrolment_id=$1 AND workload_id=$2 AND NOT desired_present`, enrolment, request.Workloads[0].ID); got != 1 {
		t.Fatalf("withdrawn cohort head = %d, want 1", got)
	}
}

func TestCustomRoleCohortMaterialisation(t *testing.T) {
	t.Parallel()
	s, h, request, enrolment, item, _ := acceptedCustomCohortItem(t)
	if err := s.MaterialiseOne(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	assertCustomCohortEffect(t, h, request, enrolment, item, "materialised", 1)
}

func TestCustomRoleCohortConcurrentRevocation(t *testing.T) {
	t.Parallel()
	s, h, request, enrolment, item, role := acceptedCustomCohortItem(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	editor, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = editor.Rollback(ctx) }()
	var locked uuid.UUID
	if err = editor.QueryRow(ctx, `SELECT id FROM custom_roles WHERE id=$1 FOR NO KEY UPDATE`, role).Scan(&locked); err != nil {
		t.Fatal(err)
	}
	if _, err = editor.Exec(ctx, `UPDATE custom_roles SET revision=revision+1, updated_at=clock_timestamp() WHERE id=$1`, role); err != nil {
		t.Fatal(err)
	}
	if _, err = editor.Exec(ctx, `DELETE FROM custom_role_capabilities WHERE role_id=$1 AND capability=$2`, role, authz.OperationsCreate); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	var workerErr error
	go func() {
		defer close(done)
		workerErr = s.MaterialiseOne(ctx, item)
	}()
	defer func() {
		cancel()
		<-done
	}()
	// Commit only once PostgreSQL confirms the worker is waiting on the edit.
	// This distinguishes a fresh post-wait read from a stale pre-wait snapshot.
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked bool
		if err = h.MigrationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid)))`, editor.Conn().PgConn().PID()).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case <-done:
			t.Fatalf("materialisation completed before waiting on the custom role edit: %v", workerErr)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
	if err = editor.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	<-done
	if workerErr != nil {
		t.Fatal(workerErr)
	}
	assertCustomCohortEffect(t, h, request, enrolment, item, "blocked", 0)
}

func acceptedCustomCohortItem(t *testing.T) (*Service, *testdb.Harness, Request, uuid.UUID, string, uuid.UUID) {
	t.Helper()
	s, h, owner, request, enrolment := publicationFixture(t)
	s.WithMaterializer(Materializer{Declarations: declarative.NewPostgresEngine(s.pool, false)})
	actor := cohortSession(t, h, "operator")
	// Accept as a preset so the worker proof is independent of publication.
	_, item := acceptRegression(t, s, actor, request, "")
	role := persistCohortCustomRole(t, h, owner, actor, authz.OperationsRead, authz.OperationsCreate)
	// Delivery uses the accepted credential and current principal, not a live
	// browser session. The positive control must still work after session expiry.
	if _, err := s.pool.Exec(t.Context(), `UPDATE sessions SET idle_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, actor.ID); err != nil {
		t.Fatal(err)
	}
	return s, h, request, enrolment, item, role
}

func assertCustomCohortEffect(t *testing.T, h *testdb.Harness, request Request, enrolment uuid.UUID, item, wantState string, wantEffects int) {
	t.Helper()
	var state string
	var effects int
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT state,(SELECT count(*) FROM mdm_declaration_assignments WHERE enrolment_id=$2 AND declaration_id=$3 AND cohort_workload_id=$4) FROM mdm_cohort_outbox WHERE id=$1`, item, enrolment, request.Workloads[0].SourceID, request.Workloads[0].ID).Scan(&state, &effects); err != nil {
		t.Fatal(err)
	}
	if state != wantState || effects != wantEffects {
		t.Fatalf("outbox state %q, native assignment count %d; want %q, %d", state, effects, wantState, wantEffects)
	}
}

func persistCohortCustomRole(t *testing.T, h *testdb.Harness, creator, actor auth.Session, capabilities ...authz.Capability) uuid.UUID {
	t.Helper()
	ctx := t.Context()
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	role := uuid.New()
	if _, err = tx.Exec(ctx, `INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at)
VALUES($1,$2,1,$3,clock_timestamp(),$3,clock_timestamp())`, role, "cohort-"+role.String(), creator.UserID); err != nil {
		t.Fatal(err)
	}
	for _, capability := range capabilities {
		if _, err = tx.Exec(ctx, `INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,$2)`, role, capability); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = tx.Exec(ctx, `UPDATE access_assignments SET role='custom',custom_role_id=$1 WHERE user_id=$2`, role, actor.UserID); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return role
}
