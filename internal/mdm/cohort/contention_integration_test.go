package cohort

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

// These locks are held by a separate real PostgreSQL transaction. In particular,
// the profile case reaches the prior-assignment read that used to erase SQLSTATE,
// and the receipt cases interrupt after the native effect, not before it.
func TestMaterialisePendingContentionPreservesExactAcceptedWork(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"declaration-lock", "profile-lock", "authority-lock", "receipt-lock", "receipt-context-cancel", "receipt-query-cancel", "dynamic-group-lock", "filevault-document-lock", "filevault-role-lock", "app-receipt-lock"} {
		t.Run(kind, func(t *testing.T) {
			s, h, owner, request, enrolment := publicationFixture(t)
			ctx := t.Context()
			s.WithMaterializer(Materializer{Declarations: declarative.NewPostgresEngine(h.ApplicationPool(), false)})
			var assignment string
			if kind == "profile-lock" {
				s.WithMaterializer(Materializer{Profiles: layercompose.NewAuthoring(h.ApplicationPool(), s.profileValidator, nil)})
				request = Request{Workloads: []Proposal{regressionPPPC(t, s, "Allow")}}
				_, first := acceptRegression(t, s, owner, request, "")
				if err := s.MaterialiseOne(ctx, first); err != nil {
					t.Fatal(err)
				}
				if err := s.pool.QueryRow(ctx, `SELECT assignment_id::text FROM mdm_cohort_native_receipts WHERE outbox_id=$1`, first).Scan(&assignment); err != nil {
					t.Fatal(err)
				}
			}
			switch kind {
			case "dynamic-group-lock":
				contentionGroupClaim(t, s, owner)
			case "filevault-document-lock", "filevault-role-lock":
				contentionFileVaultClaim(t, s, owner, enrolment)
			case "app-receipt-lock":
				request = Request{Workloads: []Proposal{regressionApp(t, s, h, owner, enrolment)}}
			}
			_, item := acceptRegression(t, s, owner, request, "")
			before := materialisationSnapshot(t, s)
			blocker, err := h.MigrationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = blocker.Rollback(ctx) }()
			switch kind {
			case "declaration-lock":
				_, err = blocker.Exec(ctx, `SELECT pg_advisory_xact_lock(('x' || substr(replace($1::uuid::text, '-', ''), 1, 8))::bit(32)::integer, ('x' || substr(replace($1::uuid::text, '-', ''), 9, 8))::bit(32)::integer)`, request.Workloads[0].SourceID)
			case "profile-lock":
				_, err = blocker.Exec(ctx, `SELECT id FROM mdm_layer_assignments WHERE id=$1 FOR UPDATE`, assignment)
			case "authority-lock":
				_, err = blocker.Exec(ctx, `LOCK TABLE mdm_cohort_profile_roles IN ACCESS EXCLUSIVE MODE`)
			case "dynamic-group-lock":
				_, err = blocker.Exec(ctx, `LOCK TABLE managed_endpoints IN ACCESS EXCLUSIVE MODE`)
			case "filevault-document-lock":
				_, err = blocker.Exec(ctx, `LOCK TABLE mdm_profile_documents IN ACCESS EXCLUSIVE MODE`)
			case "filevault-role-lock":
				_, err = blocker.Exec(ctx, `LOCK TABLE mdm_profile_document_payloads IN ACCESS EXCLUSIVE MODE`)
			default:
				_, err = blocker.Exec(ctx, `LOCK TABLE mdm_cohort_native_receipts IN SHARE MODE`)
			}
			if err != nil {
				t.Fatal(err)
			}
			var adapterErr error
			s.materialiseError = func(err error) { adapterErr = err }
			workerCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- s.MaterialisePending(workerCtx) }()
			// Observe the actual blocked backend, not a callback standing in for SQL.
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			var workerPID int
			for workerPID == 0 {
				select {
				case err := <-done:
					t.Fatalf("worker completed before PostgreSQL lock wait: %v", err)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-ticker.C:
					if err := h.MigrationPool().QueryRow(ctx, `SELECT COALESCE((SELECT pid FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)) LIMIT 1),0)`, blocker.Conn().PgConn().PID()).Scan(&workerPID); err != nil {
						t.Fatal(err)
					}
				}
			}
			switch kind {
			case "receipt-context-cancel":
				cancel()
			case "receipt-query-cancel":
				var cancelled bool
				if err := s.pool.QueryRow(ctx, `SELECT pg_cancel_backend($1)`, workerPID).Scan(&cancelled); err != nil || !cancelled {
					t.Fatalf("cancel real blocked statement: %v %v", cancelled, err)
				}
			}
			err = <-done
			if kind == "receipt-context-cancel" {
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("cancelled maintenance error=%v", err)
				}
			} else if err != nil {
				t.Fatalf("ordinary contention escaped maintenance: %v", err)
			}
			// Release the external lock only after the attempted pass has returned.
			if err := blocker.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			var state string
			if err := s.pool.QueryRow(ctx, `SELECT state FROM mdm_cohort_outbox WHERE id=$1`, item).Scan(&state); err != nil || state != "pending" {
				t.Fatalf("contended accepted item state=%s, want pending; adapter error=%v; query error=%v", state, adapterErr, err)
			}
			assertMaterialisationSnapshot(t, s, before)
			if kind == "dynamic-group-lock" && (!errors.Is(adapterErr, groups.ErrUnavailable) || adapterErr.Error() != groups.ErrUnavailable.Error()) {
				t.Fatalf("group read lost opaque domain contract: %v", adapterErr)
			}
			if (kind == "filevault-document-lock" || kind == "filevault-role-lock") && (errors.Is(adapterErr, profiles.ErrInvalidProfile) || adapterErr.Error() != "FileVault source read unavailable") {
				t.Fatalf("interrupted FileVault read must not become an invalid-source verdict or expose SQL: %v", adapterErr)
			}
			if kind != "receipt-context-cancel" && kind != "authority-lock" {
				code := "55P03"
				if kind == "receipt-query-cancel" {
					code = "57014"
				}
				var pgErr *pgconn.PgError
				if !errors.As(adapterErr, &pgErr) || pgErr.Code != code {
					t.Fatalf("lost SQLSTATE %s: %v", code, adapterErr)
				}
			}
			// No in-call retry: only this later ordinary pass may complete the item.
			if err := s.MaterialisePending(ctx); err != nil {
				t.Fatal(err)
			}
			var exactReceipt bool
			if err := s.pool.QueryRow(ctx, `SELECT o.state,EXISTS(SELECT 1 FROM mdm_cohort_native_receipts n JOIN mdm_cohort_target_heads h ON h.native_receipt_id=n.id WHERE n.outbox_id=o.id AND h.authority_outbox_id=o.id AND h.effective_revision_id=o.revision_id AND h.authentication_generation=o.authentication_generation AND h.desired_present=o.desired_present AND (EXISTS(SELECT 1 FROM mdm_declaration_assignments a WHERE n.kind='declaration' AND a.id=n.assignment_id AND a.declaration_id=n.declaration_id AND a.enrolment_id=n.enrolment_id AND a.cohort_workload_id=n.workload_id) OR EXISTS(SELECT 1 FROM mdm_layer_assignments a WHERE n.kind='profile' AND a.id=n.assignment_id AND a.current_revision=n.assignment_revision AND a.enrolment_id=n.enrolment_id AND a.cohort_workload_id=n.workload_id) OR EXISTS(SELECT 1 FROM mdm_enterprise_application_deliveries d JOIN mdm_commands c ON c.command_uuid=d.command_uuid JOIN mdm_enrolment_queue q ON q.command_id=c.id WHERE n.kind='app' AND d.id=n.delivery_id AND d.enrolment_id=n.enrolment_id AND c.id=n.command_id AND q.id=n.queue_id AND q.enrolment_id=n.enrolment_id))) FROM mdm_cohort_outbox o WHERE o.id=$1`, item).Scan(&state, &exactReceipt); err != nil || state != "materialised" || !exactReceipt {
				t.Fatalf("later ordinary pass state=%s exact receipt=%v err=%v", state, exactReceipt, err)
			}
		})
	}
}

func materialisationSnapshot(t *testing.T, s *Service) map[string][]byte {
	t.Helper()
	result := map[string][]byte{}
	// Full rows include timestamps, reasons, immutable grant/body identity and
	// prior native custody. Comparing counts alone would miss partial mutations.
	for _, table := range []string{
		"mdm_cohort_outbox", "mdm_cohort_target_heads", "mdm_cohort_desired_revisions", "mdm_cohort_publications", "mdm_cohort_native_receipts", "mdm_cohort_source_movements",
		"mdm_declarations", "mdm_declaration_revisions", "mdm_declaration_assignments", "mdm_enrolment_declaration_manifests", "mdm_declaration_status_ingest",
		"mdm_profiles", "mdm_layer_assignments", "mdm_layer_assignment_revisions", "mdm_layer_triggers",
		"mdm_profile_documents", "mdm_profile_document_revisions", "mdm_profile_document_payloads",
		"mdm_commands", "mdm_enrolment_queue", "mdm_enterprise_application_deliveries",
	} {
		var raw []byte
		if err := s.pool.QueryRow(t.Context(), fmt.Sprintf(`SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]'::jsonb) FROM %s r`, table)).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		result[table] = raw
	}
	return result
}

func assertMaterialisationSnapshot(t *testing.T, s *Service, before map[string][]byte) {
	t.Helper()
	after := materialisationSnapshot(t, s)
	for table, want := range before {
		if !bytes.Equal(want, after[table]) {
			t.Errorf("failed transaction changed %s: before=%s after=%s", table, want, after[table])
		}
	}
}
