package mdmreadsuite

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"github.com/m7kni/brewmdm-control-plane/internal/store/retentiondb"
)

func TestMDMDeadlineLifetimeHistoryOutgrowsCohortRules(t *testing.T) {
	t.Parallel()
	g := newUpdateGuardRoutes(t)
	limits, err := adminapi.CohortLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	id := ""
	for version := uint64(1); version <= limits.Rules+1; version++ {
		id = g.mustSave(id, updateEnforcementType, "com.example.history.growth", enforcement(fmt.Sprint(version), "2026-12-01T18:00:00"), g.identity.enrolment)
	}
	// The former rule-cardinality boundary has been passed by real public Saves.
	// A subsequent revision and final withdrawal must still be readable.
	g.mustSave(id, updateEnforcementType, "com.example.history.growth", enforcement(fmt.Sprint(limits.Rules+1), "2026-11-20T18:00:00"))
	response := g.post("/api/v1/mdm/declarations/unassignments", map[string]any{"declarationId": id, "enrolmentId": g.identity.enrolment.String()})
	if response.Code != http.StatusOK {
		t.Fatalf("withdraw after valid lifetime growth: %d %s", response.Code, response.Body.String())
	}
	var floors uint64
	if err = g.harness.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_update_deadline_floors WHERE enrolment_id=$1`, g.identity.enrolment).Scan(&floors); err != nil || floors != limits.Rules+1 {
		t.Fatalf("lifetime history was lost: %d %v", floors, err)
	}
	if code, _ := g.save("", updateEnforcementType, "com.example.history.return", enforcement("1.0", "2026-12-20T18:00:00"), g.identity.enrolment); code != http.StatusConflict {
		t.Fatalf("growth/reset bypass: status=%d", code)
	}
}

func TestMDMDeadlineRefusesProspectivelyUnreadableHistory(t *testing.T) {
	t.Parallel()
	g := newUpdateGuardRoutes(t)
	limits, err := adminapi.CohortLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	// Spread valid retained history across the existing public Save target bound.
	// Each enrolment stays below the old Rules cap, isolating the byte-bound bug.
	ids := []uuid.UUID{g.identity.enrolment}
	for uint64(len(ids)) < limits.Workloads {
		ids = append(ids, g.enrolment(fmt.Sprintf("budget-%d", len(ids))))
	}
	id := g.mustSave("", updateEnforcementType, "com.example.history.budget", enforcement("27.1", "2026-12-01T18:00:00"), ids...)
	tx, err := g.harness.ApplicationPool().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	state, err := updateenforcement.Read(t.Context(), tx, ids)
	_ = tx.Rollback(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var used uint64
	for _, p := range state.Policies {
		used += uint64(len(p.Payload))
	}
	for _, f := range state.Floors {
		used += uint64(len(f.EnrolmentID) + len(f.Version) + len(f.Deadline))
	}
	remaining := checkedCohortDeadlineBudgetInt(t, limits.ResponseBytes-used-1)
	rows := make([][]any, 0)
	perEnrolment := checkedCohortDeadlineBudgetInt(t, limits.Rules/2)
	total := len(ids) * perEnrolment
	for i := 0; i < total; i++ {
		enrolment := ids[i/perEnrolment]
		bytes := remaining / (total - i)
		prefix := fmt.Sprintf("%d", i+100)
		versionBytes := bytes - len(enrolment.String()) - len("2026-12-01T18:00:00")
		if versionBytes < len(prefix) {
			t.Fatal("fixture cannot fit a valid floor")
		}
		version := prefix + strings.Repeat("1", versionBytes-len(prefix))
		rows = append(rows, []any{enrolment, version, "2026-12-01T18:00:00"})
		remaining -= bytes
	}
	if _, err = g.harness.ApplicationPool().CopyFrom(t.Context(), pgx.Identifier{"mdm_update_deadline_floors"}, []string{"enrolment_id", "os_version", "local_deadline"}, pgx.CopyFromRows(rows)); err != nil {
		t.Fatal(err)
	}
	// The current persisted state fits the existing byte budget. Retargeting
	// changes no live cardinality or payload size, but adds lifetime floors.
	if code, _ := g.save(id, updateEnforcementType, "com.example.history.budget", enforcement("27.2", "2026-12-01T18:00:00")); code != http.StatusConflict {
		t.Fatalf("mutation creating unreadable future history status=%d want=409", code)
	}
	var introduced int
	if err = g.harness.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_update_deadline_floors WHERE enrolment_id=ANY($1::uuid[]) AND os_version='27.2'`, ids).Scan(&introduced); err != nil || introduced != 0 {
		t.Fatalf("refused mutation left future floors: %d %v", introduced, err)
	}
	// A same-size revision must remain usable after refusal: no byte-budget wedge.
	g.mustSave(id, updateEnforcementType, "com.example.history.budget", enforcement("27.1", "2026-11-20T18:00:00"))
	var count int
	if err = g.harness.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_update_deadline_floors WHERE enrolment_id=ANY($1::uuid[])`, ids).Scan(&count); err != nil || count != total+len(ids) {
		t.Fatalf("history was pruned: count=%d err=%v", count, err)
	}
}

func deadlineRepairAcknowledgedSave(t *testing.T, g *updateGuardRoutes, key string) (*declarative.OperatorService, declarative.OperatorSaveRequest) {
	t.Helper()
	id := g.mustSave("", updateEnforcementType, "com.example.repair.ack", enforcement("27.1", "2026-12-01T18:00:00"), g.identity.enrolment)
	service := declarative.NewOperatorService(g.harness.ApplicationPool(), audit.NewPostgresAppender(), false)
	request := declarative.OperatorSaveRequest{DeclarationID: id, DeclarationClass: "configuration", DeclarationType: updateEnforcementType, Identifier: "com.example.repair.ack", Payload: []byte(enforcement("27.1", "2026-12-20T18:00:00"))}
	_, err := service.Save(t.Context(), g.identity.session, request, key)
	var conflict *updateenforcement.Conflict
	if !errors.As(err, &conflict) || len(conflict.Required) != 1 {
		t.Fatalf("expected exact extension challenge: %v", err)
	}
	request.DeadlineAcknowledgements = []updateenforcement.Acknowledgement{{Extension: conflict.Required[0], Reason: "Exact repair-fixture maintenance window", MutationFingerprint: conflict.MutationFingerprint}}
	return service, request
}

func TestMDMDeadlineAuditSurvivesExpiredBrowserSessionRetention(t *testing.T) {
	t.Parallel()
	g := newUpdateGuardRoutes(t)
	service, request := deadlineRepairAcknowledgedSave(t, g, "retention-after-exact-approval")
	if _, err := service.Save(t.Context(), g.identity.session, request, "retention-after-exact-approval"); err != nil {
		t.Fatal(err)
	}
	unrelated := uuid.New()
	if _, err := g.harness.ApplicationPool().Exec(t.Context(), `INSERT INTO sessions(id,user_id,scope,oidc_identity_id,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at)
 SELECT $2::uuid,user_id,scope,oidc_identity_id,sha256(convert_to($2::uuid::text,'UTF8')),sha256(convert_to('csrf/'||$2::uuid::text,'UTF8')),statement_timestamp(),statement_timestamp()+interval '1 hour',statement_timestamp()+interval '1 hour' FROM sessions WHERE id=$1`, g.identity.session.ID, unrelated); err != nil {
		t.Fatal(err)
	}
	var before string
	if err := g.harness.ApplicationPool().QueryRow(t.Context(), `SELECT to_jsonb(a)::text FROM mdm_update_deadline_acknowledgements a WHERE session_id=$1`, g.identity.session.ID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	ids := []uuid.UUID{uuid.MustParse(g.identity.session.ID), unrelated}
	var cutoff time.Time
	// Received/expiry values come from one statement-stable DB observation.
	if err := g.harness.ApplicationPool().QueryRow(t.Context(), `UPDATE sessions SET idle_expires_at=statement_timestamp()-interval '1 day',absolute_expires_at=statement_timestamp()-interval '1 day' WHERE id=ANY($1::uuid[]) RETURNING statement_timestamp()`, ids).Scan(&cutoff); err != nil {
		t.Fatal(err)
	}
	var batchSize int32
	if count := len(ids); count <= math.MaxInt32 {
		batchSize = int32(count)
	} else {
		t.Fatal("fixture session count does not fit retention batch size")
	}
	cutoffAt := pgtype.Timestamptz{Time: cutoff, Valid: true}
	var deleted int64
	err := pgx.BeginTxFunc(t.Context(), g.harness.MigrationPool(), pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		queries := retentiondb.New(tx)
		candidates, err := queries.LockExpiredUnreferencedBrowserSessions(t.Context(), retentiondb.LockExpiredUnreferencedBrowserSessionsParams{CutoffAt: cutoffAt, BatchSize: batchSize})
		if err != nil {
			return err
		}
		deleted, err = queries.DeleteRecheckedExpiredUnreferencedBrowserSessions(t.Context(), retentiondb.DeleteRecheckedExpiredUnreferencedBrowserSessionsParams{SessionIds: candidates, CutoffAt: cutoffAt})
		return err
	})
	if err != nil || deleted != int64(len(ids)) {
		t.Fatalf("real browser-session retention after accepted approval deleted=%d err=%v", deleted, err)
	}
	var after string
	if err = g.harness.ApplicationPool().QueryRow(t.Context(), `SELECT to_jsonb(a)::text FROM mdm_update_deadline_acknowledgements a WHERE session_id=$1`, g.identity.session.ID).Scan(&after); err != nil || after != before {
		t.Fatalf("retention altered immutable session attribution: %v", err)
	}
	var remaining int
	if err = g.harness.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM sessions WHERE id=ANY($1::uuid[])`, ids).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("expired session batch retained rows: %d %v", remaining, err)
	}
}

func deadlineRepairEffects(t *testing.T, g *updateGuardRoutes) map[string]string {
	t.Helper()
	rows := map[string]string{}
	for _, table := range []string{"mdm_declarations", "mdm_declaration_revisions", "mdm_declaration_assignments", "mdm_enrolment_declarative_state", "mdm_enrolment_declaration_manifests", "mdm_commands", "mdm_enrolment_queue", "mdm_push_dispatch", "audit_events", "outbox_events", "mdm_declaration_operator_receipts", "mdm_update_deadline_floors", "mdm_update_deadline_acknowledgements"} {
		var snapshot string
		if err := g.harness.MigrationPool().QueryRow(t.Context(), `SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]'::jsonb)::text FROM `+pgx.Identifier{table}.Sanitize()+` r`).Scan(&snapshot); err != nil {
			t.Fatal(err)
		}
		rows[table] = snapshot
	}
	return rows
}

func waitDeadlineRepairCondition(ctx context.Context, t *testing.T, condition func() bool) {
	t.Helper()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if condition() {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
}

func TestMDMDeadlineApprovalRechecksAuthorityAfterOuterWrites(t *testing.T) {
	t.Parallel()
	for _, operation := range []string{"save-audit", "unassign-receipt"} {
		t.Run(operation, func(t *testing.T) {
			// The limit covers building the fixture too, which takes most of 20 seconds on a small CI runner.
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			g := newUpdateGuardRoutes(t)
			key := "deadline-outer-expiry-" + operation
			service, request := deadlineRepairAcknowledgedSave(t, g, key)
			table := "audit_events"
			mutate := func() error { _, err := service.Save(ctx, g.identity.session, request, key); return err }
			if operation == "unassign-receipt" {
				table = "mdm_declaration_operator_receipts"
				g.mustSave("", updateEnforcementType, "com.example.repair.companion", enforcementBuild("27.1", "25B100", "2026-12-20T18:00:00"), g.identity.enrolment)
				_, err := service.Unassign(ctx, g.identity.session, request.DeclarationID, g.identity.enrolment.String(), key)
				var conflict *updateenforcement.Conflict
				if !errors.As(err, &conflict) || len(conflict.Required) != 1 {
					t.Fatalf("withdrawal challenge: %v", err)
				}
				acks := []updateenforcement.Acknowledgement{{Extension: conflict.Required[0], Reason: "Exact withdrawal fixture approval", MutationFingerprint: conflict.MutationFingerprint}}
				mutate = func() error {
					_, err := service.UnassignAcknowledged(ctx, g.identity.session, request.DeclarationID, g.identity.enrolment.String(), key, acks)
					return err
				}
			}
			before := deadlineRepairEffects(t, g)
			blocker, err := g.harness.MigrationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = blocker.Rollback(context.Background()) }()
			if _, err = blocker.Exec(ctx, `LOCK TABLE `+pgx.Identifier{table}.Sanitize()+` IN SHARE MODE`); err != nil {
				t.Fatal(err)
			}
			var expires time.Time
			if err = g.harness.ApplicationPool().QueryRow(ctx, `UPDATE sessions SET idle_expires_at=statement_timestamp()+interval '3 seconds',absolute_expires_at=statement_timestamp()+interval '3 seconds' WHERE id=$1 RETURNING absolute_expires_at`, g.identity.session.ID).Scan(&expires); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- mutate() }()
			blockerPID := blocker.Conn().PgConn().PID()
			waitDeadlineRepairCondition(ctx, t, func() bool {
				var query string
				err := g.harness.AdminPool().QueryRow(ctx, `SELECT query FROM pg_stat_activity WHERE $1::int=ANY(pg_blocking_pids(pid)) AND usename='brewmdm_app'`, blockerPID).Scan(&query)
				if errors.Is(err, pgx.ErrNoRows) {
					return false
				}
				if err != nil {
					t.Fatal(err)
				}
				return strings.Contains(query, table)
			})
			var stillLive bool
			if err = g.harness.MigrationPool().QueryRow(ctx, `SELECT clock_timestamp()<$1`, expires).Scan(&stillLive); err != nil || !stillLive {
				t.Fatalf("authority expired before the causal outer-write wait: %v", err)
			}
			waitDeadlineRepairCondition(ctx, t, func() bool {
				var expired bool
				if err := g.harness.MigrationPool().QueryRow(ctx, `SELECT clock_timestamp()>=$1`, expires).Scan(&expired); err != nil {
					t.Fatal(err)
				}
				return expired
			})
			if err = blocker.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err = <-done; !errors.Is(err, declarative.ErrOperatorForbidden) {
				t.Errorf("approval-bearing %s committed after session expiry during outer write: %v", operation, err)
			}
			if after := deadlineRepairEffects(t, g); !reflect.DeepEqual(before, after) {
				for table, old := range before {
					if after[table] != old {
						t.Errorf("%s survived refused expired approval", table)
					}
				}
			}
			// The refused transaction did not spend the key or approval: refreshing
			// persisted authority permits that same exact pending mutation to succeed.
			if _, err = g.harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET idle_expires_at=statement_timestamp()+interval '1 hour',absolute_expires_at=statement_timestamp()+interval '1 hour' WHERE id=$1`, g.identity.session.ID); err != nil {
				t.Fatal(err)
			}
			if err = mutate(); err != nil {
				t.Fatalf("same-key retry after authority restored: %v", err)
			}
		})
	}
}
