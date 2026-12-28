package schedule

import (
	"context"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/vettedcommand"
)

type settlementAuditProbe struct {
	appender audit.Appender
	calls    int
}

func (probe *settlementAuditProbe) Append(ctx context.Context, tx audit.Transaction, entry audit.Entry) error {
	probe.calls++
	return probe.appender.Append(ctx, tx, entry)
}

func TestRunNextDueSettlesAllSavedChecksBeforeWriting(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	harness := startScheduleSchema(t)
	owner := seedScheduleSession(ctx, t, harness, "owner")
	ready := seedScheduleEndpoint(ctx, t, harness, owner.UserID)
	waiting := seedScheduleEndpoint(ctx, t, harness, owner.UserID)
	refused := seedScheduleEndpoint(ctx, t, harness, owner.UserID)
	seedScheduleEndpointAuthority(ctx, t, harness, ready)
	seedScheduleEndpointAuthority(ctx, t, harness, waiting)
	seedScheduleEffectivePolicy(ctx, t, harness, owner.UserID, ready)
	// waiting has a usable key but no effective bundle; refused has no active key.
	pool := harness.ApplicationPool()
	probe := &settlementAuditProbe{appender: audit.NewPostgresAppender()}
	commands := command.NewStore(pool, probe)
	service := newScheduleService(t, harness)
	service.commands = commands
	checks := vettedcommand.NewService(pool, commands)
	if err := service.SetSavedCheckMaterializer(checks); err != nil {
		t.Fatal(err)
	}
	// The scheduler reads checks by ID. Keep a runnable check first to spot
	// premature invocation writes, then interchange the other two targets.
	checkIDs := []string{"00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002", "00000000-0000-4000-8000-000000000003"}
	for _, id := range checkIDs {
		if _, err := pool.Exec(ctx, `INSERT INTO vetted_commands(id,name,description,subcommand,created_by_user_id,created_at)
			VALUES ($1,$1::uuid::text,'synthetic check','doctor',$2,clock_timestamp())`, id, owner.UserID); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO vetted_command_default_targets(vetted_command_id,endpoint_id) VALUES ($1,$2)`, id, ready); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name, second, third, state, reason string
		complete                           func(*testing.T, context.Context, string)
	}{
		{"waiting-before-refused", waiting, refused, "failed", "materialization-conflict", nil},
		{"refused-before-waiting", refused, waiting, "failed", "materialization-conflict", nil},
		{"cancel-while-waiting", waiting, ready, "pending", "", func(t *testing.T, dispatchCtx context.Context, id string) {
			cancelled, err := service.Cancel(ctx, owner, id, "cancel-waiting-schedule")
			if err != nil || cancelled.State != "cancelled" {
				t.Fatalf("Cancel() = (%#v, %v), want cancellation", cancelled, err)
			}
			forceScheduleDue(ctx, t, harness, id)
			if worked, err := service.RunNextDue(dispatchCtx); err != nil || worked {
				t.Fatalf("RunNextDue() after cancellation = (%t, %v), want no work", worked, err)
			}
			assertTerminalSchedule(ctx, t, harness, id, "cancelled", "cancelled")
			assertScheduleOperationEffects(ctx, t, harness, id, 0, 0)
		}},
		{"retry-after-policy-arrives", waiting, ready, "pending", "", func(t *testing.T, dispatchCtx context.Context, id string) {
			if _, err := pool.Exec(ctx, `INSERT INTO policy_effective_bundles
				(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest)
				VALUES ($1,1,1,1,clock_timestamp(),$2,$3,$4,$5)`, waiting, scheduleDigest("waiting-effective"), scheduleDigest("waiting-envelope"), []byte("transport"), scheduleDigest("waiting-transport")); err != nil {
				t.Fatal(err)
			}
			forceScheduleDue(ctx, t, harness, id)
			if worked, err := service.RunNextDue(dispatchCtx); err != nil || !worked {
				t.Fatalf("RunNextDue() after policy arrives = (%t, %v), want materialisation", worked, err)
			}
			loaded, err := loadScheduleByID(ctx, harness, id)
			if err != nil || loaded.State != "materialized" || loaded.OperationID == nil {
				t.Fatalf("retried schedule = (%#v, %v), want materialised operation", loaded, err)
			}
			var receiptOperation string
			if err := pool.QueryRow(ctx, `SELECT operation_id FROM operation_schedule_materialization_receipts WHERE schedule_id=$1 AND outcome='materialized'`, id).Scan(&receiptOperation); err != nil || receiptOperation != *loaded.OperationID {
				t.Fatalf("materialised receipt operation = (%q, %v), want %s", receiptOperation, err, *loaded.OperationID)
			}
			var runs, targets, waitingTargets int
			if err := pool.QueryRow(ctx, `SELECT count(DISTINCT runs.id),count(targets.endpoint_id),count(*) FILTER (WHERE targets.endpoint_id=$2)
				FROM vetted_command_runs runs JOIN command_targets targets ON targets.invocation_id=runs.command_invocation_id
				WHERE runs.schedule_id=$1 AND runs.trigger='scheduled' AND targets.state='queued'`, id, waiting).Scan(&runs, &targets, &waitingTargets); err != nil || runs != len(checkIDs) || targets != len(checkIDs) || waitingTargets != 1 {
				t.Fatalf("retried saved checks runs=%d, queued targets=%d, recovered target=%d, err=%v", runs, targets, waitingTargets, err)
			}
			if worked, err := service.RunNextDue(dispatchCtx); err != nil || worked {
				t.Fatalf("RunNextDue() after materialisation = (%t, %v), want no work", worked, err)
			}
			assertScheduleOperationEffects(ctx, t, harness, id, 1, 1)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			created := createPendingSchedule(ctx, t, service, owner, ready, "settlement-"+tc.name)
			probe.calls = 0
			t.Cleanup(func() {
				if _, err := harness.MigrationPool().Exec(ctx, `UPDATE operation_schedules SET not_before=not_after-interval '1 second' WHERE id=$1 AND state='pending'`, created.ID); err != nil {
					t.Error(err)
				}
			})
			for i, endpoint := range []string{ready, tc.second, tc.third} {
				if _, err := harness.MigrationPool().Exec(ctx, `UPDATE vetted_command_default_targets SET endpoint_id=$2 WHERE vetted_command_id=$1`, checkIDs[i], endpoint); err != nil {
					t.Fatal(err)
				}
				if err := checks.AssociateSchedule(ctx, owner, checkIDs[i], created.ID); err != nil {
					t.Fatal(err)
				}
			}
			forceScheduleDue(ctx, t, harness, created.ID)
			due, err := loadScheduleByID(ctx, harness, created.ID)
			if err != nil {
				t.Fatalf("load due schedule: %v", err)
			}
			dispatchCtx := auth.NewDeliveryFixture(t)(ctx)
			if worked, err := service.RunNextDue(dispatchCtx); err != nil || !worked {
				t.Fatalf("RunNextDue() = (%t, %v), want settled work", worked, err)
			}
			loaded, err := loadScheduleByID(ctx, harness, created.ID)
			if err != nil || loaded.State != tc.state || loaded.OperationID != nil {
				t.Fatalf("schedule = (%#v, %v), want %s without operation", loaded, err, tc.state)
			}
			if tc.reason != "" {
				assertTerminalSchedule(ctx, t, harness, created.ID, tc.state, tc.reason)
				assertScheduleOperationEffects(ctx, t, harness, created.ID, 0, 1)
				var outcome, reason string
				if err := pool.QueryRow(ctx, `SELECT outcome,reason FROM operation_schedule_materialization_receipts WHERE schedule_id=$1`, created.ID).Scan(&outcome, &reason); err != nil || outcome != tc.state || reason != tc.reason {
					t.Errorf("receipt = (%q, %q, %v), want (%q, %q)", outcome, reason, err, tc.state, tc.reason)
				}
			} else {
				assertScheduleOperationEffects(ctx, t, harness, created.ID, 0, 0)
				if loaded.TerminalAt != nil || loaded.TerminalReason != nil || !loaded.NotBefore.After(due.NotBefore) || !loaded.NotBefore.Before(loaded.NotAfter) || !loaded.NotAfter.Equal(created.NotAfter) {
					t.Fatalf("pending schedule = %#v, want retry within original window", loaded)
				}
			}
			var invocations int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM command_invocations`).Scan(&invocations); err != nil || invocations != 0 || probe.calls != 0 {
				t.Fatalf("command invocations=%d, attempted creation audit writes=%d, err=%v; want no writes", invocations, probe.calls, err)
			}
			if tc.complete != nil {
				tc.complete(t, dispatchCtx, created.ID)
			}
		})
	}
}
