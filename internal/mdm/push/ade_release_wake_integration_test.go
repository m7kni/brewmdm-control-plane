package push

import (
	"context"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	mdm "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

func TestADEReleaseWakeSurvivesCampaignExhaustion(t *testing.T) {
	t.Parallel()
	for _, campaign := range []string{"ade-repair", "independent-ordinary", "covered-slow"} {
		t.Run(campaign, func(t *testing.T) {
			f := newRewakeFixture(t)
			f.seedADEHold()
			sweep := checkin.NewHeldReleaseSweeper(f.h.ApplicationPool(), true, false)
			f.poll(mdmcommand.Result{Status: "Idle"}, "lost-reply")
			release := f.enqueueADERelease()
			if campaign == "covered-slow" {
				// Acceptance is before the bound but after the release enqueue.
				// NotNow will remove the newer ordinary wake, not this receipt.
				dispatchDue(t, f.h)
				f.dispatch(true)
			}
			f.notNow()
			f.assertWakes(0)
			f.overdueADEHold()
			switch campaign {
			case "ade-repair":
				f.sweepADE(sweep)
				f.assertWakes(1)
			case "independent-ordinary":
				// Enqueue normally and verify the ADE sweep does not touch this
				// dispatch. Its later claim, not ADE, spends the opportunity.
				dispatchEnqueue(t, f.h, f.id, "independent-wake")
				before := f.dispatchSnapshot()
				f.sweepADE(sweep)
				if after := f.dispatchSnapshot(); before == "" || after != before {
					t.Fatal("ADE sweep changed the independent dispatch")
				}
			case "covered-slow":
				accepted, due := f.deadline()
				f.sweepADE(sweep)
				f.assertWakes(0)
				if a, d := f.deadline(); !a.Equal(accepted) || !d.Equal(due) {
					t.Fatal("ADE sweep reset an existing slow campaign")
				}
			}
			if campaign != "covered-slow" {
				dispatchDue(t, f.h)
				f.dispatch(true)
			}
			_, due := f.deadline()
			f.sweep(due) // real slow promotion at the fixture's receipt deadline
			f.assertWakes(1)
			f.d.send = func(context.Context, dispatchClaim, *PostgresOutcomeRecorder) (Outcome, error) {
				f.calls.Add(1)
				return OutcomeRetry, errors.New("synthetic APNs failure")
			}
			for range dispatchAttemptCap - 1 {
				dispatchDue(t, f.h)
				f.dispatch(true)
				f.assertWakes(1)
			}
			dispatchDue(t, f.h)
			if campaign == "covered-slow" {
				// A stopped process leaves its final claimed lease behind. Make
				// only that deadline elapse and run the actual cap cleanup path.
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				send := f.d.send
				f.d.send = func(ctx context.Context, claim dispatchClaim, recorder *PostgresOutcomeRecorder) (Outcome, error) {
					outcome, err := send(ctx, claim, recorder)
					cancel()
					return outcome, err
				}
				if worked, err := f.d.RunNext(ctx); !worked || err != nil {
					t.Fatalf("final slow lease: worked=%v err=%v", worked, err)
				}
				f.assertWakes(1)
				tag, err := f.h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_push_dispatch SET lease_until=clock_timestamp()-interval '1 second'
WHERE enrolment_id=$1 AND attempts=$2 AND lease_id IS NOT NULL`, f.id, dispatchAttemptCap)
				if err != nil || tag.RowsAffected() != 1 {
					t.Fatalf("expire final leased attempt: rows=%d err=%v", tag.RowsAffected(), err)
				}
			}
			f.dispatch(true)
			// Only the dispatcher's actual cap cleanup removed these rows.
			f.assertWakes(0)
			f.assertNoCampaign()
			f.assertUnofferedRelease(release)
			f.sweepADE(sweep)
			f.sweepADE(checkin.NewHeldReleaseSweeper(f.h.ApplicationPool(), true, false))
			f.assertWakes(0)
			f.dispatch(false)
			if got, want := f.calls.Load(), int32(dispatchAttemptCap+1); got != want {
				t.Fatalf("sender calls=%d want=%d (one acceptance, capped failures)", got, want)
			}
		})
	}
}

func TestADEReleaseWakeIgnoresReceiptForEarlierWork(t *testing.T) {
	t.Parallel()
	f := newRewakeFixture(t)
	f.seedADEHold()
	f.dispatch(true) // receipt cannot cover a release that has not been queued
	accepted, due := f.deadline()
	f.poll(mdmcommand.Result{Status: "Idle"}, "lost-reply")
	release := f.enqueueADERelease()
	f.notNow()
	f.assertWakes(0)
	f.overdueADEHold()
	f.sweepADE(checkin.NewHeldReleaseSweeper(f.h.ApplicationPool(), true, false))
	f.assertWakes(1)
	f.assertUnofferedRelease(release)
	if a, d := f.deadline(); !a.Equal(accepted) || !d.Equal(due) {
		t.Fatal("restoring an uncovered wake changed the earlier receipt")
	}
}

func TestADEReleaseWakeSlowClaimCannotSpendForReplacementHead(t *testing.T) {
	t.Parallel()
	f := newRewakeFixture(t)
	f.seedADEHold()
	f.dispatch(true) // acceptance covers only the original command
	_, due := f.deadline()
	expires := due.Add(time.Minute)
	f.setExpiry("lost-reply", expires)
	f.poll(mdmcommand.Result{Status: "Idle"}, "lost-reply")
	release := f.enqueueADERelease()
	f.notNow() // arm the repair and clear the ordinary dispatch
	f.assertWakes(0)
	f.poll(mdmcommand.Result{Status: "Idle"}, "lost-reply") // in-flight head takes precedence even past the hold bound
	f.overdueADEHold()
	f.sweep(due)
	f.assertWakes(1)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	app := f.h.ApplicationPool()
	cfg := app.Config()
	// Interleave the real expiry statement from another connection after
	// the slow claim has checked coverage, but before it can spend. Advance
	// only the expiry worker's clock, leaving the claim's older time intact.
	parked := false
	cfg.ConnConfig.Tracer = adeClaimLeaseTrace(func(ctx context.Context) {
		rows, err := mdmdb.New(app).ParkExpiredMDMCommands(ctx, pgtype.Timestamptz{Time: expires, Valid: true})
		if err != nil || len(rows) != 1 || rows[0].CommandUuid != "lost-reply" {
			t.Fatalf("expiry did not park exactly the original head: rows=%d err=%v", len(rows), err)
		}
		parked = true
	})
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	f.d.pool = pool
	f.d.send = func(context.Context, dispatchClaim, *PostgresOutcomeRecorder) (Outcome, error) {
		f.calls.Add(1)
		return OutcomeRetry, errors.New("synthetic APNs failure")
	}
	if worked, err := f.d.RunNext(ctx); !worked || err != nil || !parked || f.calls.Load() != 2 {
		t.Fatalf("slow claim: worked=%v err=%v parked=%v sender calls=%d", worked, err, parked, f.calls.Load())
	}
	f.d.pool = app

	// The old campaign has no live covered work. Its failed send cannot
	// leave the new head without the independent ADE repair.
	dispatchDue(t, f.h)
	f.dispatch(true)
	f.assertWakes(0)
	f.assertNoCampaign()
	f.sweepADE(checkin.NewHeldReleaseSweeper(app, true, false))
	f.assertWakes(1)
	f.assertUnofferedRelease(release)
}

type adeClaimLeaseTrace func(context.Context)

func (park adeClaimLeaseTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(data.SQL, "UPDATE mdm_push_dispatch SET lease_id=") {
		park(ctx)
	}
	return ctx
}

func (adeClaimLeaseTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestADEReleaseWakeFencesLateClaim(t *testing.T) {
	t.Parallel()
	f := newRewakeFixture(t)
	f.seedADEHold()
	f.poll(mdmcommand.Result{Status: "Idle"}, "lost-reply")
	release := f.enqueueADERelease()
	dispatchDue(t, f.h)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	entered, finish := make(chan struct{}), make(chan struct{})
	f.d.send = func(ctx context.Context, _ dispatchClaim, _ *PostgresOutcomeRecorder) (Outcome, error) {
		f.calls.Add(1)
		close(entered)
		select {
		case <-finish:
			return OutcomeDelivered, nil
		case <-ctx.Done():
			return OutcomeRetry, ctx.Err()
		}
	}
	done := make(chan error, 1)
	go func() {
		worked, err := f.d.RunNext(ctx)
		if err == nil && !worked {
			err = errors.New("fixture did not claim its wake")
		}
		done <- err
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("dispatcher stopped before claiming: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	f.notNow() // real pre-bound deletion of the claimed dispatch
	f.assertWakes(0)
	// Poll won against a subsequent claim. An old worker's eventual result
	// cannot touch the replacement, even though its numeric generation can
	// repeat; only the exact lease token authorises finish.
	f.dispatch(false)
	f.overdueADEHold()
	f.sweepADE(checkin.NewHeldReleaseSweeper(f.h.ApplicationPool(), true, false))
	f.assertWakes(1)
	before := f.dispatchSnapshot()
	close(finish)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if after := f.dispatchSnapshot(); before == "" || after != before {
		t.Fatal("late finish modified the replacement dispatch")
	}
	f.assertNoCampaign()
	f.assertUnofferedRelease(release)
	if f.calls.Load() != 1 {
		t.Fatal("the old claim must be the only send")
	}
}

// Checkin tests drive real signed ADE provenance. The push tests start with
// that storage precondition to exercise the actual dispatch/receipt lifecycle.
func (f *rewakeFixture) seedADEHold() {
	f.t.Helper()
	migration := f.h.MigrationPool()
	ctx := f.t.Context()
	generation := uuid.New()
	if _, err := migration.Exec(ctx, `UPDATE mdm_devices d SET authentication_generation=$2 FROM mdm_enrolments e WHERE e.id=$1 AND e.device_channel_id=d.device_channel_id`, f.id, generation); err != nil {
		f.t.Fatal(err)
	}
	if _, err := migration.Exec(ctx, `UPDATE mdm_enrolments SET ade=true WHERE id=$1`, f.id); err != nil {
		f.t.Fatal(err)
	}
	if _, err := migration.Exec(ctx, `INSERT INTO mdm_setup_assistant_states(enrolment_id,awaiting_configuration,observed_at,hold_started_at,hold_authentication_generation)
VALUES($1,true,statement_timestamp(),statement_timestamp(),$2)`, f.id, generation); err != nil {
		f.t.Fatal(err)
	}
}

func (f *rewakeFixture) enqueueADERelease() string {
	f.t.Helper()
	id := uuid.NewString()
	if err := f.queue.Enqueue(f.t.Context(), commandorigin.Automatic("fixture"), mdmcommand.QueueCommand{EnrolmentID: f.id, UUID: id,
		RequestType: mdm.DeviceConfiguredRequestType, Raw: []byte("synthetic release"), ExpiresAt: time.Now().Add(24 * time.Hour)}); err != nil {
		f.t.Fatal(err)
	}
	return id
}

func (f *rewakeFixture) overdueADEHold() {
	f.t.Helper()
	if _, err := f.h.MigrationPool().Exec(f.t.Context(), `UPDATE mdm_setup_assistant_states SET hold_started_at=clock_timestamp()-make_interval(secs=>$2) WHERE enrolment_id=$1`, f.id, (mdm.DeviceConfiguredHoldBound + time.Minute).Seconds()); err != nil {
		f.t.Fatal(err)
	}
}

func (f *rewakeFixture) sweepADE(s *checkin.HeldReleaseSweeper) {
	f.t.Helper()
	if err := s.Sweep(f.t.Context()); err != nil {
		f.t.Fatal(err)
	}
}

func (f *rewakeFixture) dispatchSnapshot() string {
	f.t.Helper()
	var snapshot string
	if err := f.h.ApplicationPool().QueryRow(f.t.Context(), `SELECT COALESCE((SELECT to_jsonb(w)::text FROM mdm_push_dispatch w WHERE enrolment_id=$1),'')`, f.id).Scan(&snapshot); err != nil {
		f.t.Fatal(err)
	}
	return snapshot
}

func (f *rewakeFixture) assertUnofferedRelease(id string) {
	f.t.Helper()
	var unoffered bool
	if err := f.h.ApplicationPool().QueryRow(f.t.Context(), `SELECT q.state='queued' AND q.attempts=0 AND c.expires_at>clock_timestamp()
FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.command_uuid=$2`, f.id, id).Scan(&unoffered); err != nil || !unoffered {
		f.t.Fatalf("original release is not live and unoffered: %v", err)
	}
}
