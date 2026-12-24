package activationlock_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/activationlock"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// A re-enrolment keeps the device channel's enrolment row
// but rotates its Authenticate generation. Custody must restart, the old
// escrow must stop counting, and the new code must be fetched.
func TestReenrolmentRestartsCustodyAndSupersedesEscrow(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "ios")
	ctx := context.Background()
	rotate := func() {
		t.Helper()
		if _, err := mdmdb.New(f.h.ApplicationPool()).RotateMDMAuthenticationGeneration(ctx, f.device); err != nil {
			t.Fatal(err)
		}
	}
	rotate()
	first := f.generation(t)
	now := time.Now().UTC()
	if _, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), now); err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(f.h.ApplicationPool()).WithActivationLockCustody(f.manager)
	f.deliver(t, queue, "OLDGN-ALBYP-ASS0-C0DE-0000-0001")
	service := f.service()
	if status, err := service.Status(ctx, f.owner, f.enrolment); err != nil || status.Custody != "escrowed" {
		t.Fatalf("first generation status=%+v err=%v", status, err)
	}

	// Inventory reports are independent of custody. Only a boolean report
	// carries an observation time; stored JSON null is still not reported.
	observed := time.Date(2026, time.October, 1, 12, 34, 56, 123456000, time.FixedZone("report", 2*60*60))
	for _, tc := range []struct {
		name, raw string
		reported  bool
		enabled   bool
	}{
		{name: "absent"},
		{name: "enabled", raw: "true", reported: true, enabled: true},
		{name: "disabled", raw: "false", reported: true},
		{name: "null", raw: "null"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.exec(t, `DELETE FROM mdm_inventory_facts WHERE enrolment_id=$1`, f.enrolment)
			if tc.raw != "" {
				f.exec(t, `INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at)
SELECT $1,id,'DeviceInformation','DeviceInformation/QueryResponses/IsActivationLockEnabled',$2::jsonb,$3
FROM mdm_commands WHERE request_type='ActivationLockBypassCode' LIMIT 1`, f.enrolment, tc.raw, observed)
			}
			status, err := service.Status(ctx, f.owner, f.enrolment)
			if err != nil {
				t.Fatal(err)
			}
			if status.Custody != "escrowed" || !status.EscrowCurrent || status.EscrowedAt == nil {
				t.Fatalf("inventory changed custody: %+v", status)
			}
			if !tc.reported {
				if status.ActivationLockEnabled != nil || status.ActivationLockObservedAt != nil {
					t.Fatalf("unreported inventory has state or timestamp: %+v", status)
				}
			} else if status.ActivationLockEnabled == nil || *status.ActivationLockEnabled != tc.enabled ||
				status.ActivationLockObservedAt == nil || !status.ActivationLockObservedAt.Equal(observed) || status.ActivationLockObservedAt.Location() != time.UTC {
				t.Fatalf("boolean inventory state or timestamp changed: %+v", status)
			}
		})
	}

	// Re-enrol through the same channel: disabled, a new Authenticate
	// rotates the generation, then the enrolment is enabled again.
	f.exec(t, `UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, f.enrolment)
	rotate()
	f.exec(t, `UPDATE mdm_enrolments SET enabled=true,token_update_tally=1,topic='com.apple.mgmt.test',push_magic='magic',token_hex='aa' WHERE id=$1`, f.enrolment)

	// Stale custody carries none of the previous window, which belonged to the
	// earlier enrolment.
	if status, err := service.Status(ctx, f.owner, f.enrolment); err != nil || status.Custody != "pending" || status.EscrowCurrent ||
		status.WindowEndsAt != nil || status.MissedAt != nil || status.LastRequestedAt != nil || status.EscrowedAt == nil {
		t.Fatalf("stale generation status=%+v err=%v", status, err)
	}
	// The previous generation's code can still be revealed (it
	// may be the only one), but the response and the audit both say so.
	owner := revealUser{session: f.owner}
	stale, err := f.reveal(t, service, owner, "device_recovery")
	if err != nil || stale.BypassCode != "OLDGN-ALBYP-ASS0-C0DE-0000-0001" || stale.EscrowCurrent {
		t.Fatalf("stale reveal=%+v err=%v", stale, err)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.activation-lock.bypass-code-revealed' AND data->>'escrowGeneration'=$1::text AND data->'escrowCurrent'='false'::jsonb`, first); n != 1 {
		t.Fatalf("stale reveal audits=%d", n)
	}
	if _, err := service.SetPolicy(ctx, f.owner, f.enrolment, true, "albypass-reenrol-0001"); !errors.Is(err, activationlock.ErrConflict) {
		t.Fatalf("allow on a previous-generation escrow: %v", err)
	}
	if _, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_commands WHERE request_type='ActivationLockBypassCode'`); n != 2 {
		t.Fatalf("new generation not fetched: fetches=%d", n)
	}
	if status, err := service.Status(ctx, f.owner, f.enrolment); err != nil || status.Custody != "pending" {
		t.Fatalf("restarted custody status=%+v err=%v", status, err)
	}
	f.deliver(t, queue, "NEWGN-ALBYP-ASS0-C0DE-0000-0002")
	if status, err := service.Status(ctx, f.owner, f.enrolment); err != nil || status.Custody != "escrowed" {
		t.Fatalf("new generation status=%+v err=%v", status, err)
	}
	if _, err := service.SetPolicy(ctx, f.owner, f.enrolment, true, "albypass-reenrol-0002"); err != nil {
		t.Fatalf("allow on the current-generation escrow: %v", err)
	}
	if got, err := f.reveal(t, service, owner, "device_recovery"); err != nil || got.BypassCode != "NEWGN-ALBYP-ASS0-C0DE-0000-0002" || !got.EscrowCurrent {
		t.Fatalf("reveal after re-enrolment=%+v err=%v", got, err)
	}
	second := f.generation(t)
	if second == first {
		t.Fatal("generation did not rotate")
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.activation-lock.bypass-code-revealed' AND data->>'escrowGeneration'=$1::text AND data->'escrowCurrent'='true'::jsonb`, second); n != 1 {
		t.Fatalf("current reveal audits=%d", n)
	}
}

// seedFleet adds n supervised iPhone enrolments created at the given age.
func seedFleet(t *testing.T, f fixture, n int, age time.Duration) {
	t.Helper()
	f.exec(t, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version)
SELECT 'fleet-'||i,'ios','iPhone','iOS','26.1' FROM generate_series(1,$1::int) i`, n)
	f.exec(t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally,created_at)
SELECT gen_random_uuid(),'fleet-'||i,'fleet-'||i,'device',true,true,'com.apple.mgmt.test','magic','aa',1,clock_timestamp()-make_interval(secs => $2) FROM generate_series(1,$1::int) i`, n, age.Seconds())
	f.exec(t, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) SELECT id,8191 FROM mdm_enrolments WHERE device_channel_id LIKE 'fleet-%'`)
}

// Turning the feature on for an existing fleet records devices already past
// their window silently, with one count-only summary, so it raises no flood of
// alarms.
func TestExistingFleetIsBaselinedWithoutAnAlarmFlood(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "ios")
	ctx := context.Background()
	seedFleet(t, f, 100, 20*24*time.Hour)
	now := time.Now().UTC()
	for pass := 0; pass < 2; pass++ {
		if _, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), now.Add(time.Duration(pass)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.activation-lock.bypass-code-missed'`); n != 0 {
		t.Fatalf("existing fleet raised %d per-device alarms", n)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.activation-lock.bypass-code-baseline' AND subject_id IS NULL AND actor_user_id IS NULL AND data->>'count'='100'`); n != 1 {
		t.Fatalf("baseline summaries=%d, want one counting 100", n)
	}
	// A device whose Authenticate predates the recorder may
	// have been re-enrolled recently, so each baselined iPhone is asked once,
	// within the fetch budget, and never again.
	fleetFetches := func() int {
		return f.count(t, `SELECT count(*) FROM mdm_commands m WHERE m.request_type='ActivationLockBypassCode' AND EXISTS (SELECT 1 FROM mdm_enrolment_queue q JOIN mdm_enrolments e ON e.id=q.enrolment_id WHERE q.command_id=m.id AND e.device_channel_id LIKE 'fleet-%')`)
	}
	if n := fleetFetches(); n != 100 {
		t.Fatalf("baselined iPhones asked %d times in two passes, want each once", n)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_commands WHERE request_type='ActivationLockBypassCode' AND expires_at BETWEEN clock_timestamp()+interval '6 days' AND clock_timestamp()+interval '8 days'`); n != 100 {
		t.Fatalf("baselined asks without a one-week lifetime: %d of 100 long-lived", n)
	}
	f.exec(t, `UPDATE mdm_enrolment_queue SET state='failed'`)
	for pass := 2; pass < 4; pass++ {
		if _, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), now.Add(time.Duration(pass)*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if n := fleetFetches(); n != 100 {
		t.Fatalf("baselined iPhones asked again: %d fetches", n)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_activation_lock_custody WHERE device_channel_id LIKE 'fleet-%' AND state='missed-baseline' AND fetch_attempts=1`); n != 100 {
		t.Fatalf("baselined custody changed: %d still baselined once-asked", n)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.activation-lock.bypass-code-missed'`); n != 0 {
		t.Fatalf("asking a baselined iPhone raised %d alarms", n)
	}
}

// Only a device seen for the first time is baselined. A
// known device whose new generation's window has already passed (the sweep
// was not running when it re-authenticated) is a real miss with an alarm.
func TestKnownDeviceWindowPassingIsARealMissNotABaseline(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "ios")
	ctx := context.Background()
	now := time.Now().UTC()
	if r, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), now); err != nil || r.Watched != 1 || r.Baselined != 0 {
		t.Fatalf("first sighting=%+v err=%v", r, err)
	}
	f.exec(t, `UPDATE mdm_enrolment_queue SET state='failed'`)
	if _, err := mdmdb.New(f.h.ApplicationPool()).RotateMDMAuthenticationGeneration(ctx, f.device); err != nil {
		t.Fatal(err)
	}
	late := now.Add(activationlock.RetrievalWindow + 24*time.Hour)
	r, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), late)
	if err != nil || r.Baselined != 0 || r.Missed != 1 {
		t.Fatalf("known device past its new window: %+v err=%v", r, err)
	}
	if f.custody(t) != "missed" {
		t.Fatalf("custody=%q want missed", f.custody(t))
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.activation-lock.bypass-code-baseline'`); n != 0 {
		t.Fatalf("known device baselined: %d summaries", n)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.activation-lock.bypass-code-missed' AND subject_id=$1`, f.enrolment); n != 1 {
		t.Fatalf("missed alarms=%d want 1", n)
	}
}

// One pass queues at most FetchBudget fetches and the
// next pass continues with the devices not yet asked.
func TestFetchBudgetCapsQueuedFetchesPerPass(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "ios")
	ctx := context.Background()
	seedFleet(t, f, 100, 0)
	now := time.Now().UTC()
	fetches := func() int {
		return f.count(t, `SELECT count(*) FROM mdm_commands WHERE request_type='ActivationLockBypassCode'`)
	}
	if _, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), now); err != nil {
		t.Fatal(err)
	}
	if n := fetches(); n != 64 {
		t.Fatalf("first pass queued %d fetches, want 64", n)
	}
	if _, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if n := fetches(); n != 101 {
		t.Fatalf("second pass total %d fetches, want all 101 devices asked", n)
	}
}

// A Mac is never alarmed in the pass of its first fetch, because it has not yet
// had the chance to answer.
func TestMacIsNotAlarmedInThePassOfItsFirstFetch(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "macos")
	ctx := context.Background()
	now := time.Now().UTC()
	if _, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), now); err != nil {
		t.Fatal(err)
	}
	// As if the fetch had never been sent (for example, held by the budget).
	f.exec(t, `UPDATE mdm_enrolment_queue SET state='failed'`)
	f.exec(t, `UPDATE mdm_activation_lock_custody SET last_requested_at=NULL,last_command_id=NULL`)
	late := now.Add(activationlock.RetrievalWindow + time.Hour)
	if _, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), late); err != nil {
		t.Fatal(err)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.activation-lock.bypass-code-missed'`); n != 0 {
		t.Fatalf("Mac alarmed in the pass of its first fetch: %d", n)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_enrolment_queue WHERE state='queued'`); n != 1 {
		t.Fatalf("Mac not asked in that pass: queued=%d", n)
	}
	f.exec(t, `UPDATE mdm_enrolment_queue SET state='failed'`)
	if _, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), late.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.activation-lock.bypass-code-missed'`); n != 1 {
		t.Fatalf("Mac asked in an earlier pass not alarmed: %d", n)
	}
}
