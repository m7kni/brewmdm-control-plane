package localadmin_test

import (
	"context"
	"testing"
	"time"

	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/localadmin"
)

// A platform recorded after the TokenUpdate hook starts but before it holds
// the device channel lock is seen: the hook reads the platform under the lock,
// so a device that turns out not to be a Mac gets no AccountConfiguration.
func TestAccountConfigurationSeesAPlatformWrittenBeforeTheLock(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	profile := x.profile(t, "macos", true)
	x.put(t, owner, profile, localadmin.Policy{Account: localadmin.Account{ShortName: "fleetadmin", PrimaryAccount: localadmin.PrimaryStandard}, RotationIntervalDays: 30})
	enrolment, channel := x.enrol(t, profile, "macos")
	// The platform is not recorded yet at the TokenUpdate: the hook still runs.
	x.exec(t, `UPDATE mdm_devices SET platform=NULL, model_family=NULL WHERE device_channel_id=$1`, channel)
	hook := x.prepare(t, enrolment)
	if hook == nil {
		t.Fatal("no hook for a Mac whose platform is not recorded yet")
	}

	// Another transaction holds the device channel lock, as every writer of
	// the device's facts does.
	holder, err := x.app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(ctx) }()
	if err = mdmboundary.LockDeviceChannel(ctx, holder, channel); err != nil {
		t.Fatal(err)
	}

	type outcome struct {
		queued bool
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		tx, err := x.app.Begin(ctx)
		if err != nil {
			done <- outcome{err: err}
			return
		}
		defer func() { _ = tx.Rollback(ctx) }()
		queued, err := hook(ctx, tx, enrolment)
		if err == nil {
			err = tx.Commit(ctx)
		}
		done <- outcome{queued, err}
	}()

	// The hook is now waiting for the lock.
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		var waiting int
		if err = x.h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE database = (SELECT oid FROM pg_database WHERE datname = current_database()) AND locktype='advisory' AND NOT granted`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the hook never waited for the device channel lock")
		}
	}
	// The device reports it is not a Mac while the hook waits.
	x.exec(t, `UPDATE mdm_devices SET platform='ios', model_family='iPhone', operating_system='iOS' WHERE device_channel_id=$1`, channel)
	if err = holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}

	select {
	case got := <-done:
		if got.err != nil {
			t.Fatalf("hook: %v", got.err)
		}
		if got.queued {
			t.Fatal("AccountConfiguration queued for a device whose platform was recorded as iOS before the lock")
		}
	case <-ctx.Done():
		t.Fatal("the hook never finished")
	}
	var custody int
	if err = x.h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_ade_local_admin_custody WHERE device_channel_id=$1`, channel).Scan(&custody); err != nil {
		t.Fatal(err)
	}
	if custody != 0 {
		t.Fatalf("%d custody rows written for a device that is not a Mac", custody)
	}
}
