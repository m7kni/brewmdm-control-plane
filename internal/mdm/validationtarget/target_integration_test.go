package validationtarget_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestCanonicalPersistedTargetsAndLockedRead(t *testing.T) {
	h := testdb.Start(t)
	ctx := context.Background()
	// Exercise immutable migration 042 and its exact predecessor, not whatever
	// fragments or migration step happen to be newest in a future checkout.
	source, upgraded := migration042Sources(t)
	if err := appschema.Apply(ctx, h.MigrationPool(), source); err != nil {
		t.Fatal(err)
	}
	// Existing NULL/empty raw identifiers do not authorize historical targets.
	for _, tc := range []struct {
		device     string
		identifier any
	}{{"backfill-null", nil}, {"backfill-empty", ""}} {
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,model_identifier,operating_system,os_version) VALUES($1,$2,'macOS','26.0')`, tc.device, tc.identifier); err != nil {
			t.Fatal(err)
		}
	}
	if err := appschema.Apply(ctx, h.MigrationPool(), upgraded); err != nil {
		t.Fatal(err)
	}
	var quarantined int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_devices WHERE device_channel_id IN ('backfill-null','backfill-empty') AND platform IS NULL AND model_family IS NULL AND convert_to(os_version,'UTF8')=convert_to('26.0','UTF8') AND operating_system='macOS' AND NOT shared_ipad`).Scan(&quarantined); err != nil || quarantined != 2 {
		t.Fatalf("production NULL/empty target quarantine=%d want=2 err=%v", quarantined, err)
	}
	// Retention is separate from eligibility: the canonical view must hide the
	// historical version even though its exact legacy bytes remain stored.
	var historicalIDs []uuid.UUID
	for _, channel := range []string{"backfill-null", "backfill-empty"} {
		id := uuid.New()
		historicalIDs = append(historicalIDs, id)
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type) VALUES($1,$2,$2,'device')`, id, channel); err != nil {
			t.Fatal(err)
		}
		var hidden bool
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT platform IS NULL AND model_family IS NULL AND operating_system IS NULL AND os_version IS NULL FROM mdm_enrolment_validation_target WHERE enrolment_id=$1`, id).Scan(&hidden); err != nil || !hidden {
			t.Fatalf("canonical historical target escaped quarantine: %s hidden=%v err=%v", channel, hidden, err)
		}
	}
	// Keep the 042 proof above pinned. The current reader also needs the
	// later observation and report provenance tables.
	latest, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	if err := appschema.Apply(ctx, h.MigrationPool(), latest); err != nil {
		t.Fatal(err)
	}
	for _, id := range historicalIDs {
		target, err := validationtarget.Read(ctx, mdmdb.New(h.ApplicationPool()), id)
		if err != nil || target.Platform != "" || target.ModelFamily != "" || target.OS != "" || target.OSVersion != "" || target.BuildVersion != "" {
			t.Fatalf("canonical reader exposed retained history: %+v err=%v", target, err)
		}
	}
	cases := []struct {
		family, platform, enrolment, enrollment string
		supervised                              any
		known                                   bool
	}{{"iPhone", "ios", "user-enrollment-device", "user", nil, false}, {"Mac", "macos", "device", "supervised", true, true}, {"Mac", "macos", "device", "device", false, true}, {"Mac", "macos", "device", "device", nil, false}}
	var lockID uuid.UUID
	for _, tc := range cases {
		id := uuid.New()
		device := id.String()
		lockID = id
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,os_version) VALUES($1,$2,$3,'18.0')`, device, tc.platform, tc.family); err != nil {
			t.Fatal(err)
		}
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,supervised) VALUES($1,$2,$2,$3,$4)`, id, device, tc.enrolment, tc.supervised); err != nil {
			t.Fatal(err)
		}
		target, err := validationtarget.Read(ctx, mdmdb.New(h.ApplicationPool()), id)
		if err != nil {
			t.Fatal(err)
		}
		if target.Platform != tc.platform || target.ModelFamily != tc.family || target.Enrollment != tc.enrollment || target.SupervisionKnown != tc.known || target.ADE || target.SharedIPad || target.Channel != "device" || target.Scope != "system" {
			t.Fatalf("target=%+v case=%+v", target, tc)
		}
	}
	// The store seam must wait for base-row changes, then read the committed
	// target in the same READ COMMITTED transaction, not a pre-lock snapshot.
	writer, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Rollback(ctx) }()
	if _, err := writer.Exec(ctx, `UPDATE mdm_enrolments SET supervised=true WHERE id=$1`, lockID); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	started := make(chan int, 1)
	go func() {
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			result <- err
			return
		}
		defer func() { _ = tx.Rollback(ctx) }()
		var pid int
		if err := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			result <- err
			return
		}
		started <- pid
		queries := mdmdb.New(tx)
		if _, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{lockID}}); err != nil {
			result <- err
			return
		}
		target, err := validationtarget.Read(ctx, queries, lockID)
		if err == nil && (!target.SupervisionKnown || !target.Supervised || target.Enrollment != "supervised") {
			err = fmtTarget(target.Enrollment)
		}
		result <- err
	}()
	var pid int
	select {
	case pid = <-started:
	case err := <-result:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("reader did not start")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		var waiting bool
		if err := h.MigrationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1 AND NOT granted)`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case err := <-result:
			t.Fatalf("read bypassed lock: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("reader never waited on base-row lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("target read did not resume")
	}
	// Parked flag writers have no application UPDATE permission.
	for _, query := range []string{`UPDATE mdm_devices SET shared_ipad=false WHERE device_channel_id=$1`, `UPDATE mdm_enrolments SET ade=true WHERE normalised_id=$1`} {
		_, err := h.ApplicationPool().Exec(ctx, query, lockID.String())
		var denied *pgconn.PgError
		if !errors.As(err, &denied) || denied.Code != "42501" {
			t.Fatalf("parked flag UPDATE must be denied with SQLSTATE 42501: query=%s error=%v", query, err)
		}
		t.Logf("parked flag UPDATE denied: SQLSTATE=%s query=%s", denied.Code, query)
	}
	// A true Shared iPad flag cannot bypass the pair requirement through NULL.
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,shared_ipad) VALUES('invalid-null-ipad',true)`); err == nil {
		t.Fatal("NULL pair admitted shared_ipad")
	}
}

type fmtTarget string

func (e fmtTarget) Error() string { return "post-lock target was " + string(e) }
