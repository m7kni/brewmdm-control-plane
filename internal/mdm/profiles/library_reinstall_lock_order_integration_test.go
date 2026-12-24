package profiles

import (
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

// TestLibraryReinstallLocksDeviceStateInEnrolmentOrder holds the last device's
// state row while a reinstall replacement bumps every device that holds the
// file. The bump must already hold the earlier rows by then: rows locked in
// enrolment order cannot deadlock a composer or another bump that locks the
// same rows in that order. Every other row must be held by then, however the plan orders its work.
func TestLibraryReinstallLocksDeviceStateInEnrolmentOrder(t *testing.T) {
	t.Parallel()
	harness := startProfileSchemaWithLedger(t)
	ctx := t.Context()
	pool := harness.ApplicationPool()
	owner := seedProfileOwner(ctx, t, harness)
	service, err := NewService(NewPostgresStore(pool, audit.NewPostgresAppender(), RoutingConfig{}), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	imported, err := service.Import(ctx, owner, []byte(validProfileXML()), "lock-order-import-key")
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	enrolments := []uuid.UUID{}
	for range 12 {
		enrolments = append(enrolments, seedProfileDeliveryTarget(ctx, t, harness))
	}
	sort.Slice(enrolments, func(i, j int) bool { return enrolments[i].String() < enrolments[j].String() })
	if _, err := harness.AdminPool().Exec(ctx, `DELETE FROM mdm_layer_device_state`); err != nil {
		t.Fatal(err)
	}
	for i := len(enrolments) - 1; i >= 0; i-- {
		assignment := uuid.New()
		for _, step := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state)
VALUES($1,$2,'com.example.profile',$3::uuid,true,'imperative','imperative_below_product_floor',decode(repeat('ab',32),'hex'),1,'effective')`, []any{assignment, enrolments[i], imported.ProfileID}},
			{`INSERT INTO mdm_layer_units(enrolment_id,compile_unit,profile_assignment_id,last_changed_generation,authority_generation,contributors_digest,profile_id)
VALUES($2,'opaque:com.example.profile',$1,1,1,decode(repeat('cd',32),'hex'),$3::uuid)`, []any{assignment, enrolments[i], imported.ProfileID}},
			{`INSERT INTO mdm_layer_device_state(enrolment_id) VALUES($1)`, []any{enrolments[i]}},
		} {
			if _, err := harness.AdminPool().Exec(ctx, step.sql, step.args...); err != nil {
				t.Fatalf("seed held file for %s: %v", enrolments[i], err)
			}
		}
	}

	last := enrolments[len(enrolments)-1]
	holder, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(ctx) }()
	if _, err := holder.Exec(ctx, `SELECT 1 FROM mdm_layer_device_state WHERE enrolment_id=$1 FOR UPDATE`, last); err != nil {
		t.Fatal(err)
	}
	replaced := make(chan error, 1)
	go func() {
		second := strings.NewReplacer("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "cccccccc-cccc-4ccc-8ccc-cccccccccccc", "Example profile", "Example profile two").Replace(validProfileXML())
		_, err := service.Replace(ctx, owner, imported.ProfileID, []byte(second), 1, true, "lock-order-replace-key")
		replaced <- err
	}()
	deadline := time.Now().Add(15 * time.Second)
	for {
		var waiting bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type='Lock' AND query LIKE '%mdm_layer_device_state%' AND pid<>pg_backend_pid())`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the reinstall bump never waited on the held device state row")
		}
		time.Sleep(50 * time.Millisecond)
	}
	probe, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var unlocked int
	if err := probe.QueryRow(ctx, `SELECT count(*) FROM (SELECT 1 FROM mdm_layer_device_state WHERE enrolment_id<>$1 FOR UPDATE SKIP LOCKED) free`, last).Scan(&unlocked); err != nil {
		t.Fatal(err)
	}
	_ = probe.Rollback(ctx)
	if err := holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-replaced; err != nil {
		t.Fatalf("replace: %v", err)
	}
	if unlocked != 0 {
		t.Fatalf("%d state rows before the last were still free while the bump waited on the last", unlocked)
	}
}
