package push

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestPushObservationMigrationPreservesExistingRows(t *testing.T) {
	t.Parallel()
	current, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == "149" })
	if index < 0 {
		t.Fatal("missing push observation migration 149")
	}
	previous := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}

	ctx := t.Context()
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, testdb.StartWithSchema(t, target))
	h := testdb.StartWithSchema(t, previous)
	fixture := fingerprinttest.SeedCustodyAndBindings(ctx, t, h)
	dispatchEnqueue(t, h, fixture.DeviceEnrolmentID, "wake-before-observation-migration")
	tag, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_push_dispatch SET lease_id=gen_random_uuid(), lease_until=clock_timestamp()+interval '1 minute' WHERE enrolment_id=$1`, fixture.DeviceEnrolmentID)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("seed leased wake: rows=%d error=%v", tag.RowsAffected(), err)
	}
	seedPushCertificate(ctx, t, h.ApplicationPool(), dispatchClock(t, h).Add(time.Hour))
	capture := func() string {
		t.Helper()
		var state string
		if err := h.MigrationPool().QueryRow(ctx, `SELECT jsonb_build_array(
  (SELECT jsonb_agg(jsonb_build_array(to_jsonb(e), e.xmin::text) ORDER BY e.id) FROM mdm_enrolments e),
  (SELECT jsonb_agg(jsonb_build_array(to_jsonb(w), w.xmin::text) ORDER BY w.enrolment_id) FROM mdm_push_dispatch w),
  (SELECT jsonb_agg(jsonb_build_array(to_jsonb(c), c.xmin::text) ORDER BY c.credential_kind) FROM mdm_instance_credentials c),
  pg_relation_filenode('mdm_enrolments'), pg_relation_filenode('mdm_push_dispatch'), pg_relation_filenode('mdm_instance_credentials'))::text`).Scan(&state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	before := capture()
	fingerprinttest.Apply(ctx, t, h, target)
	fingerprinttest.AssertCustodyAndBindings(ctx, t, h, fixture)
	if capture() != before {
		t.Fatal("migration modified or rewrote existing enrolments, dispatch, or credentials")
	}
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from a fresh schema")
	}
	app := h.ApplicationPool()
	var empty bool
	if err := app.QueryRow(ctx, `SELECT NOT EXISTS (SELECT FROM mdm_push_observations)`).Scan(&empty); err != nil || !empty {
		t.Fatalf("forward migration should add an empty application-readable table: empty=%v error=%v", empty, err)
	}

	assertRefused := func(err error, code string) {
		t.Helper()
		var dbErr *pgconn.PgError
		if !errors.As(err, &dbErr) || dbErr.Code != code {
			t.Fatalf("wanted SQLSTATE %s, got %v", code, err)
		}
	}
	const insert = `INSERT INTO mdm_push_observations (enrolment_id, outcome, reason_class, observed_at) VALUES ($1, $2, $3, clock_timestamp())`
	for _, scenario := range []struct {
		outcome string
		reason  any
	}{
		{"unrecognised", nil},
		{"rejected", nil},
		{"rejected", "unrecognised"},
		{"accepted", "token_dead"},
		{"certificate_alarm", "routing"},
	} {
		_, err := app.Exec(ctx, insert, fixture.DeviceEnrolmentID, scenario.outcome, scenario.reason)
		assertRefused(err, "23514")
	}
	_, err = h.DeliveryPool().Exec(ctx, `SELECT enrolment_id FROM mdm_push_observations`)
	assertRefused(err, "42501")
}
