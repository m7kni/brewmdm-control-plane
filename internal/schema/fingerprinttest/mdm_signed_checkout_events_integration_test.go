package fingerprinttest_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestSignedCheckOutEventsMigrationPreservesHistory(t *testing.T) {
	ctx := t.Context()
	target, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	const priorDigest = "89cb2d1f3eda7b93be4db5f0dfa817d5e10753d24430fb18f405f25cb67e8deb"
	index := slices.IndexFunc(target.Steps, func(step appschema.Step) bool { return step.ID == "262" })
	if index < 0 || target.Steps[index].FromDigest != priorDigest {
		t.Fatal("migration 262 is not anchored to the schema after 261")
	}
	prior := fingerprinttest.SnapshotSource(t, target, index)
	if index+1 < len(target.Steps) {
		target = fingerprinttest.SnapshotSource(t, target, index+1)
	}

	h := testdb.StartEmpty(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	assertSignedCheckOutEventPrivileges(t, h)

	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	app, migrator := h.ApplicationPool(), h.MigrationPool()
	enrolment, channel := seedSignedCheckOutMigrationEnrolment(t, h)
	actor := uuid.New()
	if _, err := migrator.Exec(ctx, `INSERT INTO users (id, role, state) VALUES ($1, 'owner', 'active')`, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO mdm_device_channel_release_receipts
 (id, idempotency_digest, actor_user_id, request_fingerprint, target_enrolment_id, device_channel_id, released_at, enrolment_count)
 VALUES (gen_random_uuid(), sha256('fixture release'::bytea), $1, sha256('fixture request'::bytea), $2, $3, '2026-01-01T00:00:00Z', 1)`, actor, enrolment, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `WITH receipt AS (
 INSERT INTO mdm_enrolment_retirement_receipts
 (id, idempotency_digest, actor_user_id, request_fingerprint, target_enrolment_id, device_channel_id, retired_at, enrolment_count, identity_count, lineage_count, parked_command_count)
 VALUES (gen_random_uuid(), sha256('fixture retirement'::bytea), $1, sha256('fixture request'::bytea), $2, $3, '2026-01-02T00:00:00Z', 1, 1, 1, 0)
 RETURNING id
 ) INSERT INTO mdm_retirement_enrolments (retirement_id, enrolment_id) SELECT id, $2 FROM receipt`, actor, enrolment, channel); err != nil {
		t.Fatal(err)
	}
	readHistory := func() string {
		t.Helper()
		var history string
		if err := app.QueryRow(ctx, `SELECT jsonb_build_array(to_jsonb(e), to_jsonb(release), to_jsonb(retirement), to_jsonb(link))::text
 FROM mdm_enrolments e JOIN mdm_device_channel_release_receipts release ON release.target_enrolment_id=e.id
 JOIN mdm_enrolment_retirement_receipts retirement ON retirement.target_enrolment_id=e.id
 JOIN mdm_retirement_enrolments link ON link.retirement_id=retirement.id AND link.enrolment_id=e.id
 WHERE e.id=$1 AND e.checked_out`, enrolment).Scan(&history); err != nil {
			t.Fatal(err)
		}
		return history
	}
	before := readHistory()
	fingerprinttest.Apply(ctx, t, h, target)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migration 262 catalogue differs from the fresh schema")
	}
	if after := readHistory(); after != before {
		t.Fatal("migration 262 changed existing enrolment, release or retirement history")
	}
	assertSignedCheckOutEventPrivileges(t, h)
}

func seedSignedCheckOutMigrationEnrolment(t *testing.T, h *testdb.Harness) (uuid.UUID, string) {
	t.Helper()
	id := uuid.New()
	channel := "checkout-migration-" + id.String()
	if _, err := h.ApplicationPool().Exec(t.Context(), `INSERT INTO mdm_devices (device_channel_id, operating_system) VALUES ($1, 'macos')`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(t.Context(), `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, checked_out) VALUES ($1, $2, $2, 'device', true)`, id, channel); err != nil {
		t.Fatal(err)
	}
	return id, channel
}

func assertSignedCheckOutEventPrivileges(t *testing.T, h *testdb.Harness) {
	t.Helper()
	ctx, app := t.Context(), h.ApplicationPool()
	const table = "public.mdm_signed_checkout_events"
	var exactGrants, empty bool
	if err := app.QueryRow(ctx, `SELECT
 has_table_privilege($1::text, 'SELECT') AND has_table_privilege($1::text, 'INSERT')
 AND NOT has_any_column_privilege($1::text, 'UPDATE, REFERENCES, SELECT WITH GRANT OPTION, INSERT WITH GRANT OPTION')
 AND NOT has_table_privilege($1::text, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN'),
 NOT EXISTS (SELECT 1 FROM public.mdm_signed_checkout_events)`, table).Scan(&exactGrants, &empty); err != nil || !exactGrants || !empty {
		t.Fatalf("signed CheckOut table: SELECT/INSERT only=%t, no backfill=%t, err=%v", exactGrants, empty, err)
	}
	id, _ := seedSignedCheckOutMigrationEnrolment(t, h)
	at := time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC)
	const insert = `INSERT INTO public.mdm_signed_checkout_events (enrolment_id, occurred_at) VALUES ($1, $2)`
	if _, err := app.Exec(ctx, insert, id, at); err != nil {
		t.Fatal(err)
	}
	var got time.Time
	if err := app.QueryRow(ctx, `SELECT occurred_at FROM public.mdm_signed_checkout_events WHERE enrolment_id=$1`, id).Scan(&got); err != nil || !got.Equal(at) {
		t.Fatalf("read signed CheckOut for %s: timestamp=%v, want %v, err=%v", id, got, at, err)
	}
	var pgErr *pgconn.PgError
	if _, err := app.Exec(ctx, insert, id, at); !errors.As(err, &pgErr) || pgErr.Code != "23505" {
		t.Fatalf("repeat enrolment/time: want unique violation, got %v", err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_enrolments WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if err := app.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM public.mdm_signed_checkout_events WHERE enrolment_id=$1)`, id).Scan(&empty); err != nil || !empty {
		t.Fatalf("deleted enrolment's event remained: empty=%t, err=%v", empty, err)
	}
}
