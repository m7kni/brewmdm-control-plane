package pkgcatalogue_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/db/migrations"
	mdm "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// retirementBackfill reads the actual forward-only statement. The fixture
// seeds predecessor-shaped data via the real writer, then clears just the
// new links. Schema parity is checked with the complete step, separately.
func retirementBackfill(t *testing.T) string {
	t.Helper()
	step, err := migrations.Files.ReadFile("246_package_catalogue_retirement.sql")
	if err != nil {
		t.Fatal(err)
	}
	const marker = "-- Forward migration only. Match the legacy keyed CreateCatalogueSelection"
	if strings.Count(string(step), marker) != 1 {
		t.Fatal("migration 246 must contain one forward-only backfill")
	}
	_, suffix, _ := strings.Cut(string(step), marker)
	return marker + suffix
}

const oneOffLinkTable = "mdm_package_catalogue_one_off_deliveries"

func retirementLinkFixture(t *testing.T) (*vendorFixture, pkgcatalogue.Revision, pkgcatalogue.Revision, appinstall.Package) {
	t.Helper()
	f := newVendorFixture(t)
	raw, source := f.publish(t, "/downloads/1.2.3/Example%20Tool%201.2.3.pkg", "1.2.3")
	digest := sha256.Sum256(raw)
	vendor, created, err := f.service.ImportRevision(f.ctx, f.owner, f.item, source, &digest)
	if err != nil || !created || vendor.SourceURL == nil {
		t.Fatalf("vendor import did not admit its versioned source: %v", err)
	}
	vendor = f.approve(t, vendor)
	f.enableHosted(t)
	hosted := f.admitApproved(t, func(p *flatpkgtest.Package) { p.Version, p.ShortVersion = "2.0.0", "2.0.0" })
	f.promote(t, vendor)
	return f, vendor, hosted, appinstall.Package{URL: source, SHA256: digest, Size: int64(len(raw))}
}

func selectForRetirementLink(t *testing.T, f *vendorFixture, enrolment, revision uuid.UUID, key string) appinstall.Delivery {
	t.Helper()
	result, err := f.service.InstallOnMac(f.ctx, f.owner, enrolment, f.item, revision, key)
	if err != nil {
		t.Fatalf("queue one-off fixture: %v", err)
	}
	return result
}

func requireRetirementLink(t *testing.T, f *vendorFixture, delivery appinstall.Delivery, version pkgcatalogue.Revision) {
	t.Helper()
	var item, revision uuid.UUID
	err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT item_id, revision_id FROM mdm_package_catalogue_one_off_deliveries WHERE delivery_id=$1`, delivery.ID).Scan(&item, &revision)
	if err != nil || item != f.item || revision.String() != version.ID {
		t.Fatalf("committed link did not name the exact selected revision: item=%s revision=%s err=%v", item, revision, err)
	}
}

func requireNoRetirementLink(t *testing.T, f *vendorFixture, delivery appinstall.Delivery) {
	t.Helper()
	if count := f.count(t, `SELECT count(*) FROM mdm_package_catalogue_one_off_deliveries WHERE delivery_id=$1`, delivery.ID); count != 0 {
		t.Fatal("delivery without exact catalogue one-off ownership acquired a link")
	}
}

func TestCatalogueOneOffLinkRecordsExactRevision(t *testing.T) {
	t.Parallel()
	f, vendor, hosted, _ := retirementLinkFixture(t)
	first, second := f.mac(t, 8191), f.mac(t, 8191)
	const key = "fixture-selection-following-active"
	accepted := selectForRetirementLink(t, f, first, uuid.Nil, key)
	requireRetirementLink(t, f, accepted, vendor)
	original, err := json.Marshal(accepted)
	if err != nil {
		t.Fatal(err)
	}

	f.promote(t, hosted)
	pinned := selectForRetirementLink(t, f, second, uuid.MustParse(vendor.ID), "fixture-selection-explicit-vendor")
	requireRetirementLink(t, f, pinned, vendor)
	current := selectForRetirementLink(t, f, second, uuid.Nil, "fixture-selection-active-hosted")
	requireRetirementLink(t, f, current, hosted)
	replay := selectForRetirementLink(t, f, first, uuid.Nil, key)
	encoded, err := json.Marshal(replay)
	if err != nil {
		t.Fatal(err)
	}
	var receipt []byte
	err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT response_json FROM mdm_remote_operation_receipts
 WHERE actor_user_id=$1 AND (convert_from(response_json,'UTF8')::jsonb->>'id')=$2`, f.owner.UserID, accepted.ID).Scan(&receipt)
	if err != nil || !bytes.Equal(original, encoded) || !bytes.Equal(receipt, original) || f.deliveries(t, first) != 1 {
		t.Fatalf("replay after promotion changed the receipt or added a delivery: %v", err)
	}
	requireRetirementLink(t, f, replay, vendor)

	// Induce failure at the new write, after the producer has accepted the
	// command. The same idempotency key must then be free to publish again.
	third := f.mac(t, 8191)
	pool := f.h.MigrationPool()
	if _, err := pool.Exec(f.ctx, `ALTER TABLE mdm_package_catalogue_one_off_deliveries ADD CONSTRAINT fixture_refuse_new_link CHECK (false) NOT VALID`); err != nil {
		t.Fatal(err)
	}
	const retryKey = "fixture-selection-rollback-key"
	_, err = f.service.InstallOnMac(f.ctx, f.owner, third, f.item, uuid.Nil, retryKey)
	var rejected *pgconn.PgError
	if !errors.As(err, &rejected) || rejected.ConstraintName != "fixture_refuse_new_link" {
		t.Fatalf("fixture refused the link for the wrong reason: %v", err)
	}
	if f.deliveries(t, third) != 0 || f.count(t, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$1 AND c.request_type='InstallEnterpriseApplication'`, third) != 0 ||
		f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.application.delivery-requested' AND subject_id=$1`, third) != 0 {
		t.Fatal("failed link left delivery, command or accepted audit behind")
	}
	if _, err := pool.Exec(f.ctx, `ALTER TABLE mdm_package_catalogue_one_off_deliveries DROP CONSTRAINT fixture_refuse_new_link`); err != nil {
		t.Fatal(err)
	}
	requireRetirementLink(t, f, selectForRetirementLink(t, f, third, uuid.Nil, retryKey), hosted)
}

func TestCatalogueOneOffLinkBackfillExactReceipts(t *testing.T) {
	t.Parallel()
	oneOffLinkBackfill := retirementBackfill(t)
	f, vendor, hosted, vendorPackage := retirementLinkFixture(t)
	queued, sent, acknowledged := f.mac(t, 8191), f.mac(t, 8191), f.mac(t, 8191)
	implicit := selectForRetirementLink(t, f, queued, uuid.Nil, "fixture-legacy-active-vendor")
	explicit := selectForRetirementLink(t, f, acknowledged, uuid.MustParse(vendor.ID), "fixture-legacy-pinned-vendor")
	sealed := selectForRetirementLink(t, f, sent, uuid.MustParse(hosted.ID), "fixture-legacy-pinned-hosted")
	f.promote(t, hosted)
	if dispatched, _ := f.sent(t, sent); dispatched != sealed.CommandUUID {
		t.Fatal("wrong hosted command claimed")
	}
	reply, err := f.queue.ReportAndNext(f.ctx, acknowledged, command.Result{Status: "Idle"})
	if err != nil || reply.Command == nil || reply.Command.UUID != explicit.CommandUUID {
		t.Fatalf("wrong vendor command claimed: %v", err)
	}
	f.answered(t, acknowledged, explicit.CommandUUID, "Acknowledged")

	// The ordinary keyed browser route's producer accepts identical bytes at
	// the same URL and emits the same shape of receipt, but hashes raw intent.
	input := appinstall.Input{EnrolmentID: queued.String(), Package: vendorPackage, BundleIdentifier: toolItem.TargetBundleIdentifier,
		ExpectedVersion: vendor.TargetVersion, IdempotencyKey: "fixture-legacy-raw-same-package"}
	raw, err := f.apps.Create(f.ctx, f.owner, input)
	if err != nil {
		t.Fatal(err)
	}
	// The shared enterprise producer is not itself a one-off selector.
	input.IdempotencyKey = ""
	var other appinstall.Delivery
	err = storepkg.WithTx(f.ctx, f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		scope, err := mdm.LockTargetMutationScope(f.ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{queued}})
		if err != nil {
			return err
		}
		other, err = f.apps.CreateCatalogueTx(f.ctx, tx, scope, f.owner, input)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	pool := f.h.MigrationPool()
	requireNoRetirementLink(t, f, raw)
	requireNoRetirementLink(t, f, other)
	// Even a catalogue-looking fingerprint must be bound to the actual
	// command and actor; plant independent near-misses against the other ID.
	for _, witness := range []struct{ actor, command string }{
		{f.owner.UserID, implicit.CommandUUID},
		{f.auditor.UserID, other.CommandUUID},
	} {
		digest := sha256.Sum256([]byte("synthetic mismatched witness:" + witness.command))
		inserted, err := pool.Exec(f.ctx, `INSERT INTO mdm_remote_operation_receipts (idempotency_digest, actor_user_id, request_fingerprint, response_json, created_at)
 SELECT $1, $2, request_fingerprint, convert_to(jsonb_set(jsonb_set(convert_from(response_json,'UTF8')::jsonb,
 '{id}',to_jsonb($4::text)), '{commandUuid}',to_jsonb($5::text))::text,'UTF8'), created_at
 FROM mdm_remote_operation_receipts WHERE (convert_from(response_json,'UTF8')::jsonb->>'id')=$3`,
			digest[:], witness.actor, implicit.ID, other.ID, witness.command)
		if err != nil || inserted.RowsAffected() != 1 {
			t.Fatalf("fixture did not create mismatched receipt: %v", err)
		}
	}

	// Simulate a predecessor with the genuine command/delivery/receipt rows
	// and no ownership table contents. No values are reconstructed by Go.
	resetOwnershipLinks := func() {
		t.Helper()
		if _, err := pool.Exec(f.ctx, `DELETE FROM mdm_package_catalogue_one_off_deliveries`); err != nil {
			t.Fatal(err)
		}
	}
	resetOwnershipLinks()
	if _, err := pool.Exec(f.ctx, oneOffLinkBackfill); err != nil {
		t.Fatalf("legacy backfill: %v", err)
	}
	requireRetirementLink(t, f, implicit, vendor)
	requireRetirementLink(t, f, explicit, vendor)
	requireRetirementLink(t, f, sealed, hosted)
	requireNoRetirementLink(t, f, raw)
	requireNoRetirementLink(t, f, other)
	for _, expected := range []struct{ command, state string }{{implicit.CommandUUID, "queued"}, {sealed.CommandUUID, "in_flight"}, {explicit.CommandUUID, "acknowledged"}} {
		var state string
		err := pool.QueryRow(f.ctx, `SELECT q.state FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, expected.command).Scan(&state)
		if err != nil || state != expected.state {
			t.Fatalf("backfill changed command state: %s, expected %s: %v", state, expected.state, err)
		}
	}

	// A second receipt making the same exact claim is not normal operation.
	// Reject the migration atomically rather than silently choosing one.
	resetOwnershipLinks()
	digest := sha256.Sum256([]byte("duplicate exact synthetic witness"))
	inserted, err := pool.Exec(f.ctx, `INSERT INTO mdm_remote_operation_receipts (idempotency_digest, actor_user_id, request_fingerprint, response_json, created_at)
 SELECT $1, actor_user_id, request_fingerprint, response_json, created_at FROM mdm_remote_operation_receipts
 WHERE (convert_from(response_json,'UTF8')::jsonb->>'id')=$2`, digest[:], implicit.ID)
	if err != nil || inserted.RowsAffected() != 1 {
		t.Fatalf("fixture did not create a second exact witness: %v", err)
	}
	_, err = pool.Exec(f.ctx, oneOffLinkBackfill)
	var ambiguous *pgconn.PgError
	if !errors.As(err, &ambiguous) || ambiguous.Code != "23505" || ambiguous.TableName != oneOffLinkTable {
		t.Fatalf("ambiguous receipt backfill did not refuse: %v", err)
	}
	if total := f.count(t, `SELECT count(*) FROM mdm_package_catalogue_one_off_deliveries`); total != 0 {
		t.Fatal("ambiguous receipt backfill left partial links")
	}
}
