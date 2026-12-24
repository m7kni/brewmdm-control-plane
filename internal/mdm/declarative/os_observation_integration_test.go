package declarative

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

func TestDDMOSObservationRequiresNewAcceptedVersion(t *testing.T) {
	t.Parallel()
	ctx, h, engine, id := statusEngine(t)
	const clean = `{"StatusItems":{"device.model.family":"Mac","device.model.identifier":"VirtualMac2,1","device.operating-system.family":"macOS","device.operating-system.version":"26.1"},"Errors":[]}`
	apply := func(report string) {
		t.Helper()
		if err := serveStatus(ctx, t, engine, id, report); err != nil {
			t.Fatal(err)
		}
	}
	witness := func() *string {
		t.Helper()
		var value *string
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT row_to_json(o)::text FROM mdm_device_os_observations o JOIN mdm_enrolments e USING(device_channel_id) WHERE e.id=$1)`, id).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	apply(clean)
	before := witness()
	if before == nil {
		t.Fatal("new accepted DDM version lacks witness")
	}
	var bound bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_device_os_observations o JOIN mdm_enrolments e USING(device_channel_id) JOIN mdm_devices d USING(device_channel_id) JOIN mdm_declaration_status_reports r ON r.id=o.source_id WHERE e.id=$1 AND o.source_kind='ddm_status' AND o.os_version=d.os_version AND o.authentication_generation=d.authentication_generation AND r.authentication_generation=o.authentication_generation AND o.observed_at <= clock_timestamp())`, id).Scan(&bound); err != nil || !bound {
		t.Fatalf("DDM witness not value/generation/report/server-time bound: %v %v", bound, err)
	}
	// Immediate replay and unrelated/identity-only reports cannot renew it.
	for _, report := range []string{clean, `{"StatusItems":{"package.list":[]},"Errors":[]}`, `{"StatusItems":{"device.model.family":"Mac"},"Errors":[]}`} {
		apply(report)
		if after := witness(); after == nil || *after != *before {
			t.Fatalf("replay/omission renewed witness: before=%v after=%v", before, after)
		}
	}
	// Withdrawal removes the witness. Reapplying the old digest may restore the
	// scalar under existing projection semantics, but is not a new observation.
	apply(`{"StatusItems":{},"Errors":[],"FullReport":true}`)
	if witness() != nil {
		t.Fatal("full withdrawal retained witness")
	}
	apply(clean)
	if witness() != nil {
		t.Fatal("old report reapplication laundered observation time")
	}
	apply(`{"StatusItems":{"device.operating-system.version":"26.2"},"Errors":[]}`)
	if witness() == nil {
		t.Fatal("new version report did not establish witness")
	}
	committed := witness()
	failing := NewPostgresEngine(h.ApplicationPool(), false).WithProfileStatusObserver(func(context.Context, pgx.Tx, *mdmboundary.TargetMutationScope, uuid.UUID, StatusProjection) error {
		return errors.New("observation transaction refusal")
	})
	if err := serveStatus(ctx, t, failing, id, `{"StatusItems":{"device.operating-system.version":"26.9"},"Errors":[]}`); err == nil {
		t.Fatal("observer refusal committed")
	}
	if after := witness(); after == nil || *after != *committed {
		t.Fatalf("projection failure changed witness: before=%v after=%v", committed, after)
	}
	var version string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT d.os_version FROM mdm_devices d JOIN mdm_enrolments e USING(device_channel_id) WHERE e.id=$1`, id).Scan(&version); err != nil || version != "26.2" {
		t.Fatalf("projection failure changed scalar: %q %v", version, err)
	}
	apply(`{"StatusItems":{},"Errors":[{"StatusItem":"device.operating-system.version"}]}`)
	if witness() != nil {
		t.Fatal("version error retained witness")
	}
	// Real renewed evidence, even of the same value, can establish a new witness.
	apply(`{"StatusItems":{"device.operating-system.version":"26.2"},"Errors":[],"FullReport":false}`)
	if witness() == nil {
		t.Fatal("new explicit same-value report lacks witness")
	}
	// Epoch changes must not make an unrelated current-generation report borrow
	// the previous epoch's physical value or observation.
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, id); err != nil {
		t.Fatal(err)
	}
	apply(`{"StatusItems":{"device.model.family":"Mac"},"Errors":[]}`)
	if witness() != nil {
		t.Fatal("new epoch laundered retained DDM observation")
	}
}
