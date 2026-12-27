package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/access"
)

func TestRunServerRefusesNewerAccessReleaseBeforeWorkers(t *testing.T) {
	h, _ := receiptRuntimeFixture(t)
	setFixtureStartupEnvironment(t, h)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	// A deliberately invalid worker role gives a distinct failure if startup
	// ever reaches worker assembly before checking the committed marker.
	if _, err := h.AdminPool().Exec(ctx, `GRANT SELECT(response_json) ON mdm_update_latest_resolve_receipts TO brewmdm_receipt_maintenance`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := h.AdminPool().Exec(context.Background(), `REVOKE SELECT(response_json) ON mdm_update_latest_resolve_receipts FROM brewmdm_receipt_maintenance`); err != nil {
			t.Error(err)
		}
	})
	if err := runServer(ctx); receiptMaintenanceFailureReason(err) != "authority-invalid" {
		t.Fatalf("unmarked startup did not reach worker prerequisite: %v", err)
	}
	var applied bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT array_agg(g.release ORDER BY g.release)=ARRAY['09','10'] FROM access_release_gains g
		JOIN audit_events e ON e.event_type='access.release.gains' AND e.occurred_at=g.applied_at
		WHERE g.gains='[]' AND e.data=jsonb_build_object('release',g.release,'gains',g.gains)`).Scan(&applied); err != nil || !applied {
		t.Fatalf("startup did not commit release gains before worker assembly: %v", err)
	}
	// Model a later schema that accepts another release in this isolated database.
	if _, err := h.AdminPool().Exec(ctx, `ALTER TABLE access_release_gains DROP CONSTRAINT access_release_gains_release_check;
		INSERT INTO access_release_gains(release,gains,applied_at) VALUES ('11','[]',now())`); err != nil {
		t.Fatal(err)
	}
	if err := runServer(ctx); !errors.Is(err, access.ErrNewerAccessRelease) {
		t.Fatalf("marked startup did not stop at the access fence: %v", err)
	}
	var untouched bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM access_assignments)
		AND (SELECT array_agg(release ORDER BY release) FROM access_release_gains)=ARRAY['09','10','11']
		AND (SELECT count(*) FROM audit_events WHERE event_type='access.release.gains')=2`).Scan(&untouched); err != nil || !untouched {
		t.Fatalf("startup changed access: %v", err)
	}
}
