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
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO access_release_gains(release,gains,applied_at) VALUES ('09','[]',now())`); err != nil {
		t.Fatal(err)
	}
	if err := runServer(ctx); !errors.Is(err, access.ErrNewerAccessRelease) {
		t.Fatalf("marked startup did not stop at the access fence: %v", err)
	}
	var untouched bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM access_assignments)
		AND (SELECT array_agg(release) FROM access_release_gains)=ARRAY['09']`).Scan(&untouched); err != nil || !untouched {
		t.Fatalf("startup changed access: %v", err)
	}
}
