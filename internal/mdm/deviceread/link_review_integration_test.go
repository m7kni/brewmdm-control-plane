package deviceread

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
)

func TestManualLinkReviewSurvivesReconciliation(t *testing.T) {
	t.Parallel()
	for _, confirm := range []bool{true, false} {
		t.Run(map[bool]string{true: "choose claimant", false: "reject suggestion"}[confirm], func(t *testing.T) {
			ctx := context.Background()
			h := startDeviceReadHarness(t)
			admin := resolutionSession(t, h, "admin")
			agent := resolutionAgent(t, h, admin.UserID)
			var chosen *uuid.UUID
			want := "uncorrelated"
			if confirm {
				if _, err := h.AdminPool().Exec(ctx, `UPDATE managed_endpoints SET name='first-agent' WHERE id=$1`, agent); err != nil {
					t.Fatal(err)
				}
				resolutionAgent(t, h, admin.UserID)
				chosen, want = &agent, "verified"
			}
			const channel = "review-mac"
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version) VALUES($1,'SERIAL','Mac1','macOS','14.0.0')`, channel); err != nil {
				t.Fatal(err)
			}
			service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
			if err != nil {
				t.Fatal(err)
			}
			if err := service.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := service.ResolveCorrelation(ctx, admin, channel, chosen, "choose-agent-for-this-mac"); err != nil {
				t.Fatalf("resolve: %v", err)
			}
			if err := service.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			var status string
			var linked *uuid.UUID
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT status,agent_device_id FROM mdm_agent_device_correlations WHERE device_channel_id=$1`, channel).Scan(&status, &linked); err != nil {
				t.Fatal(err)
			}
			if status != want || !sameAgent(linked, chosen) {
				t.Fatalf("after reconciliation got %s %v, want %s %v", status, linked, want, chosen)
			}
			if confirm {
				if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET serial_number='OTHER' WHERE device_channel_id=$1`, channel); err != nil {
					t.Fatal(err)
				}
				if _, err := service.ResolveCorrelation(ctx, admin, channel, chosen, "decline-a-mismatched-mac"); !errors.Is(err, ErrTupleMismatch) {
					t.Fatalf("mismatched choice: %v", err)
				}
			}
		})
	}
}
